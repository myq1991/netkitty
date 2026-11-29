import {ProtocolJSONSchema} from '../schema/ProtocolJSONSchema'
import {BaseHeader} from '../abstracts/BaseHeader'
import {StringContentEncodingEnum} from '../lib/StringContentEncodingEnum'
import {DemuxProducer} from '../types/DemuxProducer'
import {UInt16ToHex} from '../helper/NumberToHex'
import {BufferToHex} from '../helper/BufferToHex'
import {HexToBuffer} from '../helper/HexToBuffer'
import {Trailer} from './Trailer'

/**
 * HSR — High-availability Seamless Redundancy (IEC 62439-3), an L2 redundancy tag carried with EtherType
 * 0x892f. This codec decodes the 6-octet HSR tag: a 4-bit Path / network id (`path`, top nibble of the
 * first 2 octets) and a 12-bit LSDU Size (`lsduSize`, the low 12 bits) packed into the same 2-octet
 * window, a 16-bit Sequence Number (`seqNr`, offset 2), and the 16-bit original EtherType of the carried
 * frame (`etherType`, offset 4, a lowercase 4-hex string). `path` and `lsduSize` overlay disjoint bit
 * ranges so their two encode closures write the shared window without clobbering each other; `lsduSize`
 * is a plain read/write value and is NOT used to bound the carried frame (the inner protocol self-bounds).
 *
 * The trailing field is deliberately named `etherType` and stored exactly like VLAN/Ethernet, and is
 * published as an `ethertype` demux key, so L2 children (GOOSE, SV, VLAN, ARP…) discriminate on it
 * normally. match() mirrors VLAN: it fires whenever the carrying layer's EtherType is 0x892f — directly
 * on Ethernet, inside a VLAN, or nested in another HSR tag — provided at least the 6 tag octets are
 * present.
 */
export class HSR extends BaseHeader {
    public SCHEMA: ProtocolJSONSchema = {
        type: 'object',
        summary: 'HSR seq=${seqNr}',
        properties: {
            path: {
                type: 'integer',
                minimum: 0,
                maximum: 15,
                default: 0,
                label: 'Path',
                //Path (network id) and LSDUsize share the first 2 octets: Path is the top 4 bits,
                //LSDUsize the low 12 bits. writeBits masks its own field, so the two encode closures
                //overlay disjoint bit ranges into the same window without clobbering each other.
                decode: (): void => {
                    this.instance.path.setValue(this.readBits(0, 2, 0, 4))
                },
                encode: (): void => {
                    const pathValue: number = this.instance.path.getValue(0)
                    this.instance.path.setValue(pathValue)
                    this.writeBits(0, 2, 0, 4, pathValue)
                }
            },
            //The octets from this tag to the end of the frame, Ethernet padding included and the FCS not
            //(what Wireshark checks, and what Linux writes after padding a short frame to 66 octets).
            //Not used on decode to bound the carried frame: the inner protocol bounds itself.
            lsduSize: {
                type: 'integer',
                autoCalculated: true,
                minimum: 0,
                maximum: 4095,
                label: 'LSDU Size',
                decode: (): void => {
                    this.instance.lsduSize.setValue(this.readBits(0, 2, 4, 12))
                },
                encode: (): void => {
                    const given: boolean = !this.isLeftOut(this.instance.lsduSize)
                    const lsduSizeValue: number = given ? this.instance.lsduSize.getValue(0) : 0
                    this.instance.lsduSize.setValue(lsduSizeValue)
                    this.writeBits(0, 2, 4, 12, lsduSizeValue)
                    //Once every layer above is written; trailer bytes are written after that, so their
                    //count comes from their data
                    this.addPostPacketEncodeHandler((): void => {
                        let lsduSize: number = 0
                        let counting: boolean = false
                        for (const codecModule of this.codecModules) {
                            if (codecModule === this) counting = true
                            if (!counting) continue
                            lsduSize += codecModule instanceof Trailer ? HexToBuffer(String(codecModule.instance.data.getValue(''))).length : codecModule.length
                        }
                        if (given) return this.warnIfGivenDiffers(this.instance.lsduSize, lsduSize)
                        if (lsduSize > 4095) {
                            this.recordError(this.instance.lsduSize.getPath(), 'Maximum value is 4095')
                            lsduSize = 4095
                        }
                        this.instance.lsduSize.setValue(lsduSize)
                        this.writeBits(0, 2, 4, 12, lsduSize)
                    }, 1)
                }
            },
            seqNr: BaseHeader.fieldUInt('seqNr', 2, 2, 'Sequence Number'),
            etherType: {
                autoCalculated: true,
                type: 'string',
                minLength: 4,
                maxLength: 4,
                label: 'EtherType',
                contentEncoding: StringContentEncodingEnum.HEX,
                //The ORIGINAL EtherType of the carried frame. MUST be named `etherType` and stored as a
                //lowercase 4-hex string exactly like VLAN/Ethernet, because L2 children (GOOSE, SV,
                //VLAN, ARP) discriminate by reading prevCodecModule.instance.etherType — a different
                //name would make them read undefined and fall through to RawData.
                decode: (): void => {
                    this.instance.etherType.setValue(BufferToHex(this.readBytes(4, 2)))
                },
                encode: (): void => {
                    //Left out with nothing to infer from: 0x88B5, the IEEE 802 Local Experimental EtherType (0x0000 reads
                    //as an 802.3 length followed by LLC).
                    const etherType: string = this.instance.etherType.getValue('88b5', (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    const typeBuffer: Buffer = Buffer.from(etherType, 'hex')
                    if (typeBuffer.length < 2) typeBuffer.fill(0, 0, 1)
                    this.writeBytes(4, typeBuffer.subarray(0, 2))
                }
            }
        }
    }

    public readonly id: string = 'hsr'

    public readonly matchKeys: string[] = ['ethertype:892f']

    public readonly demuxProducers: DemuxProducer[] = [{field: 'etherType', namespace: 'ethertype', kind: 'string'}]

    public readonly name: string = 'High-availability Seamless Redundancy'

    public readonly nickname: string = 'HSR'

    public match(): boolean {
        //Like a VLAN tag, HSR is selected by the carrying layer's EtherType (0x892f) with no restriction
        //on which layer that is — so it rides directly on Ethernet (the usual case) and equally inside a
        //VLAN (VLAN-tagged HSR) or a nested HSR tag. This mirrors VLAN_802dot1Q.match exactly.
        if (!this.prevCodecModule) return false
        if (this.prevEtherType() !== UInt16ToHex(0x892f)) return false
        //The 6-octet HSR tag must fit: Path/LSDUsize (2) + SeqNr (2) + carried EtherType (2).
        return this.packet.length - this.startPos >= 6
    }
}
