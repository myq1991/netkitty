import {BaseHeader} from '../abstracts/BaseHeader'
import {HeuristicParent} from '../types/LayerGraph'
import {DemuxProducer} from '../types/DemuxProducer'
import {ProtocolJSONSchema} from '../schema/ProtocolJSONSchema'
import {UInt16ToHex} from '../helper/NumberToHex'
import {StringContentEncodingEnum} from '../lib/StringContentEncodingEnum'

/**
 * Ethernet II — the DIX/Ethernet II MAC frame header, the usual L2 root of a captured packet. This codec
 * decodes the 14-octet header: a 6-octet Destination MAC (`dmac`, offset 0) and 6-octet Source MAC
 * (`smac`, offset 6), both formatted as colon-separated lowercase hex, and a 16-bit EtherType
 * (`etherType`, offset 12, kept as a 4-hex string e.g. "0800"). The EtherType is published as a demux
 * key (namespace `ethertype`) so the next layer (IPv4/IPv6/ARP/VLAN/GOOSE/SV…) is selected by it.
 *
 * As the link-layer root it registers `linktype:1` (DLT_EN10MB) so decode(packet, 1) dispatches here, and
 * `heuristicFallback` keeps Ethernet the default root: match() returns true when there is no parent. When
 * there IS a parent it only claims the payload of tunnels that carry a bare inner Ethernet frame —
 * unconditionally for TRILL / VXLAN / NVGRE / MPLS / QinQ, and for GENEVE / GRE only when their Protocol
 * Type is 0x6558 (Transparent Ethernet Bridging); other GENEVE/GRE payloads route elsewhere rather than
 * being mislabeled as a fabricated Ethernet layer.
 */
export class EthernetII extends BaseHeader {

    static #schemaCache: ProtocolJSONSchema | undefined

    //Class-cached SCHEMA (④): field closures are plain functions taking dynamic `this` via .call(this),
    //so they capture no instance and the structure is built once and shared.
    public get SCHEMA(): ProtocolJSONSchema {
        return (EthernetII.#schemaCache ??= EthernetII.#buildSchema())
    }

    static #buildSchema(): ProtocolJSONSchema {
        return {
        type: 'object',
        properties: {
            dmac: {
                type: 'string',
                minLength: 17,
                maxLength: 17,
                label: 'Destination',
                contentEncoding: StringContentEncodingEnum.MAC,
                decode: function (this: EthernetII): void {
                    this.instance.dmac.setValue(Array.from(this.readBytes(0, 6)).map((value: number): string => value.toString(16).padStart(2, '0')).join(':'))
                },
                encode: function (this: EthernetII): void {
                    const dmac: number[] = this.instance.dmac
                        .getValue('00:00:00:00:00:00', (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                        .toString()
                        .split(':')
                        .map((value: string): number => parseInt(value, 16))
                        .map((value: number): number => value ? value : 0)
                    this.writeBytes(0, Buffer.alloc(6, Buffer.from(dmac)))
                }
            },
            smac: {
                type: 'string',
                minLength: 17,
                maxLength: 17,
                label: 'Source',
                contentEncoding: StringContentEncodingEnum.MAC,
                decode: function (this: EthernetII): void {
                    this.instance.smac.setValue(Array.from(this.readBytes(6, 6)).map((value: number): string => value.toString(16).padStart(2, '0')).join(':'))
                },
                encode: function (this: EthernetII): void {
                    const smac: number[] = this.instance.smac
                        .getValue('00:00:00:00:00:00', (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                        .toString()
                        .split(':')
                        .map((value: string): number => parseInt(value, 16))
                        .map((value: number): number => value ? value : 0)
                    this.writeBytes(6, Buffer.alloc(6, Buffer.from(smac)))
                }
            },
            etherType: {
                autoCalculated: true,
                type: 'string',
                minLength: 4,
                maxLength: 4,
                label: 'EtherType',
                contentEncoding: StringContentEncodingEnum.HEX,
                decode: function (this: EthernetII): void {
                    this.instance.etherType.setValue(this.readBytes(12, 2).toString('hex').padStart(4, '0'))
                },
                encode: function (this: EthernetII): void {
                    if (this.instance.etherType.isUndefined()) return this.encodeOmittedEtherType(this.instance.etherType, 12)
                    const etherType: string = this.instance.etherType.getValue(UInt16ToHex(0x0000), (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    const typeBuffer: Buffer = Buffer.from(etherType, 'hex')
                    if (typeBuffer.length < 2) typeBuffer.fill(0, 0, 1)
                    this.writeBytes(12, typeBuffer.subarray(0, 2))
                }
            }
        }
    }
    }

    public readonly id: string = 'eth'

    public readonly name: string = 'Ethernet II'

    public readonly nickname: string = 'ETH'

    public readonly demuxProducers: DemuxProducer[] = [{field: 'etherType', namespace: 'ethertype', kind: 'string'}]

    //DLT_EN10MB = 1. Lets decode(packet, 1) dispatch to Ethernet by link type; heuristicFallback keeps
    //Ethernet as the default no-linktype root (its match() still succeeds when there is no parent).
    public readonly matchKeys: string[] = ['linktype:1']
    public readonly heuristicFallback: boolean = true

    public payloadEnd(): number | undefined {
        return this.ieee802dot3PayloadEnd(this.instance.etherType)
    }

    public match(): boolean {
        //Fewer bytes than the 14-octet header cannot be reproduced by these fields (encode always writes
        //a whole header): leave them to raw so they round-trip byte-exact.
        if (this.packet.length - this.startPos < 14) return false
        if (!this.prevCodecModule) return true
        //The payload of a tunnel that carries a bare Ethernet frame (heuristicParents)
        return this.followsHeuristicParent()
    }

    //Tunnels whose payload is a bare Ethernet frame: those with no inner protocol-type field always,
    //GENEVE and GRE when their Protocol Type is 0x6558 (Transparent Ethernet Bridging), as other types
    //route to IPv4/IPv6 (ethertype demux) or fall through to Raw rather than to a fabricated Ethernet
    //layer. MPLS keeps its payload as a field, so no layer follows it.
    public readonly heuristicParents: HeuristicParent[] = [
        'vxlan', 'trill', 'nvgre', 'qinq',
        {parent: 'gre', discriminator: {field: 'protocolType', value: UInt16ToHex(0x6558)}, required: true},
        {parent: 'geneve', discriminator: {field: 'protocolType', value: UInt16ToHex(0x6558)}, required: true}
    ]
}
