import {ProtocolJSONSchema} from '../schema/ProtocolJSONSchema'
import {BaseHeader} from '../abstracts/BaseHeader'
import {StringContentEncodingEnum} from '../lib/StringContentEncodingEnum'
import {BufferToHex} from '../helper/BufferToHex'
import {HexToBuffer} from '../helper/HexToBuffer'

/**
 * The bytes a frame carries past the end its own length fields give: Ethernet padding up to the
 * 60-octet minimum frame, or a trailer a device appended. Decode puts them here when an IPv4 Total
 * Length, an IPv6 Payload Length or an 802.3 length ends before the captured frame does (see
 * BaseHeader.payloadEnd), so the layers above see only their own payload. The bytes are kept verbatim
 * as `data` hex.
 *
 * Encode writes nothing in layer order: the codec calls appendToPacket() once every packet-level
 * post-encode handler has run, so no computed length or checksum counts these bytes. Trailer layers
 * therefore always land at the end of the packet, in input order. Not a protocol
 * (`isProtocol = false`) and never chosen by decode dispatch (match() is always false): the codec
 * places it.
 */
export class Trailer extends BaseHeader {

    public readonly SCHEMA: ProtocolJSONSchema = {
        type: 'object',
        properties: {
            data: {
                type: 'string',
                label: 'Trailer',
                contentEncoding: StringContentEncodingEnum.HEX,
                decode: (): void => {
                    this.instance.data.setValue(BufferToHex(this.readBytes(0, this.packet.length - this.startPos)))
                },
                encode: (): void => {
                    //Written later by appendToPacket(), after the lengths and checksums are computed.
                }
            }
        }
    }

    public readonly id: string = 'trailer'

    public readonly name: string = 'Trailer'

    public readonly nickname: string = 'Trailer'

    public readonly isProtocol: boolean = false

    public match(): boolean {
        return false
    }

    /**
     * Write the trailer bytes at the current end of the packet. The codec calls this after every
     * packet-level post-encode handler, so none of them counted the bytes.
     * @param followsLayers true when the input placed other layers after this one: their bytes now
     *   come first, which is reported as a warning.
     */
    public appendToPacket(followsLayers: boolean): void {
        if (followsLayers) this.recordError(this.instance.data.getPath(), 'A trailer is written after every other layer, so the layers given after it come before it in the packet', 'warning')
        this.startPos = this.codecData.packetLength ?? this.codecData.packet.length
        const data: string = this.instance.data.getValue('').toString()
        if (data) this.writeBytes(0, HexToBuffer(data))
    }

}
