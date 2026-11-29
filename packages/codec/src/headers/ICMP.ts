import {ProtocolJSONSchema} from '../schema/ProtocolJSONSchema'
import {BaseHeader} from '../abstracts/BaseHeader'
import {CodecModule} from '../types/CodecModule'
import {BufferToUInt16, BufferToUInt8} from '../helper/BufferToNumber'
import {UInt16ToBuffer, UInt8ToBuffer} from '../helper/NumberToBuffer'
import {StringContentEncodingEnum} from '../lib/StringContentEncodingEnum'
import {BufferToHex} from '../helper/BufferToHex'
import {InternetChecksum} from '../helper/Checksum'
import {Trailer} from './Trailer'

export class ICMP extends BaseHeader {

    /**
     * The ICMP message: this header and the layers written after it (data given as a raw layer is part of
     * it), trailing bytes past the IP payload (a trailer) not included
     * @private
     */
    #message(): Buffer {
        let end: number = this.endPos
        for (const layer of this.codecModules.slice(this.codecModules.indexOf(this) + 1)) {
            if (!(layer instanceof Trailer)) end = Math.max(end, layer.endPos)
        }
        return this.packet.subarray(this.startPos, end)
    }

    public SCHEMA: ProtocolJSONSchema = {
        type: 'object',
        properties: {
            type: {
                type: 'integer',
                label: 'Type',
                minimum: 0,
                maximum: 255,
                decode: (): void => {
                    this.instance.type.setValue(BufferToUInt8(this.readBytes(0, 1)))
                },
                encode: (): void => {
                    const type: number = this.instance.type.getValue(0, (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    this.instance.type.setValue(type)
                    this.writeBytes(0, UInt8ToBuffer(type))
                }
            },
            code: {
                type: 'integer',
                label: 'Code',
                minimum: 0,
                maximum: 255,
                decode: (): void => {
                    this.instance.code.setValue(BufferToUInt8(this.readBytes(1, 1)))
                },
                encode: (): void => {
                    const code: number = this.instance.code.getValue(0, (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    this.instance.code.setValue(code)
                    this.writeBytes(1, UInt8ToBuffer(code))
                }
            },
            checksum: {
                type: 'integer',
                autoCalculated: true,
                label: 'Checksum',
                minimum: 0,
                maximum: 65535,
                decode: (): void => {
                    this.instance.checksum.setValue(BufferToUInt16(this.readBytes(2, 2)))
                },
                encode: (): void => {
                    const given: boolean = !this.isLeftOut(this.instance.checksum)
                    const checksum: number = given ? this.instance.checksum.getValue(0) : 0
                    this.instance.checksum.setValue(checksum)
                    this.writeBytes(2, UInt16ToBuffer(checksum))
                    //Over the whole message, once every layer is written (the checksum field as zero)
                    this.addPostPacketEncodeHandler((): void => {
                        const calculate: () => number = (): number => InternetChecksum(this.#message())
                        if (given) return this.warnIfGivenDiffers(this.instance.checksum, this.withOctetsZeroed(2, 2, calculate))
                        const calculated: number = calculate()
                        this.instance.checksum.setValue(calculated)
                        this.writeBytes(2, UInt16ToBuffer(calculated))
                    })
                }
            },
            ident: {
                type: 'number',
                label: 'Identifier (BE)',
                minimum: 0,
                maximum: 65535,
                decode: (): void => {
                    this.instance.ident.setValue(BufferToUInt16(this.readBytes(4, 2)))
                },
                encode: (): void => {
                    const ident: number = this.instance.ident.getValue(0, (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    this.instance.ident.setValue(ident)
                    this.writeBytes(4, UInt16ToBuffer(ident))
                }
            },
            seq: {
                type: 'number',
                label: 'Sequence Number (BE)',
                minimum: 0,
                maximum: 65535,
                decode: (): void => {
                    this.instance.seq.setValue(BufferToUInt16(this.readBytes(6, 2)))
                },
                encode: (): void => {
                    const seq: number = this.instance.seq.getValue(0, (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    this.instance.seq.setValue(seq)
                    this.writeBytes(6, UInt16ToBuffer(seq))
                }
            },
            message: {
                type: 'string',
                label: 'Message Body',
                contentEncoding: StringContentEncodingEnum.HEX,
                decode: (): void => {
                    const messageDataLength: number = this.packet.length - this.startPos - 8
                    this.instance.message.setValue(BufferToHex(this.readBytes(8, messageDataLength)))
                },
                encode: (): void => {
                    const messageHex: string = this.instance.message.getValue('')
                    this.instance.message.setValue(messageHex)
                    this.writeBytes(8, Buffer.from(messageHex, 'hex'))
                }
            }
        }
    }

    public id: string = 'icmp'

    public readonly matchKeys: string[] = ['ipproto:1']

    //ICMP is for IPv4 (ICMPv6 is a separate protocol, 58).
    public readonly ipVersions: number[] = [4]

    public name: string = 'Internet Control Message Protocol'

    public nickname: string = 'ICMP'

    public match(): boolean {
        if (!this.prevCodecModule) return false
        //Protocol 1 from the IPv4 header itself, or Next Header 1 from AH after an IPv4 header.
        if (this.prevCodecModule.instance.protocol.getValue() === 0x01) return true
        if (this.prevCodecModule.instance.nxt.getValue() !== 0x01) return false
        const ip: CodecModule | undefined = this.nearestIPModule()
        return !!ip && ip.id === 'ipv4'
    }

}
