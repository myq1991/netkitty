import {ProtocolJSONSchema} from '../schema/ProtocolJSONSchema'
import {BaseHeader} from '../abstracts/BaseHeader'
import {StringContentEncodingEnum} from '../lib/StringContentEncodingEnum'
import {BufferToUInt16, BufferToUInt8} from '../helper/BufferToNumber'
import {UInt16ToBuffer, UInt8ToBuffer} from '../helper/NumberToBuffer'
import {BufferToHex} from '../helper/BufferToHex'
import {CodecModule} from '../types/CodecModule'
import {InternetChecksum} from '../helper/Checksum'
import {Trailer} from './Trailer'

export class ICMPv6 extends BaseHeader {

    /**
     * The ICMPv6 checksum over the pseudo-header and the message: this header and the layers written
     * after it (data given as a raw layer is part of it), a trailer not included, the checksum as zero
     * @param record whether to record that there is no IPv6 layer to calculate it over
     * @returns undefined when there is no IPv6 layer beneath
     * @protected
     */
    protected calculateIcmpv6Checksum(record: boolean = true): number | undefined {
        //The pseudo-header comes from the nearest IPv6 layer beneath (past extension headers or an
        //IPv6-in-IPv6 tunnel's outer header).
        let end: number = this.endPos
        for (const layer of this.codecModules.slice(this.codecModules.indexOf(this) + 1)) {
            if (!(layer instanceof Trailer)) end = Math.max(end, layer.endPos)
        }
        const message: Buffer = this.packet.subarray(this.startPos, end)
        const ip: CodecModule | undefined = this.nearestIPModule()
        const pseudoHeader: Buffer | undefined = ip && ip.id === 'ipv6' ? this.ipPseudoHeader(0x3a, message.length) : undefined
        if (!pseudoHeader) {
            if (record) this.recordError(this.instance.checksum.getPath(), 'Cannot compute ICMPv6 checksum: no IPv6 layer beneath ICMPv6')
            return undefined
        }
        return InternetChecksum(pseudoHeader, message)
    }

    public SCHEMA: ProtocolJSONSchema = {
        type: 'object',
        properties: {
            //Default 128: an Echo Request, whose body the encode below fills in when left out.
            type: {
                type: 'integer',
                label: 'Type',
                minimum: 0,
                maximum: 255,
                default: 128,
                decode: (): void => {
                    this.instance.type.setValue(BufferToUInt8(this.readBytes(0, 1)))
                },
                encode: (): void => {
                    //An Echo Request with no message body at all (absent, not empty — decode always sets it)
                    //carries Identifier 1 and Sequence Number 1, so a layer added with defaults is a ping.
                    if ([undefined, null].includes(this.instance.message.getValue()) && this.instance.type.getValue() === 128) {
                        this.instance.message.setValue('00010001')
                    }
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
                        if (given) {
                            const calculated: number | undefined = this.withOctetsZeroed(2, 2, (): number | undefined => this.calculateIcmpv6Checksum(false))
                            if (calculated !== undefined) this.warnIfGivenDiffers(this.instance.checksum, calculated)
                            return
                        }
                        const calculated: number = this.calculateIcmpv6Checksum(true) ?? 0
                        this.instance.checksum.setValue(calculated)
                        this.writeBytes(2, UInt16ToBuffer(calculated))
                    })
                }
            },
            message: {
                type: 'string',
                label: 'Message Body',
                contentEncoding: StringContentEncodingEnum.HEX,
                decode: (): void => {
                    const messageDataLength: number = this.packet.length - this.startPos - 4
                    this.instance.message.setValue(BufferToHex(this.readBytes(4, messageDataLength)))
                },
                encode: (): void => {
                    const messageHex: string = this.instance.message.getValue('')
                    this.instance.message.setValue(messageHex)
                    this.writeBytes(4, Buffer.from(messageHex, 'hex'))
                }
            }
        }
    }

    public id: string = 'icmpv6'

    public readonly matchKeys: string[] = ['ipproto:58']

    public readonly ipVersions: number[] = [6]

    public name: string = 'Internet Control Message Protocol v6'

    public nickname: string = 'ICMPv6'

    public match(): boolean {
        if (!this.prevCodecModule) return false
        return this.prevCodecModule.instance.nxt.getValue() === 0x3a
    }
}
