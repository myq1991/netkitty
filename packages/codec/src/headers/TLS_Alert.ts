import {ProtocolJSONSchema} from '../schema/ProtocolJSONSchema'
import {BaseHeader} from '../abstracts/BaseHeader'
import {HeuristicParent} from '../types/LayerGraph'
import {BufferToInt8, BufferToUInt16, BufferToUInt8} from '../helper/BufferToNumber'
import {UInt16ToBuffer, UInt8ToBuffer} from '../helper/NumberToBuffer'
import {BufferToHex} from '../helper/BufferToHex'
import {HexToBuffer} from '../helper/HexToBuffer'
import {StringContentEncodingEnum} from '../lib/StringContentEncodingEnum'

enum TLSver {
    SSL_3_0 = 'SSL3.0',
    TLS_1_0 = 'TLS1.0',
    TLS_1_1 = 'TLS1.1',
    TLS_1_2 = 'TLS1.2',
    TLS_1_3 = 'TLS1.3',
}

enum Description_type {
    code_0 = 'Close notify',
    code_10 = 'Unexpected message',
    code_20 = 'Bad record MAC',
    code_21 = 'Decryption failed',
    code_22 = 'Record overflow',
    code_30 = 'Decompression failure',
    code_40 = 'Handshake failure',
    code_41 = 'No certificate',
    code_42 = 'Bad certificate',
    code_43 = 'Unsupported certificate',
    code_44 = 'Certificate revoked',
    code_45 = 'Certificate expired',
    code_46 = 'Certificate unknown',
    code_47 = 'Illegal parameter',
    code_48 = 'Unknown CA (Certificate authority)',
    code_49 = 'Access denied',
    code_50 = 'Decode error',
    code_51 = 'Decrypt error',
    code_60 = 'Export restriction',
    code_70 = 'Protocol version',
    code_71 = 'Insufficient security',
    code_80 = 'Internal error',
    code_86 = 'Inappropriate fallback',
    code_90 = 'User canceled',
    code_100 = 'No renegotiation',
    code_110 = 'Unsupported extension',
    code_111 = 'Certificate unobtainable',
    code_112 = 'Unrecognized name',
    code_113 = 'Bad certificate status response',
    code_114 = 'Bad certificate hash value	 ',
    code_115 = 'Unknown PSK identity (used in TLS-PSK and TLS-SRP)',
    code_116 = 'Certificate required',
    code_120 = 'No application protocol',
    code_255 = 'Unknown (255)',
}

/**
 * TLS Alert protocol — a TLS/SSL record carrying an alert, over TCP (heuristically, port 443). This codec
 * decodes the 5-octet TLS record header followed by the 2-octet alert body: an 8-bit Content Type
 * (`contentType`, offset 0, = 21 for Alert), a 16-bit legacy Version (`version`, offset 1, mapped to the
 * labels SSL3.0 / TLS1.0 / TLS1.1 / TLS1.2 / TLS1.3 for 0x0300-0x0304, else "0"), a 16-bit record Length
 * (`length`, offset 3), then the AlertLevel (`levelType`, offset 5; 1 Warning, 2 Fatal, else the numeric
 * value) and the AlertDescription (`descriptionType`, offset 6; mapped to a named string for each defined
 * code — Close notify, Handshake failure, Bad certificate, … — else the numeric value).
 *
 * The Version, level and description are decoded to friendly labels and re-encoded back to their numeric
 * on-wire form, so a well-formed alert round-trips. In the heuristic chain (`heuristicFallback`), match()
 * requires a Content Type of 21 and a recognized legacy Version (0x0300-0x0304).
 */
export class TLS_Alert extends BaseHeader {

    //This record is an encrypted alert (see encryptedAlert)
    #encrypted: boolean = false
    public SCHEMA: ProtocolJSONSchema = {
        type: 'object',
        properties: {
            //Default 21 (alert): the content type match() requires.
            contentType: {
                type: 'integer',
                label: 'Content Type',
                minimum: 0,
                maximum: 65535,
                default: 21,
                decode: (): void => {
                    this.instance.contentType.setValue(BufferToUInt8(this.readBytes(0, 1)))
                },
                encode: (): void => {
                    const contentTyppe: number = this.instance.contentType.getValue(0, (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    this.writeBytes(0, UInt8ToBuffer(contentTyppe))
                }
            },
            version: {
                type: 'string',
                label: 'Legacy Version',
                //Closed set: decode stores one of these names, or '0' for an unrecognized version.
                enum: [...Object.values(TLSver), '0'],
                //Default TLS 1.2 (0x0303, also the record version of TLS 1.3): match() requires a known version.
                default: TLSver.TLS_1_2,
                minimum: 0,
                maximum: 65535,
                decode: (): void => {
                    this.instance.version.setValue(BufferToUInt16(this.readBytes(1, 2)))
                    const version: number = this.instance.version.getValue(0, (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    switch (version) {
                        case 768: {
                            this.instance.version.setValue(TLSver.SSL_3_0)
                        }
                            break
                        case 769: {
                            this.instance.version.setValue(TLSver.TLS_1_0)
                        }
                            break
                        case 770: {
                            this.instance.version.setValue(TLSver.TLS_1_1)
                        }
                            break
                        case 771: {
                            this.instance.version.setValue(TLSver.TLS_1_2)
                        }
                            break
                        case 772: {
                            this.instance.version.setValue(TLSver.TLS_1_3)
                        }
                            break
                        default: {
                            this.instance.version.setValue('0')
                        }
                    }
                },
                encode: (): void => {
                    const version: string = this.instance.version.getValue('0', (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    switch (version) {
                        case TLSver.SSL_3_0: {
                            const version: Buffer = UInt16ToBuffer(768)
                            this.writeBytes(1, version)
                        }
                            break
                        case TLSver.TLS_1_0: {
                            const version: Buffer = UInt16ToBuffer(769)
                            this.writeBytes(1, version)
                        }
                            break
                        case TLSver.TLS_1_1: {
                            const version: Buffer = UInt16ToBuffer(770)
                            this.writeBytes(1, version)
                        }
                            break
                        case TLSver.TLS_1_2: {
                            const version: Buffer = UInt16ToBuffer(771)
                            this.writeBytes(1, version)
                        }
                            break
                        case TLSver.TLS_1_3: {
                            const version: Buffer = UInt16ToBuffer(772)
                            this.writeBytes(1, version)
                        }
                            break
                        default: {
                            //'0' is what decode stores for an unrecognized version; anything else is not a version.
                            if (`${version}` !== '0') this.recordError(this.instance.version.getPath(), `Unknown TLS version '${version}', encoded as 0`, 'error')
                            this.writeBytes(1, UInt16ToBuffer(0))
                        }
                    }
                }
            },
            length: {
                type: 'integer',
                autoCalculated: true,
                label: 'Length',
                minimum: 0,
                maximum: 65535,
                decode: (): void => {
                    this.instance.length.setValue(BufferToUInt16(this.readBytes(3, 2)))
                },
                encode: (): void => {
                    const given: boolean = !this.isLeftOut(this.instance.length)
                    this.writeBytes(3, UInt16ToBuffer(given ? this.instance.length.getValue(0) : 0))
                    //The record payload: every octet this layer writes after the 5-octet record header.
                    this.addPostSelfEncodeHandler((): void => {
                        let length: number = this.length - 5
                        if (given) return this.warnIfGivenDiffers(this.instance.length, length)
                        if (length > 65535) {
                            this.recordError(this.instance.length.getPath(), 'Maximum value is 65535')
                            length = 65535
                        }
                        this.instance.length.setValue(length)
                        this.writeBytes(3, UInt16ToBuffer(length))
                    })
                }
            },
            //An alert is two octets; a record of another length is an encrypted alert (sent after
            //ChangeCipherSpec), kept whole and verbatim as Wireshark shows an Encrypted Alert, with no level
            //or description. Given, it is written in place of them.
            encryptedAlert: {
                type: 'string',
                contentEncoding: StringContentEncodingEnum.HEX,
                label: 'Encrypted Alert',
                decode: (): void => {
                    const length: number = this.instance.length.getValue(0)
                    this.#encrypted = length !== 2
                    if (!this.#encrypted) return
                    const available: number = Math.max(this.packet.length - this.startPos - 5, 0)
                    this.instance.encryptedAlert.setValue(BufferToHex(this.readBytes(5, Math.min(length, available))))
                },
                encode: (): void => {
                    //Present, empty included (a record cut right after its header), it stands in for the alert
                    const encrypted: unknown = this.instance.encryptedAlert.getValue()
                    this.#encrypted = encrypted !== undefined && encrypted !== null
                    if (this.#encrypted) this.writeBytes(5, HexToBuffer(String(encrypted)))
                }
            },
            levelType: {
                type: 'string',
                label: 'Alert Level Type ',
                minimum: 0,
                maximum: 255,
                decode: (): void => {
                    if (this.#encrypted) return
                    this.instance.levelType.setValue(BufferToUInt8(this.readBytes(5, 1)))
                    const type: number = this.instance.levelType.getValue(0, (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    switch (type) {
                        case 1: {
                            this.instance.levelType.setValue('Warning')
                        }
                            break
                        case 2: {
                            this.instance.levelType.setValue('Fatal')
                        }
                            break
                        default: {
                            this.instance.levelType.setValue(BufferToUInt8(this.readBytes(5, 1)))
                        }
                    }
                },
                encode: (): void => {
                    if (this.#encrypted) return
                    const type: string = this.instance.levelType.getValue('0', (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    switch (type) {
                        case 'Warning': {
                            const type: Buffer = UInt8ToBuffer(1)
                            this.writeBytes(5, type)
                        }
                            break
                        case 'Fatal': {
                            const type: Buffer = UInt8ToBuffer(2)
                            this.writeBytes(5, type)
                        }
                            break
                        default: {
                            //Not a known name: a numeric level (what decode stores for an unnamed one).
                            const type1: number = parseInt(type, 10)
                            if (!/^\d+$/.test(`${type}`) || type1 > 255) this.recordError(this.instance.levelType.getPath(), `Unknown alert level '${type}', encoded as 0`, 'error')
                            this.writeBytes(5, UInt8ToBuffer(/^\d+$/.test(`${type}`) && type1 <= 255 ? type1 : 0))
                        }
                    }
                }
            },
            descriptionType: {
                type: 'string',
                label: 'Alert Description Types',
                minimum: 0,
                maximum: 255,
                decode: (): void => {
                    if (this.#encrypted) return
                    this.instance.descriptionType.setValue(BufferToUInt8(this.readBytes(6, 1)))
                    const type: number = this.instance.descriptionType.getValue(0, (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    switch (type) {
                        case 0: {
                            this.instance.descriptionType.setValue(Description_type.code_0)
                        }
                            break
                        case 10: {
                            this.instance.descriptionType.setValue(Description_type.code_10)
                        }
                            break
                        case 20: {
                            this.instance.descriptionType.setValue(Description_type.code_20)
                        }
                            break
                        case 21: {
                            this.instance.descriptionType.setValue(Description_type.code_21)
                        }
                            break
                        case 22: {
                            this.instance.descriptionType.setValue(Description_type.code_22)
                        }
                            break
                        case 30: {
                            this.instance.descriptionType.setValue(Description_type.code_30)
                        }
                            break
                        case 40: {
                            this.instance.descriptionType.setValue(Description_type.code_40)
                        }
                            break
                        case 41: {
                            this.instance.descriptionType.setValue(Description_type.code_41)
                        }
                            break
                        case 42: {
                            this.instance.descriptionType.setValue(Description_type.code_42)
                        }
                            break
                        case 43: {
                            this.instance.descriptionType.setValue(Description_type.code_43)
                        }
                            break
                        case 44: {
                            this.instance.descriptionType.setValue(Description_type.code_44)
                        }
                            break
                        case 45: {
                            this.instance.descriptionType.setValue(Description_type.code_45)
                        }
                            break
                        case 46: {
                            this.instance.descriptionType.setValue(Description_type.code_46)
                        }
                            break
                        case 47: {
                            this.instance.descriptionType.setValue(Description_type.code_47)
                        }
                            break
                        case 48: {
                            this.instance.descriptionType.setValue(Description_type.code_48)
                        }
                            break
                        case 49: {
                            this.instance.descriptionType.setValue(Description_type.code_49)
                        }
                            break
                        case 50: {
                            this.instance.descriptionType.setValue(Description_type.code_50)
                        }
                            break
                        case 51: {
                            this.instance.descriptionType.setValue(Description_type.code_51)
                        }
                            break
                        case 60: {
                            this.instance.descriptionType.setValue(Description_type.code_60)
                        }
                            break
                        case 70: {
                            this.instance.descriptionType.setValue(Description_type.code_70)
                        }
                            break
                        case 71: {
                            this.instance.descriptionType.setValue(Description_type.code_71)
                        }
                            break
                        case 80: {
                            this.instance.descriptionType.setValue(Description_type.code_80)
                        }
                            break
                        case 86: {
                            this.instance.descriptionType.setValue(Description_type.code_86)
                        }
                            break
                        case 90: {
                            this.instance.descriptionType.setValue(Description_type.code_90)
                        }
                            break
                        case 100: {
                            this.instance.descriptionType.setValue(Description_type.code_100)
                        }
                            break
                        case 110: {
                            this.instance.descriptionType.setValue(Description_type.code_110)
                        }
                            break
                        case 111: {
                            this.instance.descriptionType.setValue(Description_type.code_111)
                        }
                            break
                        case 112: {
                            this.instance.descriptionType.setValue(Description_type.code_112)
                        }
                            break
                        case 113: {
                            this.instance.descriptionType.setValue(Description_type.code_113)
                        }
                            break
                        case 114: {
                            this.instance.descriptionType.setValue(Description_type.code_114)
                        }
                            break
                        case 115: {
                            this.instance.descriptionType.setValue(Description_type.code_115)
                        }
                            break
                        case 116: {
                            this.instance.descriptionType.setValue(Description_type.code_116)
                        }
                            break
                        case 120: {
                            this.instance.descriptionType.setValue(Description_type.code_120)
                        }
                            break
                        case 255: {
                            this.instance.descriptionType.setValue(Description_type.code_255)
                        }
                            break
                        default: {
                            this.instance.descriptionType.setValue(BufferToUInt8(this.readBytes(6, 1)))
                        }
                    }
                },
                encode: (): void => {
                    if (this.#encrypted) return
                    const type: string = this.instance.descriptionType.getValue('0', (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    switch (type) {
                        case Description_type.code_0: {
                            const type: Buffer = UInt8ToBuffer(0)
                            this.writeBytes(6, type)
                        }
                            break
                        case Description_type.code_10: {
                            const type: Buffer = UInt8ToBuffer(10)
                            this.writeBytes(6, type)
                        }
                            break
                        case Description_type.code_20: {
                            const type: Buffer = UInt8ToBuffer(20)
                            this.writeBytes(6, type)
                        }
                            break
                        case Description_type.code_21: {
                            const type: Buffer = UInt8ToBuffer(21)
                            this.writeBytes(6, type)
                        }
                            break
                        case Description_type.code_22: {
                            const type: Buffer = UInt8ToBuffer(22)
                            this.writeBytes(6, type)
                        }
                            break
                        case Description_type.code_30: {
                            const type: Buffer = UInt8ToBuffer(30)
                            this.writeBytes(6, type)
                        }
                            break
                        case Description_type.code_40: {
                            const type: Buffer = UInt8ToBuffer(40)
                            this.writeBytes(6, type)
                        }
                            break
                        case Description_type.code_41: {
                            const type: Buffer = UInt8ToBuffer(41)
                            this.writeBytes(6, type)
                        }
                            break
                        case Description_type.code_42: {
                            const type: Buffer = UInt8ToBuffer(42)
                            this.writeBytes(6, type)
                        }
                            break
                        case Description_type.code_43: {
                            const type: Buffer = UInt8ToBuffer(43)
                            this.writeBytes(6, type)
                        }
                            break
                        case Description_type.code_44: {
                            const type: Buffer = UInt8ToBuffer(44)
                            this.writeBytes(6, type)
                        }
                            break
                        case Description_type.code_45: {
                            const type: Buffer = UInt8ToBuffer(45)
                            this.writeBytes(6, type)
                        }
                            break
                        case Description_type.code_46: {
                            const type: Buffer = UInt8ToBuffer(46)
                            this.writeBytes(6, type)
                        }
                            break
                        case Description_type.code_47: {
                            const type: Buffer = UInt8ToBuffer(47)
                            this.writeBytes(6, type)
                        }
                            break
                        case Description_type.code_48: {
                            const type: Buffer = UInt8ToBuffer(48)
                            this.writeBytes(6, type)
                        }
                            break
                        case Description_type.code_49: {
                            const type: Buffer = UInt8ToBuffer(49)
                            this.writeBytes(6, type)
                        }
                            break
                        case Description_type.code_50: {
                            const type: Buffer = UInt8ToBuffer(50)
                            this.writeBytes(6, type)
                        }
                            break
                        case Description_type.code_51: {
                            const type: Buffer = UInt8ToBuffer(51)
                            this.writeBytes(6, type)
                        }
                            break
                        case Description_type.code_60: {
                            const type: Buffer = UInt8ToBuffer(60)
                            this.writeBytes(6, type)
                        }
                            break
                        case Description_type.code_70: {
                            const type: Buffer = UInt8ToBuffer(70)
                            this.writeBytes(6, type)
                        }
                            break
                        case Description_type.code_71: {
                            const type: Buffer = UInt8ToBuffer(71)
                            this.writeBytes(6, type)
                        }
                            break
                        case Description_type.code_80: {
                            const type: Buffer = UInt8ToBuffer(80)
                            this.writeBytes(6, type)
                        }
                            break
                        case Description_type.code_86: {
                            const type: Buffer = UInt8ToBuffer(86)
                            this.writeBytes(6, type)
                        }
                            break
                        case Description_type.code_90: {
                            const type: Buffer = UInt8ToBuffer(90)
                            this.writeBytes(6, type)
                        }
                            break
                        case Description_type.code_100: {
                            const type: Buffer = UInt8ToBuffer(100)
                            this.writeBytes(6, type)
                        }
                            break
                        case Description_type.code_110: {
                            const type: Buffer = UInt8ToBuffer(110)
                            this.writeBytes(6, type)
                        }
                            break
                        case Description_type.code_111: {
                            const type: Buffer = UInt8ToBuffer(111)
                            this.writeBytes(6, type)
                        }
                            break
                        case Description_type.code_112: {
                            const type: Buffer = UInt8ToBuffer(112)
                            this.writeBytes(6, type)
                        }
                            break
                        case Description_type.code_113: {
                            const type: Buffer = UInt8ToBuffer(113)
                            this.writeBytes(6, type)
                        }
                            break
                        case Description_type.code_114: {
                            const type: Buffer = UInt8ToBuffer(114)
                            this.writeBytes(6, type)
                        }
                            break
                        case Description_type.code_115: {
                            const type: Buffer = UInt8ToBuffer(115)
                            this.writeBytes(6, type)
                        }
                            break
                        case Description_type.code_116: {
                            const type: Buffer = UInt8ToBuffer(116)
                            this.writeBytes(6, type)
                        }
                            break
                        case Description_type.code_120: {
                            const type: Buffer = UInt8ToBuffer(120)
                            this.writeBytes(6, type)
                        }
                            break
                        case Description_type.code_255: {
                            const type: Buffer = UInt8ToBuffer(255)
                            this.writeBytes(6, type)
                        }
                            break
                        default: {
                            //Not a known name: a numeric description (what decode stores for an unnamed one).
                            const type1: number = parseInt(type, 10)
                            const known: boolean = /^\d+$/.test(`${type}`) && type1 <= 255
                            if (!known) this.recordError(this.instance.descriptionType.getPath(), `Unknown alert description '${type}', encoded as 0`, 'error')
                            const type2: Buffer = UInt8ToBuffer(known ? type1 : 0)
                            this.writeBytes(6, type2)
                        }
                    }
                }
            }


        }
    }
    public id: string = 'tls-alert'
    public readonly matchKeys: string[] = ['tcpport:443']
    public readonly heuristicFallback: boolean = true

    //Records follow one another in a TCP segment: any TLS record may follow another
    public readonly heuristicParents: HeuristicParent[] = ['tls-handshake', 'tls-ccsp', 'tls-alert', 'tls-appdata', 'tls-heartbeat']
    public name: string = 'Transport Layer Security(Alert Protocol)'
    public nickname: string = 'TLS-Alert'

    public match(): boolean {
        if (!this.prevCodecModule) return false
        const type: number = BufferToInt8(this.readBytes(0, 1))
        if (type != 21) return false
        const version: number = BufferToUInt16(this.readBytes(1, 2))
        const validVersions: number[] = [768, 769, 770, 771, 772]
        return validVersions.includes(version)
    }
}
