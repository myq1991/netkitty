import {ProtocolJSONSchema} from '../schema/ProtocolJSONSchema'
import {BaseHeader} from '../abstracts/BaseHeader'
import {HeuristicParent} from '../types/LayerGraph'
import {BufferToInt8, BufferToUInt16} from '../helper/BufferToNumber'
import {BufferToHex} from '../helper/BufferToHex'
import {UInt16ToBuffer, UInt8ToBuffer} from '../helper/NumberToBuffer'
import {HexToBuffer} from '../helper/HexToBuffer'

enum TLSver {
    SSL_3_0 = 'SSL3.0',
    TLS_1_0 = 'TLS1.0',
    TLS_1_1 = 'TLS1.1',
    TLS_1_2 = 'TLS1.2',
    TLS_1_3 = 'TLS1.3',
}

/**
 * TLS Application Data protocol — a TLS/SSL record carrying encrypted application payload, over TCP
 * (heuristically, port 443). This codec decodes the 5-octet TLS record header plus its body: an 8-bit
 * Content Type (`contentType`, offset 0, = 23 / 0x17 for Application Data), a 16-bit legacy Version
 * (`version`, offset 1, mapped to the labels SSL3.0 / TLS1.0 / TLS1.1 / TLS1.2 / TLS1.3 for 0x0300-0x0304,
 * else "0"), a 16-bit record Length (`length`, offset 3), and the ciphertext body (`appData`, offset 5,
 * `length` octets).
 *
 * The body is encrypted and opaque, so it is kept verbatim as `appData` hex (byte-perfect) and never
 * sub-decoded; the Length is written as given, and left out it is the body's octet count. Left out, the
 * body is a 28-octet AES-GCM record (explicit nonce, ciphertext, tag), so a record added with defaults
 * carries data. A well-formed record round-trips byte-for-byte. In the heuristic chain (`heuristicFallback`), match() requires a
 * Content Type of 0x17 and a recognized legacy Version (0x0300-0x0304).
 */
export class TLS_ApplicationData extends BaseHeader {
    public SCHEMA: ProtocolJSONSchema = {
        type: 'object',
        properties: {
            //Default 23 (application data): the content type match() requires.
            contentType: {
                type: 'integer',
                label: 'Content Type',
                minimum: 0,
                maximum: 255,
                default: 23,
                decode: (): void => {
                    this.instance.contentType.setValue(BufferToInt8(this.readBytes(0, 1)))

                },
                encode: (): void => {
                    const contentType: Buffer = UInt8ToBuffer(this.instance.contentType.getValue(0, (nodePath: string): void => this.recordError(nodePath, 'Not Found')))
                    this.writeBytes(0, contentType)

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
                    const version: number = BufferToUInt16(this.readBytes(1, 2))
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
            //Default a TLS 1.2 AES-GCM record: the 8-octet explicit nonce (sequence 1), 4 octets of
            //ciphertext and the 16-octet authentication tag. An empty record is legal, but tshark reads
            //a zero-length application data record as malformed.
            appData: {
                type: 'string',
                contentEncoding: 'hex',
                label: 'Encrypted Application Data',
                minimum: 0,
                maximum: 65535,
                default: '000000000000000146a8ea3d4c8c6c7b1b0fb2acf9e07e4dbbc1b0d6',
                decode: (): void => {
                    this.instance.appData.setValue(BufferToHex(this.readBytes(5, this.instance.length.getValue())))

                },
                encode: (): void => {
                    //Empty, the record carries no data (Length 0 when computed).
                    const appData: Buffer = HexToBuffer(this.instance.appData.getValue('', (nodePath: string): void => this.recordError(nodePath, 'Not Found')))
                    this.writeBytes(5, appData)
                }
            }
        }
    }
    public id: string = 'tls-appdata'
    public readonly matchKeys: string[] = ['tcpport:443']
    public readonly heuristicFallback: boolean = true

    //Records follow one another in a TCP segment: any TLS record may follow another
    public readonly heuristicParents: HeuristicParent[] = ['tls-handshake', 'tls-ccsp', 'tls-alert', 'tls-appdata', 'tls-heartbeat']
    public name: string = 'Transport Layer Security(Application Data Protocol)'
    public nickname: string = 'TLS-AppData'

    public match(): boolean {
        if (!this.prevCodecModule) return false
        if (BufferToHex(this.readBytes(0, 1)) != '17') return false
        const version: number = BufferToUInt16(this.readBytes(1, 2))
        const validVersions: number[] = [768, 769, 770, 771, 772]
        return validVersions.includes(version)
    }

}