import {ProtocolJSONSchema} from '../schema/ProtocolJSONSchema'
import {BaseHeader} from '../abstracts/BaseHeader'
import {HeuristicParent} from '../types/LayerGraph'
import {BufferToUInt8, BufferToUInt16} from '../helper/BufferToNumber'
import {HexToBuffer} from '../helper/HexToBuffer'
import {BufferToHex} from '../helper/BufferToHex'
import {UInt8ToBuffer, UInt16ToBuffer} from '../helper/NumberToBuffer'

enum TLSver {
    SSL_3_0 = 'SSL3.0',
    TLS_1_0 = 'TLS1.0',
    TLS_1_1 = 'TLS1.1',
    TLS_1_2 = 'TLS1.2',
    TLS_1_3 = 'TLS1.3',
}

/**
 * TLS Heartbeat protocol (RFC 6520) — a TLS/SSL record carrying a heartbeat, over TCP (heuristically, port
 * 443). This codec decodes the 5-octet TLS record header plus the HeartbeatMessage: an 8-bit Content Type
 * (`contentType`, offset 0, = 24 / 0x18 for Heartbeat), a 16-bit legacy Version (`version`, offset 1,
 * mapped to the labels SSL3.0 / TLS1.0 / TLS1.1 / TLS1.2 / TLS1.3 for 0x0300-0x0304, else 0), a 16-bit
 * record Length (`length`, offset 3), then the HeartbeatMessageType (`heartbeatType`, offset 5; 1
 * HeartbeatRequest, 2 HeartbeatResponse, else the numeric value), a 16-bit Payload Length (`payloadLength`,
 * offset 6), the payload (`payloadMessage`, offset 8, `payloadLength` octets, kept verbatim as hex) and
 * the trailing random Padding (`padding`, hex).
 *
 * Per RFC 6520 §4 the padding is at least 16 octets and fills the record after the type and payload, so its
 * length is derived as recordLength - 3 - payloadLength and preserved for a byte-exact re-encode. The
 * payload and padding are kept verbatim and lengths are written as given (left out, the record Length is
 * the octets after the record header and the Payload Length the payload's octet count), so a well-formed
 * record round-trips byte-for-byte. In the heuristic chain (`heuristicFallback`), match() requires a
 * Content Type of 0x18 and a recognized legacy Version (0x0300-0x0304).
 */
export class TLS_Heartbeat extends BaseHeader {
    public SCHEMA: ProtocolJSONSchema = {
        type: 'object',
        properties: {
            //Default 24 (heartbeat): the content type match() requires.
            contentType: {
                type: 'integer',
                label: 'Content Type',
                minimum: 0,
                maximum: 255,
                default: 24,
                decode: (): void => {
                    this.instance.contentType.setValue(BufferToUInt8(this.readBytes(0, 1)))
                },
                encode: (): void => {
                    const contentType: number = this.instance.contentType.getValue(0, (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    this.writeBytes(0, UInt8ToBuffer(contentType))
                }
            },
            version: {
                type: 'string',
                label: 'Version',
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
                            this.instance.version.setValue(0)
                        }
                    }
                },
                encode: (): void => {
                    const version: string = this.instance.version.getValue('0', (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    switch (version) {
                        case TLSver.SSL_3_0: {
                            this.writeBytes(1, UInt16ToBuffer(768))
                        }
                            break
                        case TLSver.TLS_1_0: {
                            this.writeBytes(1, UInt16ToBuffer(769))
                        }
                            break
                        case TLSver.TLS_1_1: {
                            this.writeBytes(1, UInt16ToBuffer(770))
                        }
                            break
                        case TLSver.TLS_1_2: {
                            this.writeBytes(1, UInt16ToBuffer(771))
                        }
                            break
                        case TLSver.TLS_1_3: {
                            this.writeBytes(1, UInt16ToBuffer(772))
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
            heartbeatType: {
                type: 'string',
                label: 'Heartbeat Type',
                minimum: 0,
                maximum: 255,
                decode: (): void => {
                    const heartbeatType: number = BufferToUInt8(this.readBytes(5, 1))
                    switch (heartbeatType) {
                        case 1: {
                            this.instance.heartbeatType.setValue('HeartbeatRequest')
                        }
                            break
                        case 2: {
                            this.instance.heartbeatType.setValue('HeartbeatResponse')
                        }
                            break
                        default: {
                            this.instance.heartbeatType.setValue(heartbeatType)
                        }
                    }
                },
                encode: (): void => {
                    const heartbeatType: string = this.instance.heartbeatType.getValue('0', (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    switch (heartbeatType) {
                        case 'HeartbeatRequest': {
                            this.writeBytes(5, UInt8ToBuffer(1))
                        }
                            break
                        case 'HeartbeatResponse': {
                            this.writeBytes(5, UInt8ToBuffer(2))
                        }
                            break
                        default: {
                            //Not a known name: a numeric type (what decode stores for an unnamed one).
                            const heartbeatType1: number = parseInt(heartbeatType)
                            const known: boolean = /^\d+$/.test(`${heartbeatType}`) && heartbeatType1 <= 255
                            if (!known) this.recordError(this.instance.heartbeatType.getPath(), `Unknown heartbeat type '${heartbeatType}', encoded as 0`, 'error')
                            this.writeBytes(5, UInt8ToBuffer(known ? heartbeatType1 : 0))
                        }
                    }
                }
            },
            payloadLength: {
                type: 'integer',
                autoCalculated: true,
                label: 'Payload Length',
                minimum: 0,
                maximum: 65535,
                decode: (): void => {
                    this.instance.payloadLength.setValue(BufferToUInt16(this.readBytes(6, 2)))
                },
                encode: (): void => {
                    //Computed right here, not after the layer: padding is placed after payloadLength octets.
                    const calculated: number = HexToBuffer(this.instance.payloadMessage.getValue('')).length
                    let payloadLength: number
                    if (!this.isLeftOut(this.instance.payloadLength)) {
                        payloadLength = this.instance.payloadLength.getValue(0)
                        this.warnIfGivenDiffers(this.instance.payloadLength, calculated)
                    } else {
                        payloadLength = calculated
                        if (payloadLength > 65535) {
                            this.recordError(this.instance.payloadLength.getPath(), 'Maximum value is 65535')
                            payloadLength = 65535
                        }
                        this.instance.payloadLength.setValue(payloadLength)
                    }
                    this.writeBytes(6, UInt16ToBuffer(payloadLength))
                }
            },
            payloadMessage: {
                type: 'string',
                contentEncoding: 'hex',
                label: 'Payload Message',
                decode: (): void => {
                    const payloadLength: number = this.instance.payloadLength.getValue(0, (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    const payloadMessage: string = BufferToHex(this.readBytes(8, payloadLength))
                    this.instance.payloadMessage.setValue(payloadMessage)
                },
                encode: (): void => {
                    //Left out, the message carries no payload (Payload Length 0 when computed).
                    const payloadMessage: string = this.instance.payloadMessage.getValue('', (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    this.writeBytes(8, HexToBuffer(payloadMessage))
                }

            },
            padding: {
                type: 'string',
                contentEncoding: 'hex',
                label: 'Padding',
                //RFC 6520 §4: HeartbeatMessage ends with random padding of at least 16 octets.
                //It fills the record after type(1)+payload_length(2)+payload, i.e.
                //paddingLength = recordLength - 3 - payloadLength. Preserving it is required both
                //for a faithful decode view and for a byte-exact re-encode.
                decode: (): void => {
                    const recordLength: number = this.instance.length.getValue(0)
                    const payloadLength: number = this.instance.payloadLength.getValue(0)
                    const paddingLength: number = recordLength - 3 - payloadLength
                    if (paddingLength <= 0) return
                    this.instance.padding.setValue(BufferToHex(this.readBytes(8 + payloadLength, paddingLength)))
                },
                encode: (): void => {
                    if (this.instance.padding.isUndefined()) return
                    const payloadLength: number = this.instance.payloadLength.getValue(0)
                    this.writeBytes(8 + payloadLength, HexToBuffer(this.instance.padding.getValue('')))
                }
            }

        }
    }
    public id: string = 'tls-heartbeat'
    public readonly matchKeys: string[] = ['tcpport:443']
    public readonly heuristicFallback: boolean = true

    //Records follow one another in a TCP segment: any TLS record may follow another
    public readonly heuristicParents: HeuristicParent[] = ['tls-handshake', 'tls-ccsp', 'tls-alert', 'tls-appdata', 'tls-heartbeat']
    public name: string = 'Transport Layer Security(Heartbeat Protocol)'
    public nickname: string = 'TLS-Heartbeat'

    public match(): boolean {
        if (!this.prevCodecModule) return false
        if (BufferToHex(this.readBytes(0, 1)) != '18') return false
        const version: number = BufferToUInt16(this.readBytes(1, 2))
        const validVersions: number[] = [768, 769, 770, 771, 772]
        return validVersions.includes(version)
    }
}