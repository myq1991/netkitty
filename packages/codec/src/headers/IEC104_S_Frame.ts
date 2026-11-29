import {ProtocolJSONSchema} from '../schema/ProtocolJSONSchema'
import {BufferToUInt8} from '../helper/BufferToNumber'
import {BufferToHex} from '../helper/BufferToHex'
import {HexToBuffer} from '../helper/HexToBuffer'
import {BaseHeader} from '../abstracts/BaseHeader'
import {HeuristicParent} from '../types/LayerGraph'
import {CodecModule} from '../types/CodecModule'
import {UInt8ToBuffer} from '../helper/NumberToBuffer'


/**
 * IEC 60870-5-104 S-format APCI — the "Supervisory" frame of IEC 104, which rides on TCP port 2404. Every
 * IEC 104 APDU begins with a 6-octet APCI: an 8-bit Start byte (`startByte`, offset 0, always 0x68 / 104),
 * an 8-bit APDU Length (`apduLength`, offset 1, the octet count that follows), and a 4-octet Control Field
 * (`controlField`, offset 2, kept verbatim as hex — the authoritative bytes). This codec covers the
 * S-format APDU, which carries no ASDU and exists only to acknowledge received I-frames: it additionally
 * exposes, read-only, the 15-bit Receive Sequence Number N(R) (`rxSequence`, decoded from control octets
 * 3-4 as a little-endian value right-shifted by 1) and an `apciType` label derived from the control-format
 * bits (set to "S-Format").
 *
 * `rxSequence` and `apciType` are display projections over the same bytes; `controlField` stays the encode
 * authority, so a captured frame round-trips byte-for-byte. In the heuristic chain (`heuristicFallback`),
 * match() requires a TCP peer on port 2404, a Start byte of 104, and the control format bits to select
 * S-format.
 */
export class IEC104_S_Frame extends BaseHeader {
    public SCHEMA: ProtocolJSONSchema = {
        type: 'object',
        properties: {
            //Default 0x68: the start byte of every IEC 104 APDU, and what match() requires.
            startByte: {
                type: 'integer',
                label: 'Start Byte',
                minimum: 0,
                maximum: 255,
                default: 104,
                decode: (): void => {
                    this.instance.startByte.setValue(BufferToUInt8(this.readBytes(0, 1)))
                },
                encode: (): void => {
                    this.writeBytes(0, UInt8ToBuffer(this.instance.startByte.getValue(0, (nodePath: string): void => this.recordError(nodePath, 'Not Found'))))
                }
            },
            //The octet count after this field (the 4-octet control field). Written as given; left out,
            //it is what this layer writes after it.
            apduLength: {
                type: 'integer',
                autoCalculated: true,
                label: 'APDU Length',
                minimum: 0,
                maximum: 255,
                decode: (): void => {
                    const apduLength: number = BufferToUInt8(this.readBytes(1, 1))
                    this.instance.apduLength.setValue(apduLength)
                    //The octets after the length field: fewer than it counts means the APDU is cut short
                    //(at the end of the capture or of the TCP segment) or the length is wrong.
                    const present: number = Math.max(this.packet.length - this.startPos - 2, 0)
                    if (apduLength > present) this.recordError(this.instance.apduLength.getPath(), `APDU length ${apduLength} is more than the ${present} octets after it`)
                },
                encode: (): void => {
                    if (!this.isLeftOut(this.instance.apduLength)) {
                        this.writeBytes(1, UInt8ToBuffer(this.instance.apduLength.getValue(0)))
                        this.addPostSelfEncodeHandler((): void => this.warnIfGivenDiffers(this.instance.apduLength, this.length - 2))
                        return
                    }
                    this.writeBytes(1, UInt8ToBuffer(0))
                    this.addPostSelfEncodeHandler((): void => {
                        let apduLength: number = this.length - 2
                        if (apduLength > 255) {
                            this.recordError(this.instance.apduLength.getPath(), 'Maximum value is 255')
                            apduLength = 255
                        }
                        this.instance.apduLength.setValue(apduLength)
                        this.writeBytes(1, UInt8ToBuffer(apduLength))
                    })
                }
            },
            //Default 01000000: the S-format bits match() requires, acknowledging N(R) 0.
            controlField: {
                type: 'string',
                contentEncoding: 'hex',
                label: 'Control Field',
                default: '01000000',
                decode: (): void => {
                    this.instance.controlField.setValue(BufferToHex(this.readBytes(2, 4)))
                },
                encode: (): void => {
                    this.writeBytes(2, HexToBuffer(this.instance.controlField.getValue('01000000', (nodePath: string): void => this.recordError(nodePath, 'Not Found'))))
                }
            },
            //Receive sequence number N(R): a 15-bit value in control octets 3-4, stored
            //little-endian and left-shifted by 1. Exposed read-only for analysis (S-frames exist
            //precisely to acknowledge this sequence number); controlField holds the authoritative bytes.
            rxSequence: {
                type: 'integer',
                readOnly: true,
                label: 'Rx Sequence Number N(R)',
                decode: (): void => {
                    this.instance.rxSequence.setValue(this.readBytes(4, 2).readUInt16LE() >> 1)
                }
            },
            apciType: {
                type: 'string',
                label: 'APCI Type',
                decode: (): void => {
                    const controlType: number = this.readBits(2, 1, 7, 1)
                    switch (controlType) {
                        case 1: {
                            this.instance.apciType.setValue('S-Format')
                        }
                            break
                        default: {
                            this.recordError(this.instance.apciType.getPath(), 'Illegal acpiType!')
                            this.instance.apciType.setValue(controlType)
                        }
                    }
                },
                encode: (): void => {
                    const controlType: string = this.instance.apciType.getValue('S-Format', (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    switch (controlType) {
                        case 'S-Format': {
                            this.writeBits(2, 1, 7, 1, 1)
                        }
                            break
                        default: {
                            //Not the label: the raw format bit decode stores for an illegal frame (0/1).
                            const formatBit: number = /^[01]$/.test(`${controlType}`) ? Number(controlType) : NaN
                            if (formatBit !== 0 && formatBit !== 1) this.recordError(this.instance.apciType.getPath(), `Unknown APCI type '${controlType}', encoded as S-Format`, 'error')
                            this.writeBits(2, 1, 7, 1, formatBit === 0 ? 0 : 1)
                        }
                    }
                }
            }
        }
    }
    public id: string = 'IEC104_S_Frame'
    public readonly matchKeys: string[] = ['tcpport:2404']
    public readonly heuristicFallback: boolean = true

    //APDUs follow one another in a TCP segment: any I, S or U frame may follow another (its match() still
    //requires TCP port 2404 beneath)
    public readonly heuristicParents: HeuristicParent[] = ['IEC104_I_Frame', 'IEC104_S_Frame', 'IEC104_U_Frame']
    public name: string = 'IEC 60870-5-104'
    public nickname: string = 'iec60870_104'

    public match(): boolean {
        if (!this.prevCodecModules) return false
        //IEC 104 always rides on TCP port 2404 (see IEC104_I_Frame.match for rationale).
        if (!this.prevCodecModules.some((module: CodecModule): boolean =>
            module.id === 'tcp' && (module.instance.srcport.getValue() === 2404 || module.instance.dstport.getValue() === 2404))) return false
        if (BufferToUInt8(this.readBytes(0, 1)) != 104) return false
        const type: number = this.readBits(2, 1, 6, 2)
        switch (type) {
            case 1: {
                return true
            }
            default: {
                return false
            }
        }
    };
}