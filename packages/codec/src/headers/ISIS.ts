import {BaseHeader} from '../abstracts/BaseHeader'
import {ProtocolJSONSchema} from '../schema/ProtocolJSONSchema'
import {DemuxProducer} from '../types/DemuxProducer'
import {BufferToHex} from '../helper/BufferToHex'
import {HexToBuffer} from '../helper/HexToBuffer'
import {BufferToUInt8} from '../helper/BufferToNumber'
import {UInt8ToBuffer} from '../helper/NumberToBuffer'
import {StringContentEncodingEnum} from '../lib/StringContentEncodingEnum'

/**
 * IS-IS — Intermediate System to Intermediate System routing (ISO/IEC 10589), carried in an 802.3 frame
 * over LLC with DSAP/SSAP 0xFE. Every PDU opens with an 8-byte common header: the Intradomain Routing
 * Protocol Discriminator (0x83), a Length Indicator (the header length), a Version/Protocol Id Extension,
 * an ID Length, a 1-byte PDU Type (its low 5 bits; upper 3 reserved), a Version, a reserved byte and the
 * Maximum Area Addresses.
 *
 * The PDU-type-specific part (Hello / LSP / CSNP / PSNP fixed fields + TLVs) is kept verbatim as `body`
 * hex — it is rich and type-dependent — bounded by the captured bytes. PDU types: 15 L1 LAN Hello, 16
 * L2 LAN Hello, 17 Point-to-Point Hello, 18 L1 LSP, 20 L2 LSP, 24/25 L1/L2 CSNP, 26/27 L1/L2 PSNP. A
 * well-formed PDU round-trips byte-for-byte.
 */
export class ISIS extends BaseHeader {

    static #schemaCache: ProtocolJSONSchema | undefined

    public get SCHEMA(): ProtocolJSONSchema {
        return (ISIS.#schemaCache ??= ISIS.#buildSchema())
    }

    //Fixed header octets per PDU type: LAN Hellos and LSPs 27, the point-to-point Hello 20, CSNPs 33, PSNPs 17
    static readonly #HEADER_OCTETS: Record<number, number> = {15: 27, 16: 27, 17: 20, 18: 27, 20: 27, 24: 33, 25: 33, 26: 17, 27: 17}

    static #buildSchema(): ProtocolJSONSchema {
        return {
            type: 'object',
            summary: 'IS-IS type=${pduType}',
            properties: {
                //Default 0x83: the IS-IS Intradomain Routeing Protocol Discriminator match() requires.
                irpDiscriminator: {
                    ...this.fieldHex('irpDiscriminator', 0, 1, 'IRP Discriminator'),
                    default: '83',
                    encode: function (this: ISIS): void {
                        //An L1 LAN Hello with no body at all (absent, not empty — decode always sets it) is
                        //one from system 0000.0000.0001 on LAN 0000.0000.0001.01 (circuit type L1, holding
                        //time 30 s, priority 64, PDU length 42) with the Protocols Supported (IPv4), Area
                        //Addresses (49.0001) and IP Interface Address (10.0.0.1) TLVs (the Length Indicator
                        //left out is that of its 27-octet header) — so a layer added with defaults is a hello
                        //Wireshark reads as IS-IS.
                        if ([undefined, null].includes(this.instance.body.getValue()) && this.instance.pduType.getValue() === 15) {
                            this.instance.body.setValue('01000000000001001e002a40000000000001018101cc01040349000184040a000001')
                        }
                        this.writeBytes(0, HexToBuffer(this.instance.irpDiscriminator.getValue('00')))
                    }
                },
                //The octets of the fixed header, set by the PDU type (ISO/IEC 10589 9.5–9.13). Left out, that
                //of a known PDU type (0 for another one); given, written as given, with a warning when a known
                //type's differs.
                lengthIndicator: {
                    type: 'integer',
                    autoCalculated: true,
                    label: 'Length Indicator',
                    minimum: 0,
                    maximum: 255,
                    decode: function (this: ISIS): void {
                        this.instance.lengthIndicator.setValue(BufferToUInt8(this.readBytes(1, 1)))
                    },
                    encode: function (this: ISIS): void {
                        const calculated: number | undefined = ISIS.#HEADER_OCTETS[this.instance.pduType.getValue(0)]
                        const given: boolean = !this.isLeftOut(this.instance.lengthIndicator)
                        const lengthIndicator: number = given ? this.instance.lengthIndicator.getValue(0) : calculated ?? 0
                        this.instance.lengthIndicator.setValue(lengthIndicator)
                        this.writeBytes(1, UInt8ToBuffer(lengthIndicator))
                        if (given && calculated !== undefined) this.warnIfGivenDiffers(this.instance.lengthIndicator, calculated)
                    }
                },
                //Default 1, as ISO/IEC 10589 sets it in every PDU.
                versionProtocolIdExtension: {...this.fieldUInt('versionProtocolIdExtension', 2, 1, 'Version/Protocol Id Extension'), default: 1},
                idLength: this.fieldUInt('idLength', 3, 1, 'ID Length'),
                //Default 15: an L1 LAN Hello, whose body and Length Indicator `irpDiscriminator` fills in.
                pduType: {...this.fieldUInt('pduType', 4, 1, 'PDU Type'), default: 15},
                //Default 1, as ISO/IEC 10589 sets it in every PDU.
                version: {...this.fieldUInt('version', 5, 1, 'Version'), default: 1},
                reserved: this.fieldUInt('reserved', 6, 1, 'Reserved'),
                maximumAreaAddresses: this.fieldUInt('maximumAreaAddresses', 7, 1, 'Maximum Area Addresses'),
                //The PDU-type-specific fixed fields + TLVs, kept verbatim. Bounded by the captured bytes so
                //trailing 802.3 padding is left to RawData.
                body: {
                    type: 'string',
                    label: 'Body',
                    contentEncoding: StringContentEncodingEnum.HEX,
                    decode: function (this: ISIS): void {
                        const available: number = this.packet.length - this.startPos
                        this.instance.body.setValue(available > 8 ? BufferToHex(this.readBytes(8, available - 8)) : '')
                    },
                    encode: function (this: ISIS): void {
                        const body: string = this.instance.body.getValue('')
                        if (body) this.writeBytes(8, HexToBuffer(body))
                    }
                }
            }
        }
    }

    public readonly id: string = 'isis'

    public readonly name: string = 'Intermediate System to Intermediate System'

    public readonly nickname: string = 'IS-IS'

    public readonly matchKeys: string[] = ['llcsap:254']

    public match(): boolean {
        //An LLC child selected by DSAP 0xFE (254). Confirm the parent is LLC with DSAP 0xFE, the 0x83
        //discriminator, and the 8-byte common header.
        const prev: any = this.prevCodecModule
        if (!prev || prev.id !== 'llc') return false
        if (prev.instance.dsap.getValue(0) !== 0xfe) return false
        if (this.packet.length - this.startPos < 8) return false
        return this.readBytes(0, 1, true)[0] === 0x83
    }

    //A leaf for this slice — the type-specific fields and TLVs are kept verbatim.
    public readonly demuxProducers: DemuxProducer[] = []

}
