import {ProtocolJSONSchema} from '../schema/ProtocolJSONSchema'
import {BaseHeader} from '../abstracts/BaseHeader'
import TLV from 'node-tlv'
import {HexToUInt16} from '../helper/HexToNumber'
import {UInt16ToBERHex} from '../helper/NumberToBERHex'
import {UInt16ToHex, UInt32ToHex, UInt8ToHex} from '../helper/NumberToHex'
import {StringContentEncodingEnum} from '../lib/StringContentEncodingEnum'
import {BufferToUInt16, BufferToUInt32, BufferToUInt64, BufferToUInt8} from '../helper/BufferToNumber'
import {BufferToHex} from '../helper/BufferToHex'
import {UInt16ToBuffer} from '../helper/NumberToBuffer'
import {BERElement, MalformedBER, ReadBERElement, ReadBERElements, MinimalBERLengthOctets} from '../lib/BERElement'

type ASDUItem = {
    svID: string
    dataSet?: string
    smpCnt: number
    confRev: number
    refrTm?: string
    smpSynch: number
    smpRate?: number
    sample: string
    smpMod?: number
}

export class IEC61850SampledValues extends BaseHeader {

    protected TLVInstance: TLV

    protected TLVChild: TLV[] = []

    //Content octets encode writes for the fixed-width ASDU attributes: smpCnt [2], confRev [3], refrTm [4],
    //smpSynch [5], smpRate [6] and smpMod [8]
    static readonly #ASDU_WIDTHS: ReadonlyMap<number, number> = new Map([[0x82, 2], [0x83, 4], [0x84, 8], [0x85, 1], [0x86, 2], [0x88, 2]])

    /**
     * Why the savPdu cannot be rebuilt from its fields as captured, or undefined when it can. Encode writes
     * one savPdu (60) filling Length, holding noASDU (80) then seqASDU (a2); each ASDU (30) holds its
     * attributes svID [0] to smpMod [8] in order, each at most once, the fixed-width ones at their width.
     * The optional security [1] is not decoded. A long-form length where the short form would do is legal
     * BER, but node-tlv writes every length minimal, so such a savPdu is kept raw too.
     * Called once the BER is well-formed.
     * @param buffer the savPdu region Length bounds
     */
    static #unexpectedElement(buffer: Buffer): string | undefined {
        const hex: (tag: number) => string = (tag: number): string => tag.toString(16).padStart(2, '0')
        const savPdu: BERElement | undefined = ReadBERElement(buffer, 0)
        if (!savPdu || savPdu.tag !== 0x60) return `the savPdu tag is ${savPdu ? hex(savPdu.tag) : 'missing'}, not 60`
        if (savPdu.end !== buffer.length) return `${buffer.length - savPdu.end} octets follow the savPdu`
        const longForm: (element: BERElement, what: string) => string | undefined = (element: BERElement, what: string): string | undefined => element.lengthOctets !== MinimalBERLengthOctets(element.value.length) ? `the ${what} (${hex(element.tag)}) length takes ${element.lengthOctets} octets where ${MinimalBERLengthOctets(element.value.length)} do` : undefined
        const savPduForm: string | undefined = longForm(savPdu, 'savPdu')
        if (savPduForm) return savPduForm
        const children: BERElement[] = ReadBERElements(savPdu.value)
        if (children.length !== 2 || children[0].tag !== 0x80 || children[1].tag !== 0xa2) return `the savPdu elements ${children.map((child: BERElement): string => hex(child.tag)).join(' ')} are not noASDU (80) then seqASDU (a2)`
        const childForm: string | undefined = longForm(children[0], 'noASDU') ?? longForm(children[1], 'seqASDU')
        if (childForm) return childForm
        const noASDU: string = children[0].value.toString('hex')
        const noASDUEncoded: string = UInt16ToBERHex(HexToUInt16(noASDU))
        if (noASDU !== noASDUEncoded) return `noASDU content ${noASDU} re-encodes as ${noASDUEncoded}`
        for (const asdu of ReadBERElements(children[1].value)) {
            if (asdu.tag !== 0x30) return `the ASDU tag is ${hex(asdu.tag)}, not 30`
            const asduForm: string | undefined = longForm(asdu, 'ASDU')
            if (asduForm) return asduForm
            const attributes: BERElement[] = ReadBERElements(asdu.value)
            if (!attributes.length) return 'an ASDU has no attributes'
            let previous: number = -1
            for (const attribute of attributes) {
                if (attribute.tag < 0x80 || attribute.tag > 0x88 || attribute.tag <= previous) return `ASDU element ${hex(attribute.tag)} is not an ASDU attribute, or is repeated or out of order`
                previous = attribute.tag
                const attributeForm: string | undefined = longForm(attribute, 'ASDU attribute')
                if (attributeForm) return attributeForm
                const width: number | undefined = IEC61850SampledValues.#ASDU_WIDTHS.get(attribute.tag)
                if (width !== undefined && attribute.value.length !== width) return `ASDU element ${hex(attribute.tag)} has ${attribute.value.length} content octets, not ${width}`
            }
        }
        return undefined
    }

    /**
     * The text of a VisibleString attribute. An octet above 0x7f is no VisibleString character; it is kept
     * (latin1, which encode writes back as the same octet) rather than losing its top bit, and recorded
     * @param content
     * @param path
     */
    #visibleString(content: Buffer, path: string): string {
        const invalid: number = content.findIndex((octet: number): boolean => octet > 0x7f)
        if (invalid >= 0) this.recordError(path, `Octet 0x${content[invalid].toString(16)} at ${invalid} is not a VisibleString character`, 'warning')
        return content.toString('latin1')
    }

    /**
     * True when decode preserved an unparsed raw svPdu region and the caller has not
     * supplied any structured PDU content. In that state encode re-emits the raw bytes
     * verbatim (faithful passthrough of a malformed capture); the moment a structured
     * field is set, this turns false and encode rebuilds the PDU from fields instead.
     */
    protected svPduRawFallbackActive(): boolean {
        if (this.instance.svPdu.raw.isUndefined()) return false
        if (!this.instance.svPdu.raw.getValue('')) return false
        if (!this.instance.svPdu.noASDU.isUndefined()) return false
        const seqASDU: any = this.instance.svPdu.seqASDU.isUndefined() ? [] : this.instance.svPdu.seqASDU.getValue([])
        return !Array.isArray(seqASDU) || seqASDU.length === 0
    }

    public SCHEMA: ProtocolJSONSchema = {
        type: 'object',
        properties: {
            appid: {
                type: 'integer',
                minimum: 0,
                maximum: 65535,
                label: 'APPID',
                decode: (): void => {
                    this.instance.appid.setValue(BufferToUInt16(this.readBytes(0, 2)))
                },
                encode: (): void => {
                    const APPID: number = this.instance.appid.getValue(0, (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    this.instance.appid.setValue(APPID)
                    this.writeBytes(0, UInt16ToBuffer(APPID))
                }
            },
            length: {
                type: 'integer',
                autoCalculated: true,
                label: 'Length',
                decode: (): void => {
                    this.instance.length.setValue(BufferToUInt16(this.readBytes(2, 2)))
                },
                encode: (): void => {
                    if (!this.isLeftOut(this.instance.length)) {
                        const length: number = this.instance.length.getValue(0)
                        this.instance.length.setValue(length)
                        this.writeBytes(2, UInt16ToBuffer(length))
                    } else {
                        this.addPostSelfEncodeHandler((): void => {
                            const finalLength: number = parseInt(this.instance.length.getValue().toString())
                            this.writeBytes(2, UInt16ToBuffer(finalLength))
                        })
                    }
                }
            },
            reserved1: {
                type: 'object',
                label: 'Reserved1',
                properties: {
                    simulated: {
                        type: 'boolean',
                        label: 'Simulated',
                        decode: (): void => {
                            this.instance.reserved1.simulated.setValue(!!this.readBits(4, 2, 0, 1))
                        },
                        encode: (): void => {
                            const simulated: boolean = !!this.instance.reserved1.simulated.getValue()
                            this.writeBits(4, 2, 0, 1, simulated ? 1 : 0)
                        }
                    },
                    reserved: {
                        type: 'number',
                        minimum: 0,
                        maximum: 32767,
                        label: 'Reserved',
                        decode: (): void => {
                            this.instance.reserved1.reserved.setValue(this.readBits(4, 2, 1, 15))
                        },
                        encode: (): void => {
                            const reserved: number = this.instance.reserved1.reserved.getValue(0)
                            this.writeBits(4, 2, 1, 15, reserved)
                        }
                    }
                }
            },
            reserved2: {
                type: 'object',
                label: 'Reserved2',
                properties: {
                    reserved: {
                        type: 'number',
                        minimum: 0,
                        maximum: 65535,
                        label: 'Reserved',
                        decode: (): void => {
                            this.instance.reserved2.reserved.setValue(this.readBits(6, 2, 0, 16))
                        },
                        encode: (): void => {
                            const reserved: number = this.instance.reserved2.reserved.getValue(0)
                            this.writeBits(6, 2, 0, 16, reserved)
                        }
                    }
                }
            },
            svPdu: {
                type: 'object',
                label: 'Sampled Values PDU',
                decode: (): void => {
                    this.instance.svPdu.setValue({})
                    //Decode must never throw (error-accumulation contract): a truncated or
                    //non-standard SV PDU whose BER cannot be parsed is recorded as an error.
                    const buffer: Buffer = this.readBytes(8, (this.instance.length.getValue()) - 8)
                    try {
                        const svPduTLV: TLV = TLV.parse(buffer)
                        //node-tlv clips an element that runs past the octets available instead of failing,
                        //so a savPdu truncated by Length decoded with a shortened last field and lost
                        //octets on re-encode. Only BER that fills Length exactly is parsed into fields.
                        const malformed: string | undefined = MalformedBER(buffer) ?? IEC61850SampledValues.#unexpectedElement(buffer)
                        if (malformed) throw new Error(malformed)
                        this.TLVInstance = svPduTLV
                        this.TLVChild = this.TLVInstance.getChild()
                    } catch (e) {
                        this.TLVChild = []
                        //Surface the bytes we could not parse as a visible `raw` field rather than
                        //an empty-looking PDU, so a capture analyst SEES the malformed region (and
                        //so encode can reproduce it verbatim).
                        this.instance.svPdu.raw.setValue(BufferToHex(buffer))
                        this.recordError(this.instance.svPdu.getPath(), `Failed to parse Sampled Values PDU: ${(e as Error).message}`)
                    }
                },
                encode: (): void => {
                    if (this.svPduRawFallbackActive()) {
                        //Re-emit the unparsed bytes exactly as captured. length is preserved as
                        //decoded (it may itself be inconsistent in a malformed frame — reproducing
                        //the original bytes means keeping it).
                        const rawBuffer: Buffer = Buffer.from(this.instance.svPdu.raw.getValue().toString(), 'hex')
                        this.writeBytes(8, rawBuffer)
                        if (!this.isLeftOut(this.instance.length)) return
                        this.instance.length.setValue(8 + rawBuffer.length)
                        return
                    }
                    let buffer: Buffer = Buffer.from([])
                    this.TLVChild.forEach((TLVItem: TLV): Buffer => buffer = Buffer.concat([buffer, TLVItem.bTag, TLVItem.bLength, TLVItem.bValue]))
                    const svPduTLV: TLV = new TLV(0x60, buffer)
                    const svPduBuffer: Buffer = Buffer.concat([svPduTLV.bTag, svPduTLV.bLength, svPduTLV.bValue])
                    this.writeBytes(8, svPduBuffer)
                    /**
                     * Update the length only if it is not set
                     * Update length(APPID's length + Length's length + Reserved1's length + Reserved2's length + svPdu's length)
                     */
                    if (!this.isLeftOut(this.instance.length)) return
                    this.instance.length.setValue(2 + 2 + 2 + 2 + svPduBuffer.length)
                },
                properties: {
                    noASDU: {
                        type: 'integer',
                        minimum: 0,
                        maximum: 65535,
                        label: 'Number of ASDU',
                        decode: (): void => {
                            const noASDUTLV: TLV | undefined = this.TLVChild.find((tlv: TLV): boolean => tlv.getTag('number') === 0x80)
                            if (!noASDUTLV) return this.recordError(this.instance.svPdu.noASDU.getPath(), 'Not Found')
                            const noASDUNum: number = HexToUInt16(noASDUTLV.getValue('hex'))
                            if (!noASDUNum) this.recordError(this.instance.svPdu.noASDU.getPath(), 'Number of ASDU should be greater or equal to 1')
                            this.instance.svPdu.noASDU.setValue(noASDUNum)
                        },
                        encode: (): void => {
                            if (this.svPduRawFallbackActive()) return
                            const noASDU: number = this.instance.svPdu.noASDU.getValue(0, (nodePath: string): void => this.recordError(nodePath, 'noASDU is not set'))
                            this.TLVChild.push(new TLV(0x80, UInt16ToBERHex(noASDU)))
                        }
                    },
                    seqASDU: {
                        type: 'array',
                        label: 'Sequence ASDU',
                        items: {
                            type: 'object',
                            properties: {
                                svID: {
                                    type: 'string',
                                    contentEncoding: StringContentEncodingEnum.ASCII,
                                    label: 'SvID'
                                },
                                dataSet: {
                                    type: 'string',
                                    contentEncoding: StringContentEncodingEnum.ASCII,
                                    label: 'DatSet'
                                },
                                smpCnt: {
                                    type: 'integer',
                                    label: 'SmpCnt'
                                },
                                confRev: {
                                    type: 'integer',
                                    label: 'ConfRev'
                                },
                                refrTm: {
                                    type: 'string',
                                    contentEncoding: StringContentEncodingEnum.BIGINT,
                                    label: 'RefrTm'
                                },
                                smpSynch: {
                                    type: 'integer',
                                    label: 'SmpSynch'
                                },
                                smpRate: {
                                    type: 'integer',
                                    label: 'SmpRate'
                                },
                                sample: {
                                    type: 'string',
                                    contentEncoding: StringContentEncodingEnum.HEX,
                                    label: 'Sample'
                                },
                                smpMod: {
                                    type: 'integer',
                                    label: 'SmpMod'
                                }
                            }
                        },
                        decode: (): void => {
                            const seqASDU: ASDUItem[] = []
                            const seqASDUTLV: TLV | undefined = this.TLVChild.find((tlv: TLV): boolean => tlv.getTag('number') === 0xa2)
                            if (!seqASDUTLV) {
                                this.instance.svPdu.seqASDU.setValue(seqASDU)
                                return
                            }
                            const ASDUTLVs: TLV[] = seqASDUTLV.getChild()
                            ASDUTLVs.forEach((ASDUTLV: TLV, index: number): void => {
                                const errorNodePath: string = this.instance.svPdu.seqASDU.getPath(index)
                                if (ASDUTLV.getTag('number') !== 0x30) this.recordError(errorNodePath, 'Invalid ASDU item tag')
                                const ASDUAttributeTLVs: TLV[] = ASDUTLV.getChild()
                                let svID: string
                                let dataSet: string
                                let smpCnt: number
                                let confRev: number
                                let refrTm: string
                                let smpSynch: number
                                let smpRate: number
                                let sample: string
                                let smpMod: number
                                //svID
                                const svIDTLV: TLV | undefined = ASDUAttributeTLVs.find((tlv: TLV): boolean => tlv.getTag('number') === 0x80)
                                if (svIDTLV) {
                                    svID = this.#visibleString(svIDTLV.getValue('buffer'), `${errorNodePath}.svID`)
                                } else {
                                    this.recordError(errorNodePath, 'svID Not Found')
                                }
                                //dataSet (optional)
                                const dataSetTLV: TLV | undefined = ASDUAttributeTLVs.find((tlv: TLV): boolean => tlv.getTag('number') === 0x81)
                                if (dataSetTLV) {
                                    dataSet = this.#visibleString(dataSetTLV.getValue('buffer'), `${errorNodePath}.dataSet`)
                                }
                                //smpCnt
                                const smpCntTLV: TLV | undefined = ASDUAttributeTLVs.find((tlv: TLV): boolean => tlv.getTag('number') === 0x82)
                                if (smpCntTLV) {
                                    smpCnt = BufferToUInt16(smpCntTLV.getValue('buffer'))
                                } else {
                                    this.recordError(errorNodePath, 'smpCnt Not Found')
                                }
                                //confRev
                                const confRevTLV: TLV | undefined = ASDUAttributeTLVs.find((tlv: TLV): boolean => tlv.getTag('number') === 0x83)
                                if (confRevTLV) {
                                    confRev = BufferToUInt32(confRevTLV.getValue('buffer'))
                                } else {
                                    this.recordError(errorNodePath, 'confRev Not Found')
                                }
                                //refrTm (optional)
                                const refrTmTLV: TLV | undefined = ASDUAttributeTLVs.find((tlv: TLV): boolean => tlv.getTag('number') === 0x84)
                                if (refrTmTLV) {
                                    refrTm = BufferToUInt64(refrTmTLV.getValue('buffer')).toString()
                                }
                                //smpSynch
                                const smpSynchTLV: TLV | undefined = ASDUAttributeTLVs.find((tlv: TLV): boolean => tlv.getTag('number') === 0x85)
                                if (smpSynchTLV) {
                                    smpSynch = BufferToUInt8(smpSynchTLV.getValue('buffer'))
                                } else {
                                    this.recordError(errorNodePath, 'smpSynch Not Found')
                                }
                                //smpRate (optional)
                                const smpRateTLV: TLV | undefined = ASDUAttributeTLVs.find((tlv: TLV): boolean => tlv.getTag('number') === 0x86)
                                if (smpRateTLV) {
                                    smpRate = BufferToUInt16(smpRateTLV.getValue('buffer'))
                                }
                                //sample
                                const sampleTLV: TLV | undefined = ASDUAttributeTLVs.find((tlv: TLV): boolean => tlv.getTag('number') === 0x87)
                                if (sampleTLV) {
                                    sample = sampleTLV.getValue('hex')
                                } else {
                                    this.recordError(errorNodePath, 'sample Not Found')
                                }
                                //smpMod (optional) - tag 0x88; 0x86 is smpRate's tag
                                const smpModTLV: TLV | undefined = ASDUAttributeTLVs.find((tlv: TLV): boolean => tlv.getTag('number') === 0x88)
                                if (smpModTLV) {
                                    smpMod = BufferToUInt16(smpModTLV.getValue('buffer'))
                                }
                                seqASDU.push({
                                    svID: svID!,
                                    dataSet: dataSet!,
                                    smpCnt: smpCnt!,
                                    confRev: confRev!,
                                    refrTm: refrTm!,
                                    smpSynch: smpSynch!,
                                    smpRate: smpRate!,
                                    sample: sample!,
                                    smpMod: smpMod!
                                })
                            })
                            this.instance.svPdu.seqASDU.setValue(seqASDU)
                        },
                        encode: (): void => {
                            if (this.svPduRawFallbackActive()) return
                            const seqASDU: ASDUItem[] = this.instance.svPdu.seqASDU.isUndefined() ? [] : this.instance.svPdu.seqASDU.getValue()
                            const seqASDUTLVs: TLV[] = []
                            seqASDU.forEach((seqASDUItem: ASDUItem, index: number): void => {
                                const errorNodePath: string = this.instance.svPdu.seqASDU.getPath(index)
                                const seqASDUItemTLVs: TLV[] = []
                                //svID
                                if (seqASDUItem.svID !== undefined) {
                                    seqASDUItemTLVs.push(new TLV(0x80, Buffer.from(seqASDUItem.svID ? seqASDUItem.svID : '', 'ascii')))
                                } else {
                                    this.recordError(errorNodePath, 'No svID')
                                }
                                //dataSet
                                if (seqASDUItem.dataSet !== undefined) seqASDUItemTLVs.push(new TLV(0x81, Buffer.from(seqASDUItem.dataSet ? seqASDUItem.dataSet : '', 'ascii')))
                                // smpCnt
                                if (seqASDUItem.smpCnt !== undefined) {
                                    seqASDUItemTLVs.push(new TLV(0x82, UInt16ToHex(seqASDUItem.smpCnt)))
                                } else {
                                    this.recordError(errorNodePath, 'No smpCnt')
                                }
                                // confRev
                                if (seqASDUItem.confRev !== undefined) {
                                    seqASDUItemTLVs.push(new TLV(0x83, UInt32ToHex(seqASDUItem.confRev)))
                                } else {
                                    this.recordError(errorNodePath, 'No confRev')
                                }
                                // refrTm
                                if (seqASDUItem.refrTm !== undefined) seqASDUItemTLVs.push(new TLV(0x84, Buffer.from(BigInt(seqASDUItem.refrTm).toString(16).padStart(8 * 2, '0'), 'hex')))
                                // smpSynch
                                if (seqASDUItem.smpSynch !== undefined) {
                                    seqASDUItemTLVs.push(new TLV(0x85, UInt8ToHex(seqASDUItem.smpSynch)))
                                } else {
                                    this.recordError(errorNodePath, 'No smpSynch')
                                }
                                // smpRate
                                if (seqASDUItem.smpRate !== undefined) seqASDUItemTLVs.push(new TLV(0x86, UInt16ToHex(seqASDUItem.smpRate)))
                                // sample
                                if (seqASDUItem.sample !== undefined) {
                                    seqASDUItemTLVs.push(new TLV(0x87, Buffer.from(seqASDUItem.sample, 'hex')))
                                } else {
                                    this.recordError(errorNodePath, 'No sample')
                                }
                                // smpMod
                                if (seqASDUItem.smpMod !== undefined) seqASDUItemTLVs.push(new TLV(0x88, UInt16ToHex(seqASDUItem.smpMod)))
                                if (!seqASDUItemTLVs.length) return
                                let seqASDUItemBuffer: Buffer = Buffer.from([])
                                seqASDUItemTLVs.forEach((seqASDUItemTLV: TLV): Buffer => seqASDUItemBuffer = Buffer.concat([seqASDUItemBuffer, seqASDUItemTLV.bTag, seqASDUItemTLV.bLength, seqASDUItemTLV.bValue]))
                                seqASDUTLVs.push(new TLV(0x30, seqASDUItemBuffer))
                            })
                            let seqASDUBuffer: Buffer = Buffer.from([])
                            seqASDUTLVs.forEach((seqASDUTLV: TLV): Buffer => seqASDUBuffer = Buffer.concat([seqASDUBuffer, seqASDUTLV.bTag, seqASDUTLV.bLength, seqASDUTLV.bValue]))
                            this.TLVChild.push(new TLV(0xa2, seqASDUBuffer))
                        }
                    },
                    raw: {
                        type: 'string',
                        contentEncoding: StringContentEncodingEnum.HEX,
                        label: 'Unparsed Raw'
                    }
                }
            }
        }
    }

    public readonly id: string = 'sv'

    public readonly matchKeys: string[] = ['ethertype:88ba']

    public readonly name: string = 'IEC61850 Sampled Values'

    public readonly nickname: string = 'SV'

    public match(): boolean {
        if (!this.prevCodecModule) return false
        return this.prevEtherType() === UInt16ToHex(0x88ba)
    }

    public payloadEnd(): number | undefined {
        //Length counts the octets from APPID on: the 8-octet header plus the savPdu (IEC 61850-9-2).
        //Bytes past it (Ethernet padding, a trailer) are not SV. A Length shorter than the header sets
        //no bound.
        const length: number = this.instance.length.getValue(0)
        return length >= 8 ? this.startPos + length : undefined
    }
}
