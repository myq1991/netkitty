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
import {BERElement, EncodeBERElement, MalformedBER, ReadBERElement, ReadBERElements, MinimalBERLengthOctets} from '../lib/BERElement'
import {ProtocolFieldJSONSchema} from '../schema/ProtocolFieldJSONSchema'

/** Length-octet counts of elements whose length was not in minimal form, by element (see #lengthForms). */
type LengthForms = {[element: string]: number}

/** The ASDU attributes by context tag number: svID [0] … smpMod [8]. */
const ASDU_ATTRIBUTES: string[] = ['svID', 'dataSet', 'smpCnt', 'confRev', 'refrTm', 'smpSynch', 'smpRate', 'sample', 'smpMod']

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
    encoding?: LengthForms
}

export class IEC61850SampledValues extends BaseHeader {

    protected TLVInstance: TLV

    protected TLVChild: TLV[] = []

    //The length forms of each ASDU as decoded, for seqASDU decode
    #asduForms: LengthForms[] = []

    //The encoded noASDU and seqASDU elements, for svPdu encode
    #encodedChildren: Buffer[] = []

    /**
     * The length-octet count of `element` under `name` in `forms`, when it is not the minimal count: a
     * long-form length where the short form would do is legal BER, and encode writes it back
     */
    static #noteLengthForm(forms: LengthForms, name: string, element: BERElement | undefined): void {
        if (element && element.lengthOctets !== MinimalBERLengthOctets(element.value.length)) forms[name] = element.lengthOctets
    }

    /**
     * The length forms of a well-formed savPdu: of the savPdu, noASDU and seqASDU, and of each ASDU and its
     * attributes
     * @param buffer the savPdu region Length bounds
     */
    static #lengthForms(buffer: Buffer): {pdu: LengthForms, asdus: LengthForms[]} {
        const pdu: LengthForms = {}
        const savPdu: BERElement | undefined = ReadBERElement(buffer, 0)
        IEC61850SampledValues.#noteLengthForm(pdu, 'lengthOctets', savPdu)
        const children: BERElement[] = savPdu ? ReadBERElements(savPdu.value) : []
        IEC61850SampledValues.#noteLengthForm(pdu, 'noASDU', children[0])
        IEC61850SampledValues.#noteLengthForm(pdu, 'seqASDU', children[1])
        const asdus: LengthForms[] = (children[1] ? ReadBERElements(children[1].value) : []).map((asdu: BERElement): LengthForms => {
            const forms: LengthForms = {}
            IEC61850SampledValues.#noteLengthForm(forms, 'lengthOctets', asdu)
            for (const attribute of ReadBERElements(asdu.value)) IEC61850SampledValues.#noteLengthForm(forms, ASDU_ATTRIBUTES[attribute.tag - 0x80], attribute)
            return forms
        })
        return {pdu: pdu, asdus: asdus}
    }

    /** The hidden length forms node: lengthOctets plus one count per element name */
    static #lengthFormsSchema(elements: string[]): ProtocolFieldJSONSchema {
        const properties: Record<string, ProtocolFieldJSONSchema> = {lengthOctets: {type: 'integer', minimum: 1, maximum: 5, label: 'Length Octets', hidden: true}}
        for (const element of elements) properties[element] = {type: 'integer', minimum: 1, maximum: 5, label: `${element} Length Octets`, hidden: true}
        return {type: 'object', label: 'Encoding', hidden: true, properties: properties}
    }

    //Content octets encode writes for the fixed-width ASDU attributes: smpCnt [2], confRev [3], refrTm [4],
    //smpSynch [5], smpRate [6] and smpMod [8]
    static readonly #ASDU_WIDTHS: ReadonlyMap<number, number> = new Map([[0x82, 2], [0x83, 4], [0x84, 8], [0x85, 1], [0x86, 2], [0x88, 2]])

    /**
     * Why the savPdu cannot be rebuilt from its fields as captured, or undefined when it can. Encode writes
     * one savPdu (60) filling Length, holding noASDU (80) then seqASDU (a2); each ASDU (30) holds its
     * attributes svID [0] to smpMod [8] in order, each at most once, the fixed-width ones at their width.
     * The optional security [1] is not decoded. (A long-form length where the short form would do is kept in
     * the hidden `encoding`, see #lengthForms.)
     * Called once the BER is well-formed.
     * @param buffer the savPdu region Length bounds
     */
    static #unexpectedElement(buffer: Buffer): string | undefined {
        const hex: (tag: number) => string = (tag: number): string => tag.toString(16).padStart(2, '0')
        const savPdu: BERElement | undefined = ReadBERElement(buffer, 0)
        if (!savPdu || savPdu.tag !== 0x60) return `the savPdu tag is ${savPdu ? hex(savPdu.tag) : 'missing'}, not 60`
        if (savPdu.end !== buffer.length) return `${buffer.length - savPdu.end} octets follow the savPdu`
        const children: BERElement[] = ReadBERElements(savPdu.value)
        if (children.length !== 2 || children[0].tag !== 0x80 || children[1].tag !== 0xa2) return `the savPdu elements ${children.map((child: BERElement): string => hex(child.tag)).join(' ')} are not noASDU (80) then seqASDU (a2)`
        const noASDU: string = children[0].value.toString('hex')
        const noASDUEncoded: string = UInt16ToBERHex(HexToUInt16(noASDU))
        if (noASDU !== noASDUEncoded) return `noASDU content ${noASDU} re-encodes as ${noASDUEncoded}`
        for (const asdu of ReadBERElements(children[1].value)) {
            if (asdu.tag !== 0x30) return `the ASDU tag is ${hex(asdu.tag)}, not 30`
            const attributes: BERElement[] = ReadBERElements(asdu.value)
            if (!attributes.length) return 'an ASDU has no attributes'
            let previous: number = -1
            for (const attribute of attributes) {
                if (attribute.tag < 0x80 || attribute.tag > 0x88 || attribute.tag <= previous) return `ASDU element ${hex(attribute.tag)} is not an ASDU attribute, or is repeated or out of order`
                previous = attribute.tag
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
                    //A layer added with no svPdu at all (a decoded one always has it) gets one ASDU with the
                    //IEC 61850-9-2 LE sample set (4 currents and 4 voltages, value and quality each: 64
                    //octets), which decodes with no attribute missing
                    if (this.isLeftOut(this.instance.svPdu)) this.instance.svPdu.setValue({seqASDU: [{svID: 'MU01', smpCnt: 0, confRev: 1, smpSynch: 0, sample: '00'.repeat(64)}]})
                }
            },
            length: {
                type: 'integer',
                autoCalculated: true,
                label: 'Length',
                decode: (): void => {
                    const length: number = BufferToUInt16(this.readBytes(2, 2))
                    this.instance.length.setValue(length)
                    //Length counts the octets from APPID on. Fewer may follow it (Ethernet padding), but
                    //not more: then the frame is cut short or the length is wrong.
                    const present: number = this.packet.length - this.startPos
                    if (length > present) this.recordError(this.instance.length.getPath(), `Length ${length} is more than the ${present} octets present from APPID on`)
                    else if (length < 8) this.recordError(this.instance.length.getPath(), `Length ${length} is less than the 8 octets of APPID, Length and the reserved fields`)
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
                        const forms: {pdu: LengthForms, asdus: LengthForms[]} = IEC61850SampledValues.#lengthForms(buffer)
                        this.#asduForms = forms.asdus
                        if (Object.keys(forms.pdu).length) this.instance.svPdu.encoding.setValue(forms.pdu)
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
                        if (!this.isLeftOut(this.instance.length)) return this.warnIfGivenDiffers(this.instance.length, 8 + rawBuffer.length)
                        this.instance.length.setValue(8 + rawBuffer.length)
                        return
                    }
                    const svPduBuffer: Buffer = EncodeBERElement(0x60, Buffer.concat(this.#encodedChildren), this.instance.svPdu.encoding.lengthOctets.getValue())
                    this.writeBytes(8, svPduBuffer)
                    /**
                     * Update the length only if it is not set
                     * Update length(APPID's length + Length's length + Reserved1's length + Reserved2's length + svPdu's length)
                     */
                    if (!this.isLeftOut(this.instance.length)) return this.warnIfGivenDiffers(this.instance.length, 2 + 2 + 2 + 2 + svPduBuffer.length)
                    this.instance.length.setValue(2 + 2 + 2 + 2 + svPduBuffer.length)
                },
                properties: {
                    //The number of ASDUs in seqASDU: left out, the number written; given, written as given
                    noASDU: {
                        type: 'integer',
                        autoCalculated: true,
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
                            const seqASDU: unknown = this.instance.svPdu.seqASDU.getValue()
                            const written: number = Array.isArray(seqASDU) ? seqASDU.length : 0
                            const given: boolean = !this.isLeftOut(this.instance.svPdu.noASDU)
                            const noASDU: number = given ? this.instance.svPdu.noASDU.getValue(0) : written
                            if (given) this.warnIfGivenDiffers(this.instance.svPdu.noASDU, written)
                            else this.instance.svPdu.noASDU.setValue(noASDU)
                            //Decode reads a savPdu of no ASDU as an error (noASDU is 1 or more)
                            if (!written) this.recordError(this.instance.svPdu.seqASDU.getPath(), 'No ASDU written: a savPdu carries 1 or more (noASDU 1 to 65535)', 'warning')
                            this.#encodedChildren.push(EncodeBERElement(0x80, Buffer.from(UInt16ToBERHex(noASDU), 'hex'), this.instance.svPdu.encoding.noASDU.getValue()))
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
                                },
                                //Length-octet counts of this ASDU and its attributes not in minimal form
                                encoding: IEC61850SampledValues.#lengthFormsSchema(ASDU_ATTRIBUTES)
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
                                    smpMod: smpMod!,
                                    ...(this.#asduForms[index] && Object.keys(this.#asduForms[index]).length ? {encoding: this.#asduForms[index]} : {})
                                })
                            })
                            this.instance.svPdu.seqASDU.setValue(seqASDU)
                        },
                        encode: (): void => {
                            if (this.svPduRawFallbackActive()) return
                            const seqASDU: ASDUItem[] = this.instance.svPdu.seqASDU.isUndefined() ? [] : this.instance.svPdu.seqASDU.getValue()
                            const seqASDUTLVs: Buffer[] = []
                            seqASDU.forEach((seqASDUItem: ASDUItem, index: number): void => {
                                const errorNodePath: string = this.instance.svPdu.seqASDU.getPath(index)
                                const seqASDUItemTLVs: Buffer[] = []
                                const forms: LengthForms = seqASDUItem.encoding && typeof seqASDUItem.encoding === 'object' ? seqASDUItem.encoding : {}
                                const element: (tag: number, content: Buffer | string) => Buffer = (tag: number, content: Buffer | string): Buffer => EncodeBERElement(tag, typeof content === 'string' ? Buffer.from(content, 'hex') : content, forms[ASDU_ATTRIBUTES[tag - 0x80]])
                                //svID
                                if (seqASDUItem.svID !== undefined) {
                                    seqASDUItemTLVs.push(element(0x80, Buffer.from(seqASDUItem.svID ? seqASDUItem.svID : '', 'latin1')))
                                } else {
                                    this.warnRequiredLeftOut(`${errorNodePath}.svID`, 'the ASDU (IEC 61850-9-2)')
                                }
                                //dataSet
                                if (seqASDUItem.dataSet !== undefined) seqASDUItemTLVs.push(element(0x81, Buffer.from(seqASDUItem.dataSet ? seqASDUItem.dataSet : '', 'latin1')))
                                // smpCnt
                                if (seqASDUItem.smpCnt !== undefined) {
                                    seqASDUItemTLVs.push(element(0x82, UInt16ToHex(seqASDUItem.smpCnt)))
                                } else {
                                    this.warnRequiredLeftOut(`${errorNodePath}.smpCnt`, 'the ASDU (IEC 61850-9-2)')
                                }
                                // confRev
                                if (seqASDUItem.confRev !== undefined) {
                                    seqASDUItemTLVs.push(element(0x83, UInt32ToHex(seqASDUItem.confRev)))
                                } else {
                                    this.warnRequiredLeftOut(`${errorNodePath}.confRev`, 'the ASDU (IEC 61850-9-2)')
                                }
                                // refrTm
                                if (seqASDUItem.refrTm !== undefined) seqASDUItemTLVs.push(element(0x84, Buffer.from(BigInt(seqASDUItem.refrTm).toString(16).padStart(8 * 2, '0'), 'hex')))
                                // smpSynch
                                if (seqASDUItem.smpSynch !== undefined) {
                                    seqASDUItemTLVs.push(element(0x85, UInt8ToHex(seqASDUItem.smpSynch)))
                                } else {
                                    this.warnRequiredLeftOut(`${errorNodePath}.smpSynch`, 'the ASDU (IEC 61850-9-2)')
                                }
                                // smpRate
                                if (seqASDUItem.smpRate !== undefined) seqASDUItemTLVs.push(element(0x86, UInt16ToHex(seqASDUItem.smpRate)))
                                // sample
                                if (seqASDUItem.sample !== undefined) {
                                    seqASDUItemTLVs.push(element(0x87, Buffer.from(seqASDUItem.sample, 'hex')))
                                } else {
                                    this.warnRequiredLeftOut(`${errorNodePath}.sample`, 'the ASDU (IEC 61850-9-2)')
                                }
                                // smpMod
                                if (seqASDUItem.smpMod !== undefined) seqASDUItemTLVs.push(element(0x88, UInt16ToHex(seqASDUItem.smpMod)))
                                if (!seqASDUItemTLVs.length) return
                                seqASDUTLVs.push(EncodeBERElement(0x30, Buffer.concat(seqASDUItemTLVs), forms.lengthOctets))
                            })
                            this.#encodedChildren.push(EncodeBERElement(0xa2, Buffer.concat(seqASDUTLVs), this.instance.svPdu.encoding.seqASDU.getValue()))
                        }
                    },
                    raw: {
                        type: 'string',
                        contentEncoding: StringContentEncodingEnum.HEX,
                        label: 'Unparsed Raw'
                    },
                    //Length-octet counts of the savPdu, noASDU and seqASDU not in minimal form; encode writes
                    //them back. No codec of its own.
                    encoding: IEC61850SampledValues.#lengthFormsSchema(['noASDU', 'seqASDU'])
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
