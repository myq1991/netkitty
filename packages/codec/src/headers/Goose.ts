import {ProtocolJSONSchema} from '../schema/ProtocolJSONSchema'
import {ProtocolFieldJSONSchema} from '../schema/ProtocolFieldJSONSchema'
import {BaseHeader} from '../abstracts/BaseHeader'
import {HexToFloat32, HexToUInt32} from '../helper/HexToNumber'
import {
    Float32ToBERHex,
    Int16ToBERHex,
    Int32ToBERHex,
    Int64ToBERHex,
    Int8ToBERHex,
    UInt16ToBERHex,
    UInt32ToBERHex,
    UInt64ToBERHex,
    UInt8ToBERHex
} from '../helper/NumberToBERHex'
import {UInt16ToHex} from '../helper/NumberToHex'
import {StringContentEncodingEnum} from '../lib/StringContentEncodingEnum'
import {UInt32ToBERBuffer} from '../helper/NumberToBERBuffer'
import {BufferToUInt16} from '../helper/BufferToNumber'
import {BufferToHex} from '../helper/BufferToHex'
import {UInt16ToBuffer} from '../helper/NumberToBuffer'
import {BERElement, EncodeBERElement, MalformedBER, MinimalBERLengthOctets, ReadBERElement, ReadBERElements} from '../lib/BERElement'

enum ItemDataType {
    Boolean = 'Boolean',
    INT8 = 'INT8',
    INT16 = 'INT16',
    INT32 = 'INT32',
    INT64 = 'INT64',
    INT8U = 'INT8U',
    INT16U = 'INT16U',
    INT32U = 'INT32U',
    FLOAT32 = 'FLOAT32',
    CODEDENUM = 'CODED-ENUM',
    OCTETSTRING = 'OCTET-STRING',
    VISIBLESTRING = 'VISIBLE-STRING',
    TimeStamp = 'TimeStamp',
    Quality = 'Quality',
    Structure = 'Structure',
    //A type this codec does not decode by field (binary-time, bcd, mMSString, array, …), kept as captured
    Unknown = 'Unknown'
}

type BooleanDataItem = {
    dataType: ItemDataType.Boolean
    value: boolean
}
type INT8DataItem = {
    dataType: ItemDataType.INT8
    value: number
}
type INT16DataItem = {
    dataType: ItemDataType.INT16
    value: number
}
type INT32DataItem = {
    dataType: ItemDataType.INT32
    value: number
}
type INT64DataItem = {
    dataType: ItemDataType.INT64
    //Decimal string (schema contentEncoding BIGINT) to keep full 64-bit precision
    value: string
}
type INT8UDataItem = {
    dataType: ItemDataType.INT8U
    value: number
}
type INT16UDataItem = {
    dataType: ItemDataType.INT16U
    value: number
}
type INT32UDataItem = {
    dataType: ItemDataType.INT32U
    value: number
}
type FLOAT32DataItem = {
    dataType: ItemDataType.FLOAT32
    value: number
}
type CODEDENUMDataItem = {
    dataType: ItemDataType.CODEDENUM
    value: number
}
type OCTETSTRINGDataItem = {
    dataType: ItemDataType.OCTETSTRING
    value: string
}
type VISIBLESTRINGDataItem = {
    dataType: ItemDataType.VISIBLESTRING
    value: string
}
type TimeStampDataItem = {
    dataType: ItemDataType.TimeStamp
    value: string
}
type QualityDataItem = {
    dataType: ItemDataType.Quality
    value: string
}
type StructureDataItem = {
    dataType: ItemDataType.Structure
    value: DataItem[]
}
type UnknownDataItem = {
    dataType: ItemDataType.Unknown
    //The BER identifier octets as hex (8c for binary-time [12], a1 for array [1], …)
    tag: string
    //The content octets as hex
    value: string
}

/**
 * How a goosePdu element was encoded on the wire, where that differs from the form encode writes by
 * default (the minimal BER length, the minimal INTEGER content). Decode records it only for such
 * elements, so a tree without it encodes exactly as before; encode follows it while the value fits.
 */
type ElementEncoding = {
    //Octets of the BER length field: 1 is the short form, 2 to 5 the long form (82 00b2 is 3)
    lengthOctets?: number
    //Content octets of an INTEGER (85 04 00000003 is 4)
    width?: number
    //Content octets as captured (hex) of a FLOATING-POINT encode does not write itself
    content?: string
    //numDatSetEntries only: the capture had none, so left out it stays out instead of being calculated
    absent?: boolean
}

type DataItem = (BooleanDataItem |
    INT8DataItem |
    INT16DataItem |
    INT32DataItem |
    INT64DataItem |
    INT8UDataItem |
    INT16UDataItem |
    INT32UDataItem |
    FLOAT32DataItem |
    CODEDENUMDataItem |
    OCTETSTRINGDataItem |
    VISIBLESTRINGDataItem |
    TimeStampDataItem |
    QualityDataItem |
    StructureDataItem |
    UnknownDataItem) & {encoding?: ElementEncoding}

export class Goose extends BaseHeader {

    //Decode: the goosePdu's child elements. Read with ReadBERElement, not node-tlv: node-tlv rebuilt
    //every length field in minimal form, so the span of a long-form length (61 82 00b2) came out short
    //and the PDU lost its last octets.
    #elements: BERElement[] = []

    //Decode: the encoding hints of the goosePdu fields, set as goosePdu.encoding once they are all read
    #decodedEncoding: Record<string, ElementEncoding | number> = {}

    //Encode: the goosePdu's child elements as encoded bytes, in field order
    #encodedElements: Buffer[] = []

    //Encode: where in #encodedElements a left-out numDatSetEntries goes, once allData has counted its items
    #entriesSlot: number | undefined = undefined

    /**
     * True when at least one structured goosePdu field decoded/was supplied. Used to
     * decide whether the raw-passthrough fallback applies.
     */
    protected goosePduHasStructuredContent(): boolean {
        const fields: string[] = ['gocbRef', 'timeAllowedtoLive', 'datSet', 'goID', 't', 'stNum', 'sqNum', 'simulation', 'confRev', 'ndsCom', 'numDatSetEntries', 'allData']
        return fields.some((field: string): boolean => !this.instance.goosePdu[field].isUndefined())
    }

    /**
     * True when decode preserved an unparsed goosePdu region and no structured field is
     * present: encode then re-emits the raw bytes verbatim. Setting any structured field
     * turns this false and encode rebuilds the PDU from fields instead.
     */
    protected goosePduRawFallbackActive(): boolean {
        if (this.instance.goosePdu.raw.isUndefined()) return false
        if (!this.instance.goosePdu.raw.getValue('')) return false
        return !this.goosePduHasStructuredContent()
    }

    /**
     * Schema of an `encoding` hint (ElementEncoding). Hidden: it records how a capture laid out an
     * element so the element re-encodes as captured, and is not meant for a form. Deleting it encodes
     * the minimal form.
     * @param width true for an INTEGER element
     * @param content true for a FLOATING-POINT element
     * @param absent true for numDatSetEntries, which encode calculates unless the capture had none
     */
    static #encodingSchema(width: boolean = false, content: boolean = false, absent: boolean = false): ProtocolFieldJSONSchema {
        const properties: Record<string, ProtocolFieldJSONSchema> = {
            lengthOctets: {type: 'integer', minimum: 1, maximum: 5, label: 'Length Octets', hidden: true}
        }
        if (width) properties.width = {type: 'integer', minimum: 1, maximum: 9, label: 'Content Octets', hidden: true}
        if (content) properties.content = {type: 'string', contentEncoding: StringContentEncodingEnum.HEX, label: 'Content', hidden: true}
        if (absent) properties.absent = {type: 'boolean', label: 'Absent', hidden: true}
        return {type: 'object', label: 'Encoding', hidden: true, properties: properties}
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
                    //A layer added with no goosePdu at all (a decoded one always has it) gets a complete
                    //message, one dataset entry, which decodes with no field missing
                    if (this.isLeftOut(this.instance.goosePdu)) this.instance.goosePdu.setValue(Goose.#defaultPdu())
                }
            },
            length: {
                type: 'integer',
                minimum: 0,
                maximum: 65535,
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
                            const simulated: boolean = this.instance.reserved1.simulated.getValue(false)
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
            goosePdu: {
                type: 'object',
                label: 'GOOSE PDU',
                decode: (): void => {
                    //Length bounds the goosePdu when the frame holds that many octets (see payloadEnd); a
                    //goosePdu claiming more ends there. Otherwise it may run to the end of the bytes.
                    const length: number = this.instance.length.getValue(0)
                    const available: number = length >= 8 && this.startPos + length <= this.packet.length ? length - 8 : Math.max(this.packet.length - this.startPos - 8, 0)
                    const region: Buffer = this.readBytes(8, available, true)
                    const pdu: BERElement | undefined = ReadBERElement(region, 0)
                    //The fields can only re-encode the goosePdu when its BER is well-formed (no element
                    //runs past its parent, none is unreadable) and its elements are goosePdu fields in
                    //order, each once. Otherwise the whole region up to Length stays raw (its own end is
                    //as unreliable as the rest) and re-emits as captured.
                    //Encode writes the goosePdu tag [APPLICATION 1] (61) whatever was captured, so another tag stays raw too.
                    const wrongTag: string | undefined = pdu && pdu.constructed && pdu.tag !== 0x61 ? `the goosePdu tag is ${pdu.tag.toString(16).padStart(2, '0')}, not 61` : undefined
                    const malformed: string | undefined = pdu && pdu.constructed ? wrongTag ?? MalformedBER(region.subarray(0, pdu.end)) ?? Goose.#unexpectedField(ReadBERElements(pdu.value)) : undefined
                    if (malformed) this.recordError(this.instance.goosePdu.getPath(), `Malformed goosePdu, kept as raw: ${malformed}`)
                    this.#elements = pdu && pdu.constructed && !malformed ? ReadBERElements(pdu.value) : []
                    //Otherwise consume exactly the goosePdu element's own span (tag + length + value).
                    //Anything after it (Ethernet padding, trailing bytes) is not part of the goosePdu and
                    //must be left for the next layer so it survives re-encode. Without a readable element
                    //the remaining bytes are the goosePdu region surfaced as raw below.
                    const goosePduRawHex: string = BufferToHex(this.readBytes(8, pdu && !malformed ? pdu.end : available))
                    //Runs after every child field decode: if none produced structured content, the PDU is
                    //effectively unparsed - expose the raw bytes as a visible field so the analyst sees the
                    //malformed region instead of a deceptively-empty PDU. Otherwise record how the
                    //elements were laid out where encode would not write them that way by default.
                    this.addPostSelfDecodeHandler((): void => {
                        if (!this.goosePduHasStructuredContent()) return this.instance.goosePdu.raw.setValue(goosePduRawHex)
                        const pduEncoding: ElementEncoding | undefined = pdu ? Goose.#elementEncoding(pdu) : undefined
                        const encoding: Record<string, ElementEncoding | number> = pduEncoding && pduEncoding.lengthOctets ? {lengthOctets: pduEncoding.lengthOctets, ...this.#decodedEncoding} : this.#decodedEncoding
                        if (Object.keys(encoding).length) this.instance.goosePdu.encoding.setValue(encoding)
                    })
                },
                encode: (): void => {
                    if (this.goosePduRawFallbackActive()) {
                        //Re-emit the unparsed goosePdu bytes exactly as captured. length is kept as
                        //decoded (it may itself be inconsistent in a malformed frame).
                        const rawBuffer: Buffer = Buffer.from(this.instance.goosePdu.raw.getValue().toString(), 'hex')
                        this.writeBytes(8, rawBuffer)
                        if (!this.isLeftOut(this.instance.length)) return this.warnIfGivenDiffers(this.instance.length, 8 + rawBuffer.length)
                        this.instance.length.setValue(8 + rawBuffer.length)
                        return
                    }
                    const goosePduBuffer: Buffer = EncodeBERElement(0x61, Buffer.concat(this.#encodedElements), this.instance.goosePdu.encoding.lengthOctets.getValue())
                    this.writeBytes(8, goosePduBuffer)
                    /**
                     * Update the length only if it is not set
                     * Update length(APPID's length + Length's length + Reserved1's length + Reserved2's length + goosePdu's length)
                     */
                    if (!this.isLeftOut(this.instance.length)) return this.warnIfGivenDiffers(this.instance.length, 2 + 2 + 2 + 2 + goosePduBuffer.length)
                    this.instance.length.setValue(2 + 2 + 2 + 2 + goosePduBuffer.length)
                },
                properties: {
                    gocbRef: {
                        type: 'string',
                        //Not a hard maxLength: a decoded over-long value must re-encode; encode flags it instead.
                        label: 'GoCBReference',
                        contentEncoding: StringContentEncodingEnum.ASCII,
                        decode: (): void => {
                            const gocbRefElement: BERElement | undefined = this.#findElement(0x80)
                            if (!gocbRefElement) return this.recordError(this.instance.goosePdu.gocbRef.getPath(), 'Not Found')
                            this.#decodeVisibleStringField('gocbRef', gocbRefElement, 129)
                        },
                        encode: (): void => {
                            if (this.isLeftOut(this.instance.goosePdu.gocbRef)) return this.#requiredLeftOut('gocbRef')
                            const gocbRefValue: string = this.instance.goosePdu.gocbRef.getValue('')
                            let gocbRefBuffer: Buffer = Buffer.from(gocbRefValue, 'ascii')
                            if (gocbRefBuffer.length > 129) {
                                this.recordError(this.instance.goosePdu.gocbRef.getPath(), 'This VisibleString shall have a maximum size of 129 octets')
                                gocbRefBuffer = gocbRefBuffer.subarray(0, 129)
                            }
                            this.#encodeField('gocbRef', 0x80, gocbRefBuffer)
                        }
                    },
                    timeAllowedtoLive: {
                        type: 'number',
                        minimum: 0,
                        maximum: 4294967295,
                        label: 'TimeAllowedtoLive',
                        decode: (): void => {
                            this.#decodeUnsignedField('timeAllowedtoLive', 0x81)
                        },
                        encode: (): void => {
                            if (this.isLeftOut(this.instance.goosePdu.timeAllowedtoLive)) return this.#requiredLeftOut('timeAllowedtoLive')
                            let timeAllowedtoLiveValue: number = this.instance.goosePdu.timeAllowedtoLive.getValue(0)
                            if (timeAllowedtoLiveValue < 1 || timeAllowedtoLiveValue > 4294967295) {
                                this.recordError(this.instance.goosePdu.timeAllowedtoLive.getPath(), 'This INTEGER value shall have a range of 1 to 4294967295')
                                timeAllowedtoLiveValue = 4294967295
                            }
                            this.#encodeUnsignedField('timeAllowedtoLive', 0x81, timeAllowedtoLiveValue)
                        }
                    },
                    datSet: {
                        type: 'string',
                        //Not a hard maxLength: a decoded over-long value must re-encode; encode flags it instead.
                        label: 'DatSet',
                        contentEncoding: StringContentEncodingEnum.ASCII,
                        decode: (): void => {
                            const datSetElement: BERElement | undefined = this.#findElement(0x82)
                            if (!datSetElement) return this.recordError(this.instance.goosePdu.datSet.getPath(), 'Not Found')
                            this.#decodeVisibleStringField('datSet', datSetElement, 129)
                        },
                        encode: (): void => {
                            if (this.isLeftOut(this.instance.goosePdu.datSet)) return this.#requiredLeftOut('datSet')
                            const datSetValue: string = this.instance.goosePdu.datSet.getValue('')
                            let datSetBuffer: Buffer = Buffer.from(datSetValue, 'ascii')
                            if (datSetBuffer.length > 129) {
                                this.recordError(this.instance.goosePdu.datSet.getPath(), 'This VisibleString shall have a maximum size of 129 octets')
                                datSetBuffer = datSetBuffer.subarray(0, 129)
                            }
                            this.#encodeField('datSet', 0x82, datSetBuffer)
                        }
                    },
                    goID: {
                        type: 'string',
                        //Not a hard maxLength: a decoded over-long value must re-encode; encode flags it instead.
                        label: 'GoID',
                        contentEncoding: StringContentEncodingEnum.ASCII,
                        decode: (): void => {
                            //goID is OPTIONAL in the goosePdu
                            const goIDElement: BERElement | undefined = this.#findElement(0x83)
                            if (!goIDElement) return
                            this.#decodeVisibleStringField('goID', goIDElement, 65)
                        },
                        encode: (): void => {
                            const goIDValue: string = this.instance.goosePdu.goID.getValue('', (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                            if (!goIDValue) return
                            let goIDBuffer: Buffer = Buffer.from(goIDValue, 'ascii')
                            if (goIDBuffer.length > 65) {
                                this.recordError(this.instance.goosePdu.goID.getPath(), 'This VisibleString shall have a maximum size of 65 octets')
                                goIDBuffer = goIDBuffer.subarray(0, 65)
                            }
                            this.#encodeField('goID', 0x83, goIDBuffer)
                        }
                    },
                    t: {
                        type: 'string',
                        label: 'TimeStamp',
                        contentEncoding: StringContentEncodingEnum.BIGINT,
                        decode: (): void => {
                            const tElement: BERElement | undefined = this.#findElement(0x84)
                            if (!tElement || !tElement.value.length) return this.recordError(this.instance.goosePdu.t.getPath(), 'Not Found')
                            //Encode writes the 8 octets of a UtcTime
                            if (tElement.value.length !== 8) this.recordError(this.instance.goosePdu.t.getPath(), 'This UtcTime shall have a size of 8 octets')
                            this.instance.goosePdu.t.setValue(BigInt(`0x${tElement.value.toString('hex')}`).toString())
                            this.#recordFieldEncoding('t', tElement)
                        },
                        encode: (): void => {
                            if (this.isLeftOut(this.instance.goosePdu.t)) return this.#requiredLeftOut('t')
                            const tStr: string = this.instance.goosePdu.t.getValue('')
                            const tBigIntValue: bigint = BigInt(tStr)
                            this.#encodeField('t', 0x84, Buffer.from(tBigIntValue.toString(16).padStart(8 * 2, '0'), 'hex'))
                        }
                    },
                    stNum: {
                        type: 'integer',
                        minimum: 0,
                        maximum: 4294967295,
                        label: 'StNum',
                        decode: (): void => {
                            const stNumValue: number | undefined = this.#decodeUnsignedField('stNum', 0x85)
                            if (stNumValue === undefined) return
                            if (stNumValue < 1 || stNumValue > 4294967295) this.recordError(this.instance.goosePdu.stNum.getPath(), 'This INTEGER value shall have a range of 1 to 4294967295')
                        },
                        encode: (): void => {
                            if (this.isLeftOut(this.instance.goosePdu.stNum)) return this.#requiredLeftOut('stNum')
                            let stNumValue: number = this.instance.goosePdu.stNum.getValue(0)
                            if (stNumValue > 4294967295) {
                                stNumValue = 4294967295
                                this.recordError(this.instance.goosePdu.stNum.getPath(), 'This INTEGER value shall have a range of 1 to 4294967295')
                            }
                            this.#encodeUnsignedField('stNum', 0x85, stNumValue)
                        }
                    },
                    sqNum: {
                        type: 'integer',
                        minimum: 0,
                        maximum: 4294967295,
                        label: 'SqNum',
                        decode: (): void => {
                            this.#decodeUnsignedField('sqNum', 0x86)
                        },
                        encode: (): void => {
                            if (this.isLeftOut(this.instance.goosePdu.sqNum)) return this.#requiredLeftOut('sqNum')
                            let sqNumValue: number = this.instance.goosePdu.sqNum.getValue(0)
                            if (sqNumValue > 4294967295) {
                                sqNumValue = 4294967295
                                this.recordError(this.instance.goosePdu.sqNum.getPath(), 'This INTEGER value shall have a range of 1 to 4294967295')
                            }
                            this.#encodeUnsignedField('sqNum', 0x86, sqNumValue)
                        }
                    },
                    simulation: {
                        type: 'boolean',
                        label: 'Simulation',
                        decode: (): void => {
                            //simulation is DEFAULT FALSE in the goosePdu, so it may be absent
                            const simulationElement: BERElement | undefined = this.#findElement(0x87)
                            if (!simulationElement) return
                            if (!simulationElement.value.length) return this.recordError(this.instance.goosePdu.simulation.getPath(), 'Not Found')
                            //BER TRUE is any non-zero octet (DER writes FF): one encode does not write itself (01) is kept
                            const simulationNum: number = simulationElement.value.some((octet: number): boolean => octet !== 0) ? 1 : 0
                            if (simulationElement.value.length !== 1) this.recordError(this.instance.goosePdu.simulation.getPath(), 'This Boolean shall have a size of 1 octet')
                            this.instance.goosePdu.simulation.setValue(!!simulationNum)
                            this.#recordFieldEncoding('simulation', simulationElement, undefined, simulationElement.value.length === 1 && simulationElement.value[0] === simulationNum ? undefined : simulationElement.value.toString('hex'))
                        },
                        encode: (): void => {
                            const simulationValue: boolean | undefined = this.instance.goosePdu.simulation.getValue(undefined, (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                            if (simulationValue === undefined) return
                            //The captured content (TRUE as FF, say) goes out as captured while it still holds the value
                            const captured: string | undefined = this.#fieldEncoding('simulation').content
                            const capturedContent: Buffer | undefined = typeof captured === 'string' ? Buffer.from(captured, 'hex') : undefined
                            this.#encodeField('simulation', 0x87, capturedContent && capturedContent.some((octet: number): boolean => octet !== 0) === simulationValue ? capturedContent : Buffer.from([simulationValue ? 1 : 0]))
                        }
                    },
                    confRev: {
                        type: 'integer',
                        label: 'ConfRev',
                        decode: (): void => {
                            this.#decodeUnsignedField('confRev', 0x88)
                        },
                        encode: (): void => {
                            if (this.isLeftOut(this.instance.goosePdu.confRev)) return this.#requiredLeftOut('confRev')
                            let confRevValue: number = this.instance.goosePdu.confRev.getValue(0)
                            if (confRevValue > 4294967295) {
                                confRevValue = 4294967295
                                this.recordError(this.instance.goosePdu.confRev.getPath(), 'This INTEGER value shall have a range of 0 to 4294967295')
                            }
                            this.#encodeUnsignedField('confRev', 0x88, confRevValue)
                        }
                    },
                    ndsCom: {
                        type: 'boolean',
                        label: 'NdsCom',
                        decode: (): void => {
                            //ndsCom is DEFAULT FALSE in the goosePdu, so it may be absent
                            const ndsComElement: BERElement | undefined = this.#findElement(0x89)
                            if (!ndsComElement) return
                            if (!ndsComElement.value.length) return this.recordError(this.instance.goosePdu.ndsCom.getPath(), 'Not Found')
                            //BER TRUE is any non-zero octet (DER writes FF): one encode does not write itself (01) is kept
                            const ndsComNum: number = ndsComElement.value.some((octet: number): boolean => octet !== 0) ? 1 : 0
                            if (ndsComElement.value.length !== 1) this.recordError(this.instance.goosePdu.ndsCom.getPath(), 'This Boolean shall have a size of 1 octet')
                            this.instance.goosePdu.ndsCom.setValue(!!ndsComNum)
                            this.#recordFieldEncoding('ndsCom', ndsComElement, undefined, ndsComElement.value.length === 1 && ndsComElement.value[0] === ndsComNum ? undefined : ndsComElement.value.toString('hex'))
                        },
                        encode: (): void => {
                            const ndsComValue: boolean | undefined = this.instance.goosePdu.ndsCom.getValue(undefined, (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                            if (ndsComValue === undefined) return
                            //The captured content (TRUE as FF, say) goes out as captured while it still holds the value
                            const captured: string | undefined = this.#fieldEncoding('ndsCom').content
                            const capturedContent: Buffer | undefined = typeof captured === 'string' ? Buffer.from(captured, 'hex') : undefined
                            this.#encodeField('ndsCom', 0x89, capturedContent && capturedContent.some((octet: number): boolean => octet !== 0) === ndsComValue ? capturedContent : Buffer.from([ndsComValue ? 1 : 0]))
                        }
                    },
                    //The number of allData items: left out, the number written (unless the capture had none:
                    //then it stays out, so the goosePdu re-encodes as captured); given, written as given
                    numDatSetEntries: {
                        type: 'integer',
                        autoCalculated: true,
                        label: 'NumDatSetEntries',
                        decode: (): void => {
                            if (!this.#findElement(0x8A)) this.#decodedEncoding.numDatSetEntries = {absent: true}
                            this.#decodeUnsignedField('numDatSetEntries', 0x8A, (hex: string): number => parseInt(hex, 16))
                        },
                        encode: (): void => {
                            if (this.goosePduRawFallbackActive()) return
                            if (this.isLeftOut(this.instance.goosePdu.numDatSetEntries)) {
                                if (this.#fieldEncoding('numDatSetEntries').absent) return this.#requiredLeftOut('numDatSetEntries')
                                //allData, encoded next, counts its items and puts the element here
                                this.#entriesSlot = this.#encodedElements.length
                                return
                            }
                            this.#encodeUnsignedField('numDatSetEntries', 0x8A, this.instance.goosePdu.numDatSetEntries.getValue(0))
                        }
                    },
                    allData: {
                        type: 'array',
                        label: 'AllData',
                        //Each branch requires its dataType, so an item is validated against the branch
                        //it names: without one it would match whichever branch its value happens to fit.
                        items: {
                            anyOf: [
                                {
                                    type: 'object',
                                    label: ItemDataType.Boolean,
                                    required: ['dataType'],
                                    properties: {
                                        dataType: {
                                            type: 'string',
                                            label: 'DataType',
                                            enum: [ItemDataType.Boolean],
                                            const: ItemDataType.Boolean,
                                            hidden: true
                                        },
                                        value: {
                                            type: 'boolean',
                                            label: 'Value'
                                        },
                                        encoding: Goose.#encodingSchema(false, true)
                                    }
                                },
                                {
                                    type: 'object',
                                    label: ItemDataType.INT8,
                                    required: ['dataType'],
                                    properties: {
                                        dataType: {
                                            type: 'string',
                                            label: 'DataType',
                                            enum: [ItemDataType.INT8],
                                            const: ItemDataType.INT8,
                                            hidden: true
                                        },
                                        value: {
                                            type: 'integer',
                                            label: 'Value'
                                        },
                                        encoding: Goose.#encodingSchema(true, true)
                                    }
                                },
                                {
                                    type: 'object',
                                    label: ItemDataType.INT16,
                                    required: ['dataType'],
                                    properties: {
                                        dataType: {
                                            type: 'string',
                                            label: 'DataType',
                                            enum: [ItemDataType.INT16],
                                            const: ItemDataType.INT16,
                                            hidden: true
                                        },
                                        value: {
                                            type: 'integer',
                                            label: 'Value'
                                        },
                                        encoding: Goose.#encodingSchema(true, true)
                                    }
                                },
                                {
                                    type: 'object',
                                    label: ItemDataType.INT32,
                                    required: ['dataType'],
                                    properties: {
                                        dataType: {
                                            type: 'string',
                                            label: 'DataType',
                                            enum: [ItemDataType.INT32],
                                            const: ItemDataType.INT32,
                                            hidden: true
                                        },
                                        value: {
                                            type: 'integer',
                                            label: 'Value'
                                        },
                                        encoding: Goose.#encodingSchema(true, true)
                                    }
                                },
                                {
                                    type: 'object',
                                    label: ItemDataType.INT64,
                                    required: ['dataType'],
                                    properties: {
                                        dataType: {
                                            type: 'string',
                                            label: 'DataType',
                                            enum: [ItemDataType.INT64],
                                            const: ItemDataType.INT64,
                                            hidden: true
                                        },
                                        value: {
                                            type: 'string',
                                            label: 'Value',
                                            contentEncoding: StringContentEncodingEnum.BIGINT
                                        },
                                        encoding: Goose.#encodingSchema(true, true)
                                    }
                                },
                                {
                                    type: 'object',
                                    label: ItemDataType.INT8U,
                                    required: ['dataType'],
                                    properties: {
                                        dataType: {
                                            type: 'string',
                                            label: 'DataType',
                                            enum: [ItemDataType.INT8U],
                                            const: ItemDataType.INT8U,
                                            hidden: true
                                        },
                                        value: {
                                            type: 'integer',
                                            label: 'Value'
                                        },
                                        encoding: Goose.#encodingSchema(true, true)
                                    }
                                },
                                {
                                    type: 'object',
                                    label: ItemDataType.INT16U,
                                    required: ['dataType'],
                                    properties: {
                                        dataType: {
                                            type: 'string',
                                            label: 'DataType',
                                            enum: [ItemDataType.INT16U],
                                            const: ItemDataType.INT16U,
                                            hidden: true
                                        },
                                        value: {
                                            type: 'integer',
                                            label: 'Value'
                                        },
                                        encoding: Goose.#encodingSchema(true, true)
                                    }
                                },
                                {
                                    type: 'object',
                                    label: ItemDataType.INT32U,
                                    required: ['dataType'],
                                    properties: {
                                        dataType: {
                                            type: 'string',
                                            label: 'DataType',
                                            enum: [ItemDataType.INT32U],
                                            const: ItemDataType.INT32U,
                                            hidden: true
                                        },
                                        value: {
                                            type: 'integer',
                                            label: 'Value'
                                        },
                                        encoding: Goose.#encodingSchema(true, true)
                                    }
                                },
                                {
                                    type: 'object',
                                    label: ItemDataType.FLOAT32,
                                    required: ['dataType'],
                                    properties: {
                                        dataType: {
                                            type: 'string',
                                            label: 'DataType',
                                            enum: [ItemDataType.FLOAT32],
                                            const: ItemDataType.FLOAT32,
                                            hidden: true
                                        },
                                        value: {
                                            type: 'number',
                                            label: 'Value'
                                        },
                                        encoding: Goose.#encodingSchema(false, true)
                                    }
                                },
                                {
                                    type: 'object',
                                    label: ItemDataType.CODEDENUM,
                                    required: ['dataType'],
                                    properties: {
                                        dataType: {
                                            type: 'string',
                                            label: 'DataType',
                                            enum: [ItemDataType.CODEDENUM],
                                            const: ItemDataType.CODEDENUM,
                                            hidden: true
                                        },
                                        value: {
                                            type: 'integer',
                                            label: 'Value'
                                        },
                                        encoding: Goose.#encodingSchema(false, true)
                                    }
                                },
                                {
                                    type: 'object',
                                    label: ItemDataType.OCTETSTRING,
                                    required: ['dataType'],
                                    properties: {
                                        dataType: {
                                            type: 'string',
                                            label: 'DataType',
                                            enum: [ItemDataType.OCTETSTRING],
                                            const: ItemDataType.OCTETSTRING,
                                            hidden: true
                                        },
                                        value: {
                                            type: 'string',
                                            label: 'Value',
                                            contentEncoding: StringContentEncodingEnum.HEX
                                        },
                                        encoding: Goose.#encodingSchema()
                                    }
                                },
                                {
                                    type: 'object',
                                    label: ItemDataType.VISIBLESTRING,
                                    required: ['dataType'],
                                    properties: {
                                        dataType: {
                                            type: 'string',
                                            label: 'DataType',
                                            enum: [ItemDataType.VISIBLESTRING],
                                            const: ItemDataType.VISIBLESTRING,
                                            hidden: true
                                        },
                                        value: {
                                            type: 'string',
                                            label: 'Value',
                                            contentEncoding: StringContentEncodingEnum.ASCII
                                        },
                                        encoding: Goose.#encodingSchema()
                                    }
                                },
                                {
                                    type: 'object',
                                    label: ItemDataType.TimeStamp,
                                    required: ['dataType'],
                                    properties: {
                                        dataType: {
                                            type: 'string',
                                            label: 'DataType',
                                            enum: [ItemDataType.TimeStamp],
                                            const: ItemDataType.TimeStamp,
                                            hidden: true
                                        },
                                        value: {
                                            type: 'string',
                                            label: 'Value'
                                        },
                                        encoding: Goose.#encodingSchema(false, true)
                                    }
                                },
                                {
                                    type: 'object',
                                    label: ItemDataType.Quality,
                                    required: ['dataType'],
                                    properties: {
                                        dataType: {
                                            type: 'string',
                                            label: 'DataType',
                                            enum: [ItemDataType.Quality],
                                            const: ItemDataType.Quality,
                                            hidden: true
                                        },
                                        value: {
                                            type: 'string',
                                            label: 'Value',
                                            contentEncoding: StringContentEncodingEnum.BINARY
                                        },
                                        encoding: Goose.#encodingSchema()
                                    }
                                },
                                {
                                    type: 'object',
                                    label: ItemDataType.Structure,
                                    required: ['dataType'],
                                    properties: {
                                        dataType: {
                                            type: 'string',
                                            label: 'DataType',
                                            enum: [ItemDataType.Structure],
                                            const: ItemDataType.Structure,
                                            hidden: true
                                        },
                                        value: {
                                            $ref: '#/properties/goosePdu/properties/allData',
                                            label: 'Value'
                                        },
                                        encoding: Goose.#encodingSchema()
                                    }
                                },
                                //An item of a type this codec does not decode by field, kept as its tag and
                                //content octets so it re-encodes as captured and can be edited as hex
                                {
                                    type: 'object',
                                    label: ItemDataType.Unknown,
                                    required: ['dataType'],
                                    properties: {
                                        dataType: {
                                            type: 'string',
                                            label: 'DataType',
                                            enum: [ItemDataType.Unknown],
                                            const: ItemDataType.Unknown,
                                            hidden: true
                                        },
                                        tag: {
                                            type: 'string',
                                            label: 'Tag',
                                            contentEncoding: StringContentEncodingEnum.HEX,
                                            pattern: '^([0-9a-fA-F]{2}){1,4}$'
                                        },
                                        value: {
                                            type: 'string',
                                            label: 'Value',
                                            contentEncoding: StringContentEncodingEnum.HEX
                                        },
                                        encoding: Goose.#encodingSchema()
                                    }
                                }
                            ]
                        },
                        /**
                         * +-----------------------------------+-------------------+-------------------+---------------------------------------------------------------------------------------------------------------------------------------------------------+
                         * | Data types according to IEC 61850-7-2 | ASN.1 Tag for Data | ASN.1 Length      | Comments                                                                                                                                           |
                         * +-----------------------------------+-------------------+-------------------+---------------------------------------------------------------------------------------------------------------------------------------------------------+
                         * | Boolean                               | 0x83               |         1         | 8 Bit set to 0 FALSE; anything else = TRUE                                                                                                         |
                         * | INT8                                  | 0x85               |         2         | 8 Bit Big Endian; signed                                                                                                                           |
                         * | INT16                                 | 0x85               |         3         | 16 Bit Big Endian; signed                                                                                                                          |
                         * | INT32                                 | 0x85               |         5         | 32 Bit Big Endian; signed                                                                                                                          |
                         * | INT64                                 | 0x85               |         9         | 64Bit Big Endian; signed                                                                                                                           |
                         * | INT8U                                 | 0x86               |         2         | 8 Bit Big Endian; unsigned                                                                                                                         |
                         * | INT16U                                | 0x86               |         3         | 16 Bit Big Endian; unsigned                                                                                                                        |
                         * | INT24U                                | -                  |         -         | Not used                                                                                                                                           |
                         * | INT32U                                | 0x86               |         5         | 32 Bit Big Endian; unsigned                                                                                                                        |
                         * | FLOAT32                               | 0x87               |         5         | Exponent width octet (8), then 32 Bit IEEE Floating Point (IEEE 754)                                                                               |
                         * | CODED-ENUM                            | 0x84               |         2         | Bit-string; depending on CODED ENUM definition – most of the time, can be encoded with 2 bytes (1st Byte = number of unused bit, 2nd Byte = Value) |
                         * | OCTET-STRING                          | 0x89               |         20        | 20 Bytes ASCII Text, Null terminated                                                                                                               |
                         * | VISIBLE-STRING                        | 0x8a               |         35        | 35 Bytes ASCII Text, Null terminated                                                                                                               |
                         * | TimeStamp                             | 0x91               |         8         | 64 Bit TimeStamp as defined in 8.1.3.7 IEC 6                                                                                                       |
                         * | Quality                               | 0x84               |         3         | Bit-string                                                                                                                                         |
                         * +-----------------------------------+-------------------+-------------------+---------------------------------------------------------------------------------------------------------------------------------------------------------+
                         */
                        decode: (): void => {
                            const allDataElement: BERElement | undefined = this.#findElement(0xAB)
                            if (!allDataElement) return this.recordError(this.instance.goosePdu.allData.getPath(), 'Not Found')
                            const allData: DataItem[] = this.decodeDataTLVItem(ReadBERElements(allDataElement.value), this.instance.goosePdu.allData.getPath())
                            //An empty allData (ab 00) is kept too, so it re-encodes as captured
                            this.instance.goosePdu.allData.setValue(allData)
                            this.#recordFieldEncoding('allData', allDataElement)
                        },
                        encode: (): void => {
                            const leftOut: boolean = this.isLeftOut(this.instance.goosePdu.allData)
                            const allData: DataItem[] = leftOut ? [] : this.instance.goosePdu.allData.getValue([])
                            const dataItemElements: Buffer[] = this.encodeDataTLVItem(allData)
                            //numDatSetEntries counts the allData items written
                            if (this.#entriesSlot !== undefined) {
                                this.instance.goosePdu.numDatSetEntries.setValue(dataItemElements.length)
                                this.#encodedElements.splice(this.#entriesSlot, 0, this.#unsignedElement('numDatSetEntries', 0x8A, dataItemElements.length))
                            } else if (!this.isLeftOut(this.instance.goosePdu.numDatSetEntries) && !this.goosePduRawFallbackActive()) {
                                this.warnIfGivenDiffers(this.instance.goosePdu.numDatSetEntries, dataItemElements.length)
                            }
                            if (leftOut) return this.#requiredLeftOut('allData')
                            this.#encodeField('allData', 0xAB, Buffer.concat(dataItemElements))
                        }
                    },
                    raw: {
                        type: 'string',
                        contentEncoding: StringContentEncodingEnum.HEX,
                        label: 'Unparsed Raw'
                    },
                    //How the capture laid out the goosePdu where encode would not by default: its own
                    //length octets (lengthOctets) and, per field, the field's ElementEncoding.
                    encoding: {
                        type: 'object',
                        label: 'Encoding',
                        hidden: true,
                        properties: {
                            lengthOctets: {type: 'integer', minimum: 1, maximum: 5, label: 'Length Octets', hidden: true},
                            gocbRef: Goose.#encodingSchema(),
                            timeAllowedtoLive: Goose.#encodingSchema(true),
                            datSet: Goose.#encodingSchema(),
                            goID: Goose.#encodingSchema(),
                            t: Goose.#encodingSchema(),
                            stNum: Goose.#encodingSchema(true),
                            sqNum: Goose.#encodingSchema(true),
                            simulation: Goose.#encodingSchema(false, true),
                            confRev: Goose.#encodingSchema(true),
                            ndsCom: Goose.#encodingSchema(false, true),
                            numDatSetEntries: Goose.#encodingSchema(true, false, true),
                            allData: Goose.#encodingSchema()
                        }
                    }
                }
            }
        }
    }

    //Tags of the goosePdu fields in SEQUENCE order (IEC 61850-8-1 IECGoosePdu, [0] gocbRef to [11] allData)
    static readonly #FIELD_TAGS: number[] = [0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0xAB]

    /**
     * Why the goosePdu child elements are not its fields in order, each at most once (an unknown tag,
     * a repeated or out-of-order field), or undefined when they are
     * @param elements
     */
    static #unexpectedField(elements: BERElement[]): string | undefined {
        let previous: number = -1
        for (const element of elements) {
            const index: number = Goose.#FIELD_TAGS.indexOf(element.tag)
            if (index <= previous) return `element ${element.tag.toString(16).padStart(2, '0')} is not a goosePdu field, or is repeated or out of order`
            previous = index
        }
        return undefined
    }

    /**
     * `value` in exactly `width` content octets (two's complement when signed, plain big-endian
     * otherwise), or undefined when no width is given or the value does not fit in it
     * @param value
     * @param width
     * @param signed
     */
    static #fixedWidthContent(value: bigint, width: number | undefined, signed: boolean): Buffer | undefined {
        if (width === undefined || !Number.isInteger(width) || width < 1 || width > 9) return undefined
        const bits: bigint = BigInt(width * 8)
        const minimum: bigint = signed ? -(1n << (bits - 1n)) : 0n
        const maximum: bigint = signed ? (1n << (bits - 1n)) - 1n : (1n << bits) - 1n
        if (value < minimum || value > maximum) return undefined
        return Buffer.from(BigInt.asUintN(width * 8, value).toString(16).padStart(width * 2, '0'), 'hex')
    }

    /**
     * The content width to record for a decoded INTEGER: undefined when the minimal form encode writes
     * already reproduces `content`, or when no width does
     * @param value the decoded value
     * @param minimal the content encode writes without a width
     * @param content the content as captured
     * @param signed
     */
    static #integerWidth(value: bigint, minimal: Buffer, content: Buffer, signed: boolean): number | undefined {
        if (minimal.equals(content)) return undefined
        const fixed: Buffer | undefined = Goose.#fixedWidthContent(value, content.length, signed)
        return fixed && fixed.equals(content) ? content.length : undefined
    }

    /**
     * The encoding hint of a decoded element: `encoding` plus its length octets when they are not the
     * minimal form. Undefined when there is nothing to record.
     * @param element
     * @param encoding
     */
    static #elementEncoding(element: BERElement, encoding: ElementEncoding = {}): ElementEncoding | undefined {
        const hint: ElementEncoding = {}
        if (!element.truncated && element.lengthOctets !== MinimalBERLengthOctets(element.value.length)) hint.lengthOctets = element.lengthOctets
        if (encoding.width !== undefined) hint.width = encoding.width
        if (encoding.content !== undefined) hint.content = encoding.content
        return Object.keys(hint).length ? hint : undefined
    }

    /**
     * The value of a FLOATING-POINT content (MMS FloatingPoint: an exponent-width octet, then the IEEE
     * 754 bits). IEC 61850-8-1 maps FLOAT32 to exponent width 8 with 4 octets, FLOAT64 to exponent
     * width 11 with 8 octets; any other form has no value here and reads as 0.
     * @param content
     */
    static #floatingPointValue(content: Buffer): number {
        if (content.length === 5 && content[0] === 8) return HexToFloat32(content.subarray(1).toString('hex'))
        if (content.length === 9 && content[0] === 11) return content.readDoubleBE(1)
        return 0
    }

    /**
     * Encode an INTEGER data item: in its recorded width while the value fits, else minimal
     * @param tag
     * @param value
     * @param minimalHex the minimal content
     * @param encoding
     * @param signed
     */
    static #encodeIntegerItem(tag: number, value: bigint, minimalHex: string, encoding: ElementEncoding, signed: boolean): Buffer {
        //A content kept as captured goes out as captured while it still holds the value
        const captured: Buffer | undefined = typeof encoding.content === 'string' ? Buffer.from(encoding.content, 'hex') : undefined
        if (captured && Goose.#integerOf(captured, signed) === value) return EncodeBERElement(tag, captured, encoding.lengthOctets)
        const content: Buffer = Goose.#fixedWidthContent(value, encoding.width, signed) ?? Buffer.from(minimalHex, 'hex')
        return EncodeBERElement(tag, content, encoding.lengthOctets)
    }

    /**
     * The value of INTEGER content octets (0 when empty)
     * @param content
     * @param signed two's complement
     */
    static #integerOf(content: Buffer, signed: boolean): bigint {
        if (!content.length) return 0n
        const value: bigint = BigInt(`0x${content.toString('hex')}`)
        return signed && content[0] & 0x80 ? value - (1n << BigInt(content.length * 8)) : value
    }

    /**
     * The first goosePdu child element with `tag`
     * @param tag
     */
    #findElement(tag: number): BERElement | undefined {
        return this.#elements.find((element: BERElement): boolean => element.tag === tag)
    }

    /**
     * Keep the encoding hint of a decoded goosePdu field, if it has one, for goosePdu.encoding
     * @param field
     * @param element
     * @param width
     */
    #recordFieldEncoding(field: string, element: BERElement, width?: number, content?: string): void {
        const encoding: ElementEncoding | undefined = Goose.#elementEncoding(element, {width: width, content: content})
        if (encoding) this.#decodedEncoding[field] = encoding
    }

    /**
     * Decode an unsigned INTEGER goosePdu field, recording its width when it is not the minimal form
     * @param field
     * @param tag
     * @param read the value of the content hex
     */
    #decodeUnsignedField(field: string, tag: number, read: (hex: string) => number = HexToUInt32): number | undefined {
        const element: BERElement | undefined = this.#findElement(tag)
        if (!element || !element.value.length) {
            this.recordError(this.instance.goosePdu[field].getPath(), 'Not Found')
            return undefined
        }
        const value: number = read(element.value.toString('hex'))
        this.instance.goosePdu[field].setValue(value)
        this.#recordFieldEncoding(field, element, Goose.#integerWidth(BigInt(value), UInt32ToBERBuffer(value), element.value, false))
        return value
    }

    /**
     * Decode a VisibleString goosePdu field of at most `maximumSize` octets (encode writes no more)
     * @param field
     * @param element
     * @param maximumSize
     */
    #decodeVisibleStringField(field: string, element: BERElement, maximumSize: number): void {
        const path: string = this.instance.goosePdu[field].getPath()
        this.instance.goosePdu[field].setValue(this.#visibleString(element.value, path))
        if (element.value.length > maximumSize) this.recordError(path, `This VisibleString shall have a maximum size of ${maximumSize} octets`)
        this.#recordFieldEncoding(field, element)
    }

    /**
     * The text of a VisibleString content. An octet above 0x7f is no VisibleString character; it is kept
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
     * The encoding hint given for a goosePdu field (empty when there is none)
     * @param field
     */
    #fieldEncoding(field: string): ElementEncoding {
        const encoding: unknown = this.instance.goosePdu.encoding[field].getValue()
        return encoding && typeof encoding === 'object' ? encoding as ElementEncoding : {}
    }

    /**
     * Encode a goosePdu field element from its content, with the length octets its hint gives
     * @param field
     * @param tag
     * @param content
     */
    #encodeField(field: string, tag: number, content: Buffer): void {
        this.#encodedElements.push(EncodeBERElement(tag, content, this.#fieldEncoding(field).lengthOctets))
    }

    /**
     * Encode an unsigned INTEGER goosePdu field: in its recorded width while the value fits, else minimal
     * @param field
     * @param tag
     * @param value
     */
    #encodeUnsignedField(field: string, tag: number, value: number): void {
        this.#encodedElements.push(this.#unsignedElement(field, tag, value))
    }

    /**
     * An unsigned INTEGER goosePdu field element: in its recorded width while the value fits, else minimal
     * @param field
     * @param tag
     * @param value
     */
    #unsignedElement(field: string, tag: number, value: number): Buffer {
        const content: Buffer = Goose.#fixedWidthContent(BigInt(value), this.#fieldEncoding(field).width, false) ?? UInt32ToBERBuffer(value)
        return EncodeBERElement(tag, content, this.#fieldEncoding(field).lengthOctets)
    }

    /**
     * A goosePdu field IEC 61850-8-1 requires, left out: not written (a decoded goosePdu without it
     * re-encodes as captured), with a warning. Not while the goosePdu goes out as its unparsed raw bytes.
     * @param field
     */
    #requiredLeftOut(field: string): void {
        if (this.goosePduRawFallbackActive()) return
        this.warnRequiredLeftOut(this.instance.goosePdu[field].getPath(), 'the goosePdu (IEC 61850-8-1)')
    }

    /**
     * Decode data TLV items
     * @param dataElements
     * @param path
     * @protected
     */
    protected decodeDataTLVItem(dataElements: BERElement[], path: string): DataItem[] {
        const dataItems: DataItem[] = []
        dataElements.forEach((dataElement: BERElement, index: number): void => {
            const itemPath: string = `${path}[${index}]`
            const value: Buffer = dataElement.value
            const encoding: ElementEncoding = {}
            let dataItem: DataItem
            switch (dataElement.tag) {
                case 0x83: {
                    dataItem = {
                        dataType: ItemDataType.Boolean,
                        value: !!parseInt(value.toString('hex'), 16)
                    }
                    //BER TRUE is any non-zero octet: one encode does not write (01) is kept as captured
                    if (value.length !== 1 || value[0] > 1) encoding.content = value.toString('hex')
                    if (value.length !== 1) this.recordError(itemPath, 'BOOLEAN content shall be 1 octet')
                }
                    break
                case 0x84: {
                    dataItem = this.decodeBitStringItem(value, itemPath)
                    //Encode writes a CODED-ENUM in 2 octets: an empty or 1-octet one is kept as captured
                    if (value.length < 2) encoding.content = value.toString('hex')
                }
                    break
                case 0x85: {
                    dataItem = this.decodeSignedIntegerItem(value, itemPath)
                    const intValue: bigint = BigInt(dataItem.value as number | string)
                    const minimal: Buffer = Buffer.from(Int64ToBERHex(intValue), 'hex')
                    encoding.width = Goose.#integerWidth(intValue, minimal, value, true)
                    //A content no width reproduces (empty, wider than 9 octets) is kept as captured
                    if (encoding.width === undefined && !minimal.equals(value)) encoding.content = value.toString('hex')
                }
                    break
                case 0x86: {
                    dataItem = this.decodeUnsignedIntegerItem(value, itemPath)
                    const uintValue: bigint = BigInt(dataItem.value as number)
                    const minimal: Buffer = Buffer.from(UInt64ToBERHex(uintValue), 'hex')
                    encoding.width = Goose.#integerWidth(uintValue, minimal, value, false)
                    if (encoding.width === undefined && !minimal.equals(value)) encoding.content = value.toString('hex')
                }
                    break
                case 0x87: {
                    dataItem = this.decodeFloatingPointItem(value, itemPath)
                    //A form encode does not write (another exponent width) is kept as captured, and so is a
                    //NaN, which encode would otherwise write as 0
                    if (Number.isNaN(dataItem.value) || !Buffer.from(Float32ToBERHex(dataItem.value as number), 'hex').equals(value)) encoding.content = value.toString('hex')
                }
                    break
                case 0x89: {
                    dataItem = {
                        dataType: ItemDataType.OCTETSTRING,
                        value: value.toString('hex')
                    }
                }
                    break
                case 0x8a: {
                    dataItem = {
                        dataType: ItemDataType.VISIBLESTRING,
                        value: this.#visibleString(value, itemPath)
                    }
                }
                    break
                case 0x91: {
                    //Encode writes the 8 octets of a UtcTime
                    if (value.length !== 8) {
                        this.recordError(itemPath, 'TimeStamp content shall be 8 octets')
                        encoding.content = value.toString('hex')
                    }
                    dataItem = {
                        dataType: ItemDataType.TimeStamp,
                        //BigInt to preserve full 64-bit precision (parseInt would round above 2^53).
                        value: value.length ? BigInt(`0x${value.toString('hex')}`).toString() : '0'
                    }
                }
                    break
                case 0xa2: {
                    dataItem = {
                        dataType: ItemDataType.Structure,
                        value: this.decodeDataTLVItem(ReadBERElements(value), `${itemPath}.value`)
                    }
                }
                    break
                default: {
                    //A type not decoded by field (binary-time [12], bcd [13], mMSString [16], array [1], …):
                    //kept as its tag and content octets, so it re-encodes as captured instead of being dropped
                    dataItem = {
                        dataType: ItemDataType.Unknown,
                        tag: Goose.#tagHex(dataElement.tag),
                        value: value.toString('hex')
                    }
                }
            }
            const itemEncoding: ElementEncoding | undefined = Goose.#elementEncoding(dataElement, encoding)
            if (itemEncoding) dataItem.encoding = itemEncoding
            dataItems.push(dataItem)
        })
        return dataItems
    }

    /**
     * Decode a BIT STRING (tag 0x84) data item
     * CODED-ENUM is 2 octets and Quality 3 octets (the leading unused-bits octet included in the
     * value). A 1-octet content is still a CODED-ENUM; longer bit strings are kept as a Quality bit
     * string of the full content width so no bits are lost.
     * @param value
     * @param path
     * @protected
     */
    protected decodeBitStringItem(value: Buffer, path: string): DataItem {
        if (!value.length) {
            this.recordError(path, 'Empty BIT STRING content, decoded as 0')
            return {dataType: ItemDataType.CODEDENUM, value: 0}
        }
        //Encode writes a CODED-ENUM in 2 octets
        if (value.length === 1) this.recordError(path, 'BIT STRING of 1 octet (no bits) decoded as a CODED-ENUM')
        if (value.length <= 2) return {dataType: ItemDataType.CODEDENUM, value: parseInt(value.toString('hex'), 16)}
        return {
            dataType: ItemDataType.Quality,
            //BigInt so bit strings wider than 53 bits keep every bit.
            value: BigInt(`0x${value.toString('hex')}`).toString(2).padStart(value.length * 8, '0')
        }
    }

    /**
     * Decode a signed BER INTEGER (tag 0x85) data item
     * The content is two's complement (X.690 8.3), so a leading 00 is the sign-extension byte of a
     * positive value and must be kept (00 c8 = +200). The data type is inferred from the content
     * length since the minimal BER encoding carries no declared width.
     * @param value
     * @param path
     * @protected
     */
    protected decodeSignedIntegerItem(value: Buffer, path: string): DataItem {
        if (!value.length) {
            this.recordError(path, 'Empty INTEGER content, decoded as 0')
            return {dataType: ItemDataType.INT8, value: 0}
        }
        let intValue: bigint = BigInt(`0x${value.toString('hex')}`)
        if (value[0] & 0x80) intValue -= 1n << BigInt(value.length * 8)
        if (value.length === 1) return {dataType: ItemDataType.INT8, value: Number(intValue)}
        if (value.length === 2) return {dataType: ItemDataType.INT16, value: Number(intValue)}
        if (value.length <= 4) return {dataType: ItemDataType.INT32, value: Number(intValue)}
        if (value.length > 8) this.recordError(path, 'INTEGER exceeds 64 bits')
        return {dataType: ItemDataType.INT64, value: intValue.toString()}
    }

    /**
     * Decode an unsigned BER INTEGER (tag 0x86) data item
     * A leading 00 is dropped only when it is the mandatory positive-sign pad (next byte has its high
     * bit set), so fixed-width encodings keep their declared width. The data type is then inferred
     * from the remaining content length.
     * @param value
     * @param path
     * @protected
     */
    protected decodeUnsignedIntegerItem(value: Buffer, path: string): DataItem {
        if (!value.length) {
            this.recordError(path, 'Empty INTEGER content, decoded as 0')
            return {dataType: ItemDataType.INT8U, value: 0}
        }
        const content: Buffer = value.length > 1 && value[0] === 0x00 && value[1] & 0x80 ? value.subarray(1) : value
        const uintValue: number = Number(BigInt(`0x${content.toString('hex')}`))
        if (content.length === 1) return {dataType: ItemDataType.INT8U, value: uintValue}
        if (content.length === 2) return {dataType: ItemDataType.INT16U, value: uintValue}
        if (content.length > 4) this.recordError(path, 'Unsigned INTEGER exceeds 32 bits')
        return {dataType: ItemDataType.INT32U, value: uintValue}
    }

    /**
     * Decode a FLOATING-POINT (tag 0x87) data item
     * The first content octet is the exponent width, not part of the number: IEC 61850-8-1 encodes a
     * FLOAT32 as 08 followed by the 4 octets of an IEEE 754 single. A FLOAT64 (exponent width 11, 8
     * octets) keeps its value; other forms read as 0. Either way the item re-encodes as captured until
     * its value changes.
     * @param value
     * @param path
     * @protected
     */
    protected decodeFloatingPointItem(value: Buffer, path: string): DataItem {
        if (value.length === 9 && value[0] === 11) {
            this.recordError(path, 'FLOAT64 (exponent width 11) decoded as FLOAT32', 'warning')
        } else if (value.length !== 5 || value[0] !== 8) {
            this.recordError(path, 'FLOATING-POINT is not a FLOAT32 (exponent width 8, 4 value octets), decoded as 0')
        }
        return {dataType: ItemDataType.FLOAT32, value: Goose.#floatingPointValue(value)}
    }

    /**
     * Encode data TLV items
     * @param dataItems
     * @protected
     */
    protected encodeDataTLVItem(dataItems: DataItem[]): Buffer[] {
        return dataItems
            .map((dataItem: DataItem, index: number): Buffer | null => {
                const errorNodePath: string = this.instance.goosePdu.allData.getPath(index)
                const encoding: ElementEncoding = dataItem.encoding && typeof dataItem.encoding === 'object' ? dataItem.encoding : {}
                switch (dataItem.dataType) {
                    case ItemDataType.Boolean: {
                        //A form encode does not write itself (TRUE as another octet than 01) goes out as captured while it still holds the value
                        const captured: Buffer | undefined = typeof encoding.content === 'string' ? Buffer.from(encoding.content, 'hex') : undefined
                        if (captured && captured.some((octet: number): boolean => octet !== 0) === !!dataItem.value) return EncodeBERElement(0x83, captured, encoding.lengthOctets)
                        return EncodeBERElement(0x83, Buffer.from([dataItem.value ? 1 : 0]), encoding.lengthOctets)
                    }
                    case ItemDataType.INT8: {
                        let intValue: number = dataItem.value
                        if (isNaN(intValue)) this.recordError(errorNodePath, 'Invalid INT8 value')
                        intValue = intValue ? intValue : 0
                        if (intValue < -128 || intValue > 127) this.recordError(errorNodePath, 'Invalid INT8 value')
                        return Goose.#encodeIntegerItem(0x85, BigInt(intValue), Int8ToBERHex(intValue), encoding, true)
                    }
                    case ItemDataType.INT16: {
                        let intValue: number = dataItem.value
                        if (isNaN(intValue)) this.recordError(errorNodePath, 'Invalid INT16 value')
                        intValue = intValue ? intValue : 0
                        if (intValue < -32768 || intValue > 32767) this.recordError(errorNodePath, 'Invalid INT16 value')
                        return Goose.#encodeIntegerItem(0x85, BigInt(intValue), Int16ToBERHex(intValue), encoding, true)
                    }
                    case ItemDataType.INT32: {
                        let intValue: number = dataItem.value
                        if (isNaN(intValue)) this.recordError(errorNodePath, 'Invalid INT32 value')
                        intValue = intValue ? intValue : 0
                        if (intValue < -2147483648 || intValue > 2147483647) this.recordError(errorNodePath, 'Invalid INT32 value')
                        return Goose.#encodeIntegerItem(0x85, BigInt(intValue), Int32ToBERHex(intValue), encoding, true)
                    }
                    case ItemDataType.INT64: {
                        let intValue: bigint = 0n
                        try {
                            intValue = BigInt(dataItem.value ?? 0)
                        } catch (e) {
                            this.recordError(errorNodePath, 'Invalid INT64 value')
                        }
                        if (intValue < BigInt('-9223372036854775808') || intValue > BigInt('9223372036854775807')) this.recordError(errorNodePath, 'Invalid INT64 value')
                        return Goose.#encodeIntegerItem(0x85, intValue, Int64ToBERHex(intValue), encoding, true)
                    }
                    case ItemDataType.INT8U: {
                        let uintValue: number = dataItem.value
                        if (isNaN(uintValue)) this.recordError(errorNodePath, 'Invalid INT8U value')
                        uintValue = uintValue ? uintValue : 0
                        if (uintValue < 0 || uintValue > 255) this.recordError(errorNodePath, 'Invalid INT8U value')
                        return Goose.#encodeIntegerItem(0x86, BigInt(uintValue), UInt8ToBERHex(uintValue), encoding, false)
                    }
                    case ItemDataType.INT16U: {
                        let uintValue: number = dataItem.value
                        if (isNaN(uintValue)) this.recordError(errorNodePath, 'Invalid INT16U value')
                        uintValue = uintValue ? uintValue : 0
                        if (uintValue < 0 || uintValue > 65535) this.recordError(errorNodePath, 'Invalid INT16U value')
                        return Goose.#encodeIntegerItem(0x86, BigInt(uintValue), UInt16ToBERHex(uintValue), encoding, false)
                    }
                    case ItemDataType.INT32U: {
                        let uintValue: number = dataItem.value
                        if (isNaN(uintValue)) this.recordError(errorNodePath, 'Invalid INT32U value')
                        uintValue = uintValue ? uintValue : 0
                        if (uintValue < 0 || uintValue > 4294967295) this.recordError(errorNodePath, 'Invalid INT32U value')
                        return Goose.#encodeIntegerItem(0x86, BigInt(uintValue), UInt32ToBERHex(uintValue), encoding, false)
                    }
                    case ItemDataType.FLOAT32: {
                        //A form encode does not write itself goes out as captured while it still holds the value
                        const captured: Buffer | undefined = encoding.content ? Buffer.from(encoding.content, 'hex') : undefined
                        if (captured && Object.is(Goose.#floatingPointValue(captured), dataItem.value)) return EncodeBERElement(0x87, captured, encoding.lengthOctets)
                        let float32Value: number = dataItem.value
                        if (isNaN(float32Value)) this.recordError(errorNodePath, 'Invalid FLOAT32 value')
                        //Keeps -0 (80000000), which a truthiness check turned into +0
                        float32Value = typeof float32Value === 'number' && !isNaN(float32Value) ? float32Value : 0
                        return EncodeBERElement(0x87, Buffer.from(Float32ToBERHex(float32Value), 'hex'), encoding.lengthOctets)
                    }
                    case ItemDataType.CODEDENUM: {
                        let codedEnumValue: number = dataItem.value
                        if (isNaN(codedEnumValue)) this.recordError(errorNodePath, 'Invalid CODED-ENUM value')
                        codedEnumValue = codedEnumValue ? codedEnumValue : 0
                        if (codedEnumValue < 0 || codedEnumValue > 65535) {
                            this.recordError(errorNodePath, 'Invalid CODED-ENUM value')
                            codedEnumValue = Math.min(Math.max(codedEnumValue, 0), 65535)
                        }
                        //A 0- or 1-octet content kept as captured goes out as captured while it holds the value
                        const capturedEnum: Buffer | undefined = typeof encoding.content === 'string' ? Buffer.from(encoding.content, 'hex') : undefined
                        if (capturedEnum && capturedEnum.length < 2 && (capturedEnum.length ? capturedEnum[0] : 0) === codedEnumValue) return EncodeBERElement(0x84, capturedEnum, encoding.lengthOctets)
                        //A BIT STRING, not an INTEGER: always 2 octets and never sign-padded, so it
                        //re-decodes as CODED-ENUM (a 1-octet or 00-padded 3-octet form did not).
                        return EncodeBERElement(0x84, Buffer.from(UInt16ToHex(codedEnumValue), 'hex'), encoding.lengthOctets)
                    }
                    case ItemDataType.OCTETSTRING: {
                        //Written as given, empty or longer than the 20 octets of IEC 61850-8-1 Table 8 (flagged), so
                        //a decoded item re-encodes as captured
                        const hexText: string = dataItem.value ? dataItem.value : ''
                        if (hexText.length > 40) this.recordError(errorNodePath, 'OCTET-STRING longer than 20 octets', 'warning')
                        return EncodeBERElement(0x89, Buffer.from(hexText, 'hex'), encoding.lengthOctets)
                    }
                    case ItemDataType.VISIBLESTRING: {
                        //Written as given, empty or longer than 35 characters (flagged; IEC 61850 Ed2 VisString
                        //types run to 255), so a decoded item re-encodes as captured
                        const asciiText: string = dataItem.value ? dataItem.value : ''
                        if (asciiText.length > 35) this.recordError(errorNodePath, 'VISIBLE-STRING longer than 35 characters', 'warning')
                        //VISIBLE-STRING is variable length (max 35 ASCII bytes); emit the ASCII
                        //bytes directly. The previous padStart(35*2) used a space fill, so
                        //Buffer.from(<space-prefixed hex>,'hex') stopped at the first space and
                        //produced an empty buffer for any string shorter than 35 chars.
                        return EncodeBERElement(0x8a, Buffer.from(asciiText, 'latin1'), encoding.lengthOctets)
                    }
                    case ItemDataType.TimeStamp: {
                        //Use BigInt + padStart(16,'0') like the top-level goosePdu.t field: a
                        //64-bit TimeStamp exceeds Number precision, and Number.toString(16) can
                        //produce odd-length hex that Buffer.from(...,'hex') would truncate.
                        let timestamp: bigint = 0n
                        try {
                            timestamp = BigInt(dataItem.value)
                        } catch (e) {
                            this.recordError(errorNodePath, 'Invalid TimeStamp value')
                        }
                        const capturedTime: Buffer | undefined = typeof encoding.content === 'string' ? Buffer.from(encoding.content, 'hex') : undefined
                        if (capturedTime && (capturedTime.length ? BigInt(`0x${capturedTime.toString('hex')}`) : 0n) === timestamp) return EncodeBERElement(0x91, capturedTime, encoding.lengthOctets)
                        return EncodeBERElement(0x91, Buffer.from(timestamp.toString(16).padStart(8 * 2, '0'), 'hex'), encoding.lengthOctets)
                    }
                    case ItemDataType.Quality: {
                        let bitString: string = `${dataItem.value}`
                        if (!/^[01]+$/.test(bitString)) {
                            this.recordError(errorNodePath, 'Invalid Quality value')
                            bitString = '0'
                        }
                        //At least 3 octets; a wider bit string keeps its full width. BigInt + padStart
                        //avoids the odd-length hex that Buffer.from(...,'hex') silently truncated.
                        const octets: number = Math.max(3, Math.ceil(bitString.length / 8))
                        return EncodeBERElement(0x84, Buffer.from(BigInt(`0b${bitString}`).toString(16).padStart(octets * 2, '0'), 'hex'), encoding.lengthOctets)
                    }
                    case ItemDataType.Structure: {
                        //A Structure without members (value omitted) is an empty SEQUENCE, not an error.
                        const members: DataItem[] = Array.isArray(dataItem.value) ? dataItem.value : []
                        if (dataItem.value !== undefined && !Array.isArray(dataItem.value)) this.recordError(errorNodePath, 'Invalid Structure value, encoded as empty')
                        return EncodeBERElement(0xa2, Buffer.concat(this.encodeDataTLVItem(members)), encoding.lengthOctets)
                    }
                    case ItemDataType.Unknown: {
                        const tag: string = typeof dataItem.tag === 'string' ? dataItem.tag : ''
                        if (!/^([0-9a-fA-F]{2}){1,4}$/.test(tag)) {
                            this.recordError(`${errorNodePath}.tag`, 'Invalid tag, item ignored')
                            return null
                        }
                        const content: string = typeof dataItem.value === 'string' ? dataItem.value : ''
                        if (!/^([0-9a-fA-F]{2})*$/.test(content)) {
                            this.recordError(`${errorNodePath}.value`, 'Invalid hex value, item ignored')
                            return null
                        }
                        //The tag octets as given, a leading 00 included (a tag number would drop it)
                        const tagOctets: Buffer = Buffer.from(tag, 'hex')
                        const element: Buffer = Buffer.concat([tagOctets, EncodeBERElement(0, Buffer.from(content, 'hex'), encoding.lengthOctets).subarray(1)])
                        this.#checkUnknownItem(errorNodePath, tag, tagOctets, element)
                        return element
                    }
                    default: {
                        this.recordError(errorNodePath, 'Invalid dataType, ignored')
                        return null
                    }
                }
            })
            .filter((value: Buffer | null): value is Buffer => !!value)
    }

    /** The goosePdu of a GOOSE layer added with defaults */
    static #defaultPdu(): Record<string, unknown> {
        return {
            gocbRef: 'LD0/LLN0$GO$gcb01',
            timeAllowedtoLive: 2000,
            datSet: 'LD0/LLN0$DataSet01',
            goID: 'gcb01',
            t: '0',
            stNum: 1,
            sqNum: 0,
            simulation: false,
            confRev: 1,
            ndsCom: false,
            allData: [{dataType: ItemDataType.Boolean, value: false}]
        }
    }

    /**
     * Warn when an Unknown item, written as given, does not read back as the element it was given as: its
     * tag octets are not one whole BER identifier (decode would read the rest as the length), or a
     * constructed tag holds a value that is not a series of BER elements (decode keeps the goosePdu raw).
     * @param errorNodePath
     * @param tag the tag as given (hex)
     * @param tagOctets
     * @param element the item as written
     * @private
     */
    #checkUnknownItem(errorNodePath: string, tag: string, tagOctets: Buffer, element: Buffer): void {
        const identifier: string | undefined = Goose.#identifierProblem(tagOctets)
        if (identifier) return this.recordError(`${errorNodePath}.tag`, `Tag ${tag} is not one BER identifier: ${identifier}; written as given, the item does not decode back as given`, 'warning')
        const read: BERElement | undefined = ReadBERElement(element, 0)
        if (!read || !read.constructed) return
        const malformed: string | undefined = MalformedBER(read.value)
        if (malformed) this.recordError(`${errorNodePath}.value`, `Tag ${tag} marks a constructed element, but the value is not a series of BER elements (${malformed}); written as given, the goosePdu decodes as raw`, 'warning')
    }

    /**
     * Why the octets are not one BER identifier (X.690 8.1.2), or undefined when they are: a first octet
     * whose tag bits are not all ones is the whole identifier; otherwise the octets after it carry bit 8
     * on every one but the last. ReadBERElement takes at most three of them.
     * @param octets
     * @private
     */
    static #identifierProblem(octets: Buffer): string | undefined {
        if ((octets[0] & 0x1f) !== 0x1f) return octets.length > 1 ? `the identifier ends after its first octet, ${octets.subarray(0, 1).toString('hex')}` : undefined
        for (let index: number = 1; index < octets.length; index++) {
            const last: boolean = index === octets.length - 1
            if (!last && !(octets[index] & 0x80)) return `the identifier ends after octet ${index + 1}, ${octets.subarray(0, index + 1).toString('hex')}`
            if (last && !(octets[index] & 0x80)) return undefined
        }
        return 'the identifier continues past its last octet'
    }

    /**
     * BER identifier octets as hex, from the tag number ReadBERElement builds (one octet per base-256 digit)
     * @param tag
     * @private
     */
    static #tagHex(tag: number): string {
        const octets: number[] = []
        for (let remaining: number = tag; !octets.length || remaining > 0; remaining = Math.floor(remaining / 256)) octets.unshift(remaining % 256)
        return Buffer.from(octets).toString('hex')
    }

    public readonly id: string = 'goose'

    public readonly matchKeys: string[] = ['ethertype:88b8']

    public readonly name: string = 'IEC61850 GOOSE'

    public readonly nickname: string = 'GOOSE'

    public match(): boolean {
        if (!this.prevCodecModule) return false
        return this.prevEtherType() === UInt16ToHex(0x88b8)
    }

    public payloadEnd(): number | undefined {
        //Length counts the octets from APPID on: the 8-octet header plus the goosePdu (IEC 61850-8-1).
        //Bytes past it (Ethernet padding, a trailer) are not GOOSE. A Length shorter than the header
        //sets no bound.
        const length: number = this.instance.length.getValue(0)
        return length >= 8 ? this.startPos + length : undefined
    }
}
