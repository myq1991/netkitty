import {ProtocolJSONSchema} from '../schema/ProtocolJSONSchema'
import {ProtocolFieldJSONSchema} from '../schema/ProtocolFieldJSONSchema'
import {BufferToUInt16, BufferToUInt8} from '../helper/BufferToNumber'
import {BufferToHex} from '../helper/BufferToHex'
import {HexToBuffer} from '../helper/HexToBuffer'
import {BaseHeader} from '../abstracts/BaseHeader'
import {HeuristicParent} from '../types/LayerGraph'
import {CodecModule} from '../types/CodecModule'
import {StringContentEncodingEnum} from '../lib/StringContentEncodingEnum'
import {
    Float32ToBuffer,
    Int32ToBuffer,
    UInt16ToBuffer,
    UInt32ToBuffer,
    UInt8ToBuffer
} from '../helper/NumberToBuffer'

/** The fields of a CP56Time2a time tag, as the time-tagged IOA items carry them. */
type CP56Time2a = {
    Milliseconds: number,
    Minutes: number,
    GEN: number,
    MIN_IV: number,
    Hours: number,
    SU: number,
    Day: number,
    DOW: number,
    Month: number,
    Year: number
}

/** Reserved bits of an information element: the field that holds them (a path under the IOA item) and where they sit. */
type ReservedBits = {path: string[], octet: number, start: number, bits: number}

/** The schema of a CP56Time2a held as its own object (the two range times of F_SC_NB_1). */
function cp56Time2aSchema(label: string): ProtocolFieldJSONSchema {
    return {
        type: 'object',
        label: label,
        properties: {
            Milliseconds: {type: 'integer', label: 'Milliseconds', minimum: 0, maximum: 65535},
            Minutes: {type: 'integer', label: 'Minute', minimum: 0, maximum: 63},
            GEN: {type: 'integer', label: 'Reserved', minimum: 0, maximum: 1},
            MIN_IV: {type: 'integer', label: 'Invalid Quality Flag', minimum: 0, maximum: 1},
            Hours: {type: 'integer', label: 'Hour', minimum: 0, maximum: 31},
            SU: {type: 'integer', label: 'Summer Time', minimum: 0, maximum: 1},
            Day: {type: 'integer', label: 'Day Of The Month', minimum: 0, maximum: 31},
            DOW: {type: 'integer', label: 'Day Of The Week', minimum: 0, maximum: 7},
            Month: {type: 'integer', label: 'Month', minimum: 0, maximum: 15},
            Year: {type: 'integer', label: 'Year', minimum: 0, maximum: 127}
        },
        required: ['Milliseconds', 'Minutes', 'GEN', 'MIN_IV', 'Hours', 'SU', 'Day', 'DOW', 'Month', 'Year']
    }
}


/**
 * The reserved bits of each type's information element, by type id: the RES bits of SIQ, DIQ,
 * QDS, SEP, SCO, SPE and OCI (and of QDP, as QDP_RES), and RES2–RES4 of each CP56Time2a (RES1 is
 * GEN). `octet` is element-relative and `start` counts from the octet's most significant bit, as
 * readBits does. Decode keeps a group that is not 0 as a hidden field of the object, encode writes it
 * back, so an object that sets reserved bits re-encodes as captured.
 */
function ReservedBitsByType(): {[typeId: number]: ReservedBits[]} {
    const res: (octet: number, start: number, bits: number, name?: string) => ReservedBits = (octet: number, start: number, bits: number, name: string = 'RES'): ReservedBits => ({path: [name], octet: octet, start: start, bits: bits})
    //CP56Time2a at element octet `at`: RES2 in the hours octet, RES3 in the month octet, RES4 in the year octet
    const time: (at: number, object?: string) => ReservedBits[] = (at: number, object?: string): ReservedBits[] => [
        {path: object ? [object, 'RES2'] : ['RES2'], octet: at + 3, start: 1, bits: 2},
        {path: object ? [object, 'RES3'] : ['RES3'], octet: at + 5, start: 0, bits: 4},
        {path: object ? [object, 'RES4'] : ['RES4'], octet: at + 6, start: 0, bits: 1}
    ]
    const siq: ReservedBits = res(0, 4, 3), diq: ReservedBits = res(0, 4, 2), sco: ReservedBits = res(0, 6, 1)
    const qds: (octet: number) => ReservedBits = (octet: number): ReservedBits => res(octet, 4, 3)
    const qdp: ReservedBits = res(1, 5, 3, 'QDP_RES')
    return {
        1: [siq], 3: [diq], 5: [qds(1)], 7: [qds(4)], 9: [qds(2)], 11: [qds(2)], 13: [qds(4)], 20: [qds(4)],
        30: [siq, ...time(1)], 31: [diq, ...time(1)], 32: [qds(1), ...time(2)], 33: [qds(4), ...time(5)],
        34: [qds(2), ...time(3)], 35: [qds(2), ...time(3)], 36: [qds(4), ...time(5)], 37: time(5),
        38: [res(0, 5, 1), ...time(3)], 39: [res(0, 0, 2), qdp, ...time(4)], 40: [res(0, 0, 4), qdp, ...time(4)],
        45: [sco], 58: [sco, ...time(1)], 59: time(1), 60: time(1), 61: time(3), 62: time(3), 63: time(5), 64: time(4),
        103: time(0), 107: time(2), 126: time(6), 127: [...time(2, 'RangeStartTime'), ...time(9, 'RangeStopTime')]
    }
}

const RESERVED_BITS: {[typeId: number]: ReservedBits[]} = ReservedBitsByType()

export class IEC104_I_Frame extends BaseHeader {

    /**
     * Octets of the information element after an object's 3-octet address, per type id (IEC 60870-5-101 /
     * -104, the same sizes as Wireshark's asdu_length table; 104 C_TS_NA_1 is the 2-octet FBP of -101).
     * Objects are read and written one after another at these sizes. F_SG_NA_1 (125) is NOF + NOS + LOS +
     * the LOS segment octets, so its size is worked out per object. A type id without an entry has no
     * element layout: its ASDU is kept raw.
     */
    static readonly #ELEMENT_OCTETS: {[typeId: number]: number} = {
        1: 1, 3: 1, 5: 2, 7: 5, 9: 3, 11: 3, 13: 5, 15: 5, 20: 5, 21: 2,
        30: 8, 31: 8, 32: 9, 33: 12, 34: 10, 35: 10, 36: 12, 37: 12, 38: 10, 39: 11, 40: 11,
        45: 1, 46: 1, 47: 1, 48: 3, 49: 3, 50: 5, 51: 4,
        58: 8, 59: 8, 60: 8, 61: 10, 62: 10, 63: 12, 64: 11,
        70: 1,
        100: 1, 101: 1, 102: 0, 103: 7, 104: 2, 105: 1, 107: 9,
        110: 3, 111: 3, 112: 5, 113: 1,
        120: 6, 121: 7, 122: 4, 123: 5, 124: 4, 126: 13, 127: 16
    }

    //The messageTypeId of each information object variant, in the order of IOA.items.anyOf: the i-th
    //variant is the information object of type IOA_VARIANT_TYPES[i].
    static readonly #IOA_VARIANT_TYPES: number[] = [
        1, 3, 5, 7, 9, 11, 13, 15, 20, 21,
        30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40,
        45, 46, 47, 48, 49, 50, 51,
        58, 59, 60, 61, 62, 63, 64,
        70,
        100, 101, 102, 103, 104, 105, 107,
        110, 111, 112, 113,
        120, 121, 122, 123, 124, 125, 126, 127
    ]

    /**
     * One standard (draft-07) if/then per type with a variant: a frame's information objects must match
     * the variant of its messageTypeId. Their items carry no discriminator, so without it an object that
     * failed its own type's variant was accepted by any other variant it fitted, and written wrong
     * (M_ST_TB_1 VTI 500 as 116). `type` in the `if` lets Ajv coerce a messageTypeId given as a string
     * before comparing (the `allOf` is evaluated before `properties`); `required` keeps a frame without
     * one from taking every condition. A type without a variant is checked against the anyOf only.
     */
    static #objectsOfType(): ProtocolFieldJSONSchema[] {
        return IEC104_I_Frame.#IOA_VARIANT_TYPES.map((typeId: number, variant: number): ProtocolFieldJSONSchema => ({
            if: {properties: {messageTypeId: {type: 'integer', const: typeId}}, required: ['messageTypeId']},
            then: {properties: {IOA: {items: {$ref: `#/properties/IOA/items/anyOf/${variant}`}}}}
        }))
    }

    /** The IOA variants with their reserved bits declared: hidden, never required, 0 when left out. */
    static #withReservedBits(schema: ProtocolJSONSchema): ProtocolJSONSchema {
        const variants: ProtocolFieldJSONSchema[] = ((schema.properties as Record<string, ProtocolFieldJSONSchema>).IOA.items as ProtocolFieldJSONSchema).anyOf as ProtocolFieldJSONSchema[]
        for (const [typeId, groups] of Object.entries(RESERVED_BITS)) {
            const variant: ProtocolFieldJSONSchema = variants[IEC104_I_Frame.#IOA_VARIANT_TYPES.indexOf(Number(typeId))]
            for (const group of groups) {
                const name: string = group.path[group.path.length - 1]
                const owner: ProtocolFieldJSONSchema = group.path.length > 1 ? (variant.properties as Record<string, ProtocolFieldJSONSchema>)[group.path[0]] : variant
                const properties: Record<string, ProtocolFieldJSONSchema> = owner.properties as Record<string, ProtocolFieldJSONSchema>
                properties[name] = {type: 'integer', label: `Reserved (${name})`, minimum: 0, maximum: 2 ** group.bits - 1, hidden: true}
            }
        }
        return schema
    }

    /** Keep the reserved bits of the object whose element starts at `element`, when they are not 0. */
    protected readReservedBits(typeId: number, element: number, item: any): void {
        if (!item || typeof item !== 'object') return
        for (const group of RESERVED_BITS[typeId] ?? []) {
            const value: number = this.readBits(element + group.octet, 1, group.start, group.bits)
            if (!value) continue
            let owner: any = item
            for (const key of group.path.slice(0, -1)) owner = owner[key]
            if (owner && typeof owner === 'object') owner[group.path[group.path.length - 1]] = value
        }
    }

    /** Write the reserved bits an object carries (left out, they stay 0). */
    protected writeReservedBits(typeId: number, element: number, item: any): void {
        for (const group of RESERVED_BITS[typeId] ?? []) {
            let value: any = item
            for (const key of group.path) value = value && typeof value === 'object' ? value[key] : undefined
            if (typeof value === 'number' && value) this.writeBits(element + group.octet, 1, group.start, group.bits, value)
        }
    }

    /** VTI's value (IEC 60870-5-101 7.2.6.5): a 7-bit two's complement integer, −64 to 63. */
    static #signed7(value: number): number {
        return value >= 64 ? value - 128 : value
    }

    /** True when `typeId` has an element layout (fixed size, or F_SG_NA_1's per-object size). */
    protected hasElementLayout(typeId: number): boolean {
        return IEC104_I_Frame.#ELEMENT_OCTETS[typeId] !== undefined || typeId === 125
    }

    /**
     * Decode: the element octets of the object at `objectOffset`, or undefined when an F_SG_NA_1 object's
     * LOS octet lies at or past `end` (the object cannot be sized).
     */
    protected decodedElementOctets(typeId: number, objectOffset: number, end: number): number | undefined {
        if (typeId !== 125) return IEC104_I_Frame.#ELEMENT_OCTETS[typeId]
        if (objectOffset + 7 > end) return undefined
        return 4 + BufferToUInt8(this.readBytes(objectOffset + 6, 1))
    }

    /**
     * Decode: keep the octets after the last whole information object up to the APDU end as `trailing`,
     * and report that the APDU length does not match what NumIx objects of the type take — longer (Invalid
     * APDU length) or shorter (Short ASDU), naming both lengths.
     */
    #reportObjectArea(typeId: number, sq: number, numberOfObject: number, complete: number, apduLength: number, apduEnd: number, objectsEnd: number): void {
        if (apduEnd > objectsEnd) this.instance.trailing.setValue(BufferToHex(this.readBytes(objectsEnd, apduEnd - objectsEnd)))
        const fixed: number | undefined = IEC104_I_Frame.#ELEMENT_OCTETS[typeId]
        const captured: number = apduEnd - 2
        const given: string = `APDU length ${apduLength}${captured < apduLength ? ` (${captured} octets captured)` : ''}`
        const kept: string = apduEnd > objectsEnd ? `; the ${apduEnd - objectsEnd} octet(s) after them are kept as trailing` : ''
        if (complete < numberOfObject) {
            const needed: string = fixed === undefined ? 'more' : `APDU length ${10 + (sq === 1 ? 3 + numberOfObject * fixed : numberOfObject * (3 + fixed))}`
            this.recordError(this.instance.trailing.getPath(), `Short ASDU: ${given}, but ${numberOfObject} information object(s) of type ${typeId} need ${needed}: ${complete} decoded${kept}`)
            return
        }
        this.recordError(this.instance.trailing.getPath(), `Invalid APDU length: ${given}, but ${numberOfObject} information object(s) of type ${typeId} take APDU length ${objectsEnd - 2}${kept}`)
    }

    /** Encode: the element octets the item takes (an F_SG_NA_1 segment as given, whatever its LOS says). */
    protected encodedElementOctets(typeId: number, item: any): number {
        if (typeId !== 125) return IEC104_I_Frame.#ELEMENT_OCTETS[typeId]
        const segment: unknown = item ? item.Segment : undefined
        return 4 + (typeof segment === 'string' ? HexToBuffer(segment).length : 0)
    }

    /**
     * True when decode preserved an unparsed ASDU (unknown/unsupported type id) and no
     * structured IOA content is present. Encode then re-emits the raw ASDU bytes verbatim;
     * supplying structured IOA turns this false and encode rebuilds from fields.
     */
    protected asduRawFallbackActive(): boolean {
        if (this.instance.raw.isUndefined()) return false
        if (!this.instance.raw.getValue('')) return false
        const ioa: any = this.instance.IOA.isUndefined() ? [] : this.instance.IOA.getValue([])
        return !Array.isArray(ioa) || ioa.length === 0
    }

    /**
     * The number of IOA items encode writes: one per information object (SQ=0) or element (SQ=1).
     */
    protected ioaItemCount(): number {
        const ioa: unknown = this.instance.IOA.getValue([])
        return Array.isArray(ioa) ? ioa.length : 0
    }

    /**
     * Write an information object's 3-octet address. SQ=0 frames carry a per-object address; SQ=1
     * frames carry a single base address (before the first element) with the rest implied by
     * incrementing, so only object 1 writes it.
     */
    protected writeIOAAddress(offset: number, buffer: Buffer, i: number): void {
        const sq: number = this.instance.sqBit.getValue(0)
        if (sq === 1 && i > 1) return
        this.writeBytes(offset, buffer)
    }

    /**
     * Read a 7-octet CP56Time2a (IEC 60870-5-4, IEC 60870-5-101 7.2.6.18) at `offset`: milliseconds (2
     * octets, little-endian), minutes with GEN and IV in bits 7 and 8, hours with SU in bit 8, day of month
     * with day of week in bits 6-8, month, year.
     */
    protected readCP56Time2a(offset: number): CP56Time2a {
        return {
            Milliseconds: this.readBytes(offset, 2).readUInt16LE(),
            Minutes: this.readBits(offset + 2, 1, 2, 6),
            GEN: this.readBits(offset + 2, 1, 1, 1),
            MIN_IV: this.readBits(offset + 2, 1, 0, 1),
            Hours: this.readBits(offset + 3, 1, 3, 5),
            SU: this.readBits(offset + 3, 1, 0, 1),
            Day: this.readBits(offset + 4, 1, 3, 5),
            DOW: this.readBits(offset + 4, 1, 0, 3),
            Month: this.readBits(offset + 5, 1, 4, 4),
            Year: this.readBits(offset + 6, 1, 1, 7)
        }
    }

    /**
     * Write a 7-octet CP56Time2a at `offset`, the inverse of readCP56Time2a.
     */
    protected writeCP56Time2a(offset: number, time: CP56Time2a): void {
        this.writeBytes(offset, UInt16ToBuffer(UInt16ToBuffer(time.Milliseconds).readUInt16LE()))
        this.writeBits(offset + 2, 1, 2, 6, time.Minutes)
        this.writeBits(offset + 2, 1, 1, 1, time.GEN)
        this.writeBits(offset + 2, 1, 0, 1, time.MIN_IV)
        this.writeBits(offset + 3, 1, 3, 5, time.Hours)
        this.writeBits(offset + 3, 1, 0, 1, time.SU)
        this.writeBits(offset + 4, 1, 3, 5, time.Day)
        this.writeBits(offset + 4, 1, 0, 3, time.DOW)
        this.writeBits(offset + 5, 1, 4, 4, time.Month)
        this.writeBits(offset + 6, 1, 1, 7, time.Year)
    }

    public SCHEMA: ProtocolJSONSchema = IEC104_I_Frame.#withReservedBits({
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
            //The octet count after this field (control field + ASDU). Written as given; left out, it is
            //what this layer writes after it, known once the whole APDU is encoded. Nothing is stored in
            //the field until then: IOA tells a left-out length from a given one.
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
            controlField: {
                type: 'string',
                contentEncoding: 'hex',
                label: 'Control Field',
                decode: (): void => {
                    this.instance.controlField.setValue(BufferToHex(this.readBytes(2, 4)))
                },
                encode: (): void => {
                    this.writeBytes(2, HexToBuffer(this.instance.controlField.getValue('0', (nodePath: string): void => this.recordError(nodePath, 'Not Found'))))
                }
            },
            //Send/receive sequence numbers carried in the control field: each is a 15-bit value
            //stored little-endian and left-shifted by 1 (the low bit is the frame-format flag).
            //Exposed read-only for analysis; the authoritative bytes are in controlField above.
            txSequence: {
                type: 'integer',
                readOnly: true,
                label: 'Tx Sequence Number N(S)',
                decode: (): void => {
                    this.instance.txSequence.setValue(this.readBytes(2, 2).readUInt16LE() >> 1)
                }
            },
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
                        case 0: {
                            this.instance.apciType.setValue('I-Format')
                        }
                            break
                        default: {
                            this.recordError(this.instance.apciType.getPath(), 'Illegal acpiType!')
                            this.instance.apciType.setValue(this.readBits(2, 1, 7, 1))
                        }
                    }


                },
                encode: (): void => {
                    const controlType: string = this.instance.apciType.getValue('I-Format', (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    switch (controlType) {
                        case 'I-Format': {
                            this.writeBits(2, 1, 7, 1, 0)
                        }
                            break
                        default: {
                            //Not the label: the raw format bit decode stores for an illegal frame (0/1).
                            //It lives in the first control octet (offset 2), like the I-Format case.
                            const formatBit: number = /^[01]$/.test(`${controlType}`) ? Number(controlType) : NaN
                            if (formatBit !== 0 && formatBit !== 1) this.recordError(this.instance.apciType.getPath(), `Unknown APCI type '${controlType}', encoded as I-Format`, 'error')
                            this.writeBits(2, 1, 7, 1, formatBit === 1 ? 1 : 0)
                        }
                    }
                }
            },
            messageTypeId: {
                type: 'integer',
                label: 'ASDU Type Identification',
                decode: (): void => {
                    const id: number = BufferToUInt8(this.readBytes(6, 1))
                    if (!(1 <= id && id <= 40 || 45 <= id && id <= 51 || 58 <= id && id <= 64 || id === 70 || 100 <= id && id <= 107 || 110 <= id && id <= 113 || 120 <= id && id <= 127)) {
                        this.recordError(this.instance.messageTypeId.getPath(), 'Unknown messageTypeId')

                    }
                    this.instance.messageTypeId.setValue(id)
                },
                encode: (): void => {
                    //A frame with neither a type id nor objects (nor an unparsed ASDU) is a general
                    //interrogation: C_IC_NA_1, cause activation, common address 1 unless given, one object
                    //at IOA 0 with QOI 20 (station interrogation), so a layer added with defaults is a whole
                    //ASDU. A frame that names its type keeps its own objects, as before.
                    if (this.isLeftOut(this.instance.messageTypeId) && this.isLeftOut(this.instance.IOA) && this.isLeftOut(this.instance.raw)) {
                        this.instance.messageTypeId.setValue(100)
                        this.instance.IOA.setValue([{address: 0, QOI: 20}])
                        if (this.isLeftOut(this.instance.causeOfTransmission)) this.instance.causeOfTransmission.setValue(6)
                        if (this.isLeftOut(this.instance.asduAddressField)) this.instance.asduAddressField.setValue(1)
                    }
                    const typeId: number = this.instance.messageTypeId.getValue(0, (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    this.writeBytes(6, UInt8ToBuffer(typeId))
                }
            },
            sqBit: {
                type: 'integer',
                label: 'Structure Qualifier Bit',
                minimum: 0,
                maximum: 1,
                decode: (): void => {
                    const bit: number = this.readBits(7, 1, 0, 1)
                    if (!(bit === 1 || bit === 0)) {
                        return this.recordError(this.instance.sqBit.getPath(), 'Illegal value')
                    }
                    this.instance.sqBit.setValue(bit)
                },
                encode: (): void => {
                    const bit: number = this.instance.sqBit.getValue(0, (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    this.writeBits(7, 1, 0, 1, bit)
                }
            },
            //The number of information objects (SQ=0) or elements (SQ=1). Written as given; left out, it
            //is the number of IOA items, one per object or element in either structure. Encode writes
            //every IOA item whatever this says, so a given count that differs is reported, not obeyed.
            numberOfObject: {
                type: 'integer',
                autoCalculated: true,
                label: 'Number Of Object',
                minimum: 0,
                maximum: 127,
                decode: (): void => {
                    const numberOfObject: number = this.readBits(7, 1, 1, 7)
                    if (!(0 <= numberOfObject && numberOfObject <= 127)) {
                        this.recordError(this.instance.numberOfObject.getPath(), 'Illegal value')
                    }
                    this.instance.numberOfObject.setValue(numberOfObject)
                },
                encode: (): void => {
                    const items: number = this.ioaItemCount()
                    if (!this.isLeftOut(this.instance.numberOfObject)) {
                        const numberOfObject: number = this.instance.numberOfObject.getValue(0)
                        //An unparsed ASDU (raw) rewrites this octet and carries no IOA items to count.
                        if (!this.asduRawFallbackActive()) this.warnIfGivenDiffers(this.instance.numberOfObject, items)
                        this.writeBits(7, 1, 1, 7, numberOfObject)
                        return
                    }
                    let numberOfObject: number = items
                    if (numberOfObject > 127) {
                        this.recordError(this.instance.numberOfObject.getPath(), 'Maximum value is 127')
                        numberOfObject = 127
                    }
                    this.instance.numberOfObject.setValue(numberOfObject)
                    this.writeBits(7, 1, 1, 7, numberOfObject)
                }
            },
            causeOfTransmission: {
                type: 'integer',
                label: 'Cause Of Transmission',
                minimum: 0,
                maximum: 63,
                decode: (): void => {
                    const causeOfTransmission: number = this.readBits(8, 1, 2, 6)
                    if (!(0 <= causeOfTransmission && causeOfTransmission <= 63)) {
                        this.recordError(this.instance.causeOfTransmission.getPath(), 'Illegal value')
                    }
                    this.instance.causeOfTransmission.setValue(causeOfTransmission)
                },
                encode: (): void => {
                    const causeOfTransmission: number = this.instance.causeOfTransmission.getValue(0, (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    this.writeBits(8, 1, 2, 6, causeOfTransmission)
                }
            },
            positiveNegativeBit: {
                type: 'integer',
                label: 'Positive/Negative Bit',
                minimum: 0,
                maximum: 1,
                decode: (): void => {
                    const positiveNegativeBit: number = this.readBits(8, 1, 1, 1)
                    if (!(positiveNegativeBit === 1 || positiveNegativeBit === 0)) {
                        this.recordError(this.instance.positiveNegativeBit.getPath(), 'Illegal value')
                    }
                    this.instance.positiveNegativeBit.setValue(positiveNegativeBit)
                },
                encode: (): void => {
                    const positiveNegativeBit: number = this.instance.positiveNegativeBit.getValue(0, (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    this.writeBits(8, 1, 1, 1, positiveNegativeBit)
                }
            },
            testBit: {
                type: 'integer',
                label: 'Test Bit',
                minimum: 0,
                maximum: 1,
                decode: (): void => {
                    const testBit: number = this.readBits(8, 1, 0, 1)
                    if (!(testBit === 1 || testBit === 0)) {
                        this.recordError(this.instance.testBit.getPath(), 'Illegal value')
                    }
                    this.instance.testBit.setValue(testBit)
                },
                encode: (): void => {
                    const testBit: number = this.instance.testBit.getValue(0, (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    this.writeBits(8, 1, 0, 1, testBit)
                }
            },


            originatorAddress: {
                type: 'integer',
                label: 'Originator Address',
                minimum: 0,
                maximum: 255,
                decode: (): void => {
                    const originatorAddress: number = BufferToUInt8(this.readBytes(9, 1))
                    if (!(0 <= originatorAddress && originatorAddress <= 255)) {
                        this.recordError(this.instance.causeOfTransmission.getPath(), 'Illegal value')
                    }
                    this.instance.originatorAddress.setValue(originatorAddress)
                },
                encode: (): void => {
                    const originatorAddress: number = this.instance.originatorAddress.getValue(0, (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    this.writeBytes(9, UInt8ToBuffer(originatorAddress))
                }
            },
            asduAddressField: {
                type: 'integer',
                label: 'ASDU Address',
                minimum: 0,
                maximum: 65535,
                decode: (): void => {
                    const asduAddressField: number = this.readBytes(10, 2).readUInt16LE()
                    if (!(0 <= asduAddressField && asduAddressField <= 65535)) {
                        this.recordError(this.instance.asduAddressField.getPath(), 'Illegal value')
                    }
                    this.instance.asduAddressField.setValue(asduAddressField)
                },
                encode: (): void => {
                    const asduAddressField: number = this.instance.asduAddressField.getValue(0, (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    const buffer: Buffer = UInt16ToBuffer(asduAddressField)
                    const number: number = buffer.readUInt16LE()
                    this.writeBytes(10, UInt16ToBuffer(number))
                }
            },
            //The CP56Time2a / CP16Time2a time fields accept their full wire width (milliseconds 16 bits,
            //minutes 6, hours 5, day 5, month 4, year 7): a malformed frame decodes to e.g. day 0 or
            //month 13 and must still re-encode, so calendar ranges are not enforced here.
            IOA: {
                type: 'array',
                label: 'Information Object Address',
                items: {
                    anyOf: [
                        //单点信息 M_SP_NA_1 : SIQ
                        {
                            type: 'object',
                            label: 'Single-point Information Without Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                SPI: {
                                    type: 'integer',
                                    label: 'Single-point Information',
                                    minimum: 0,
                                    maximum: 1
                                },
                                BL: {
                                    type: 'integer',
                                    label: 'Blocked Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                SB: {
                                    type: 'integer',
                                    label: 'Substituted Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                NT: {
                                    type: 'integer',
                                    label: 'Topical Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                }
                            },
                            required: ['address', 'SPI', 'BL', 'SB', 'NT', 'IV']
                        },
                        //双点信息 M_DP_NA_1 : DIQ
                        {
                            type: 'object',
                            label: 'Double-point Information Without Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                DPI: {
                                    type: 'integer',
                                    label: 'Double-point Information',
                                    minimum: 0,
                                    maximum: 3
                                },
                                BL: {
                                    type: 'integer',
                                    label: 'Blocked Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                SB: {
                                    type: 'integer',
                                    label: 'Substituted Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                NT: {
                                    type: 'integer',
                                    label: 'Topical Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                }
                            },
                            required: ['address', 'DPI', 'BL', 'SB', 'NT', 'IV']
                        },
                        //步位置信息 M_ST_NA_1 : VTI + QDS
                        {
                            type: 'object',
                            label: 'Step Position Information Without Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                VTI: {
                                    type: 'integer',
                                    label: 'Value With Transient State Indication',
                                    minimum: -64,
                                    maximum: 63
                                },
                                T: {
                                    type: 'integer',
                                    label: 'Transient State',
                                    minimum: 0,
                                    maximum: 1
                                },
                                OV: {
                                    type: 'integer',
                                    label: 'Overflow Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                BL: {
                                    type: 'integer',
                                    label: 'Blocked Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                SB: {
                                    type: 'integer',
                                    label: 'Substituted Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                NT: {
                                    type: 'integer',
                                    label: 'Topical Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                }
                            },
                            required: ['address', 'VTI', 'T', 'OV', 'BL', 'SB', 'NT', 'IV']
                        },
                        //32比特串 M_BO_NA_1 : BSI + QDS
                        {
                            type: 'object',
                            label: 'Bitstring Of 32 Bits Without Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                BSI: {
                                    type: 'integer',
                                    label: 'Bitstring Of 32 Bits',
                                    minimum: 0,
                                    maximum: 4294967295
                                },
                                OV: {
                                    type: 'integer',
                                    label: 'Overflow Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                BL: {
                                    type: 'integer',
                                    label: 'Blocked Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                SB: {
                                    type: 'integer',
                                    label: 'Substituted Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                NT: {
                                    type: 'integer',
                                    label: 'Topical Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                }
                            },
                            required: ['address', 'BSI', 'OV', 'BL', 'SB', 'NT', 'IV']
                        },
                        //归一化测量值 M_ME_NA_1 : NVA + QDS
                        {
                            type: 'object',
                            label: 'Measured Value, Normalized Value Without Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                NVA: {
                                    type: 'integer',
                                    label: 'Normalized Value',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                OV: {
                                    type: 'integer',
                                    label: 'Overflow Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                BL: {
                                    type: 'integer',
                                    label: 'Blocked Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                SB: {
                                    type: 'integer',
                                    label: 'Substituted Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                NT: {
                                    type: 'integer',
                                    label: 'Topical Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                }
                            },
                            required: ['address', 'NVA', 'OV', 'BL', 'SB', 'NT', 'IV']
                        },
                        //标量化测量值 M_ME_NB_1 : SVA + QDS
                        {
                            type: 'object',
                            label: 'Measured Value, Scaled Value Without Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                SVA: {
                                    type: 'integer',
                                    label: 'Scaled Value',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                OV: {
                                    type: 'integer',
                                    label: 'Overflow Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                BL: {
                                    type: 'integer',
                                    label: 'Blocked Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                SB: {
                                    type: 'integer',
                                    label: 'Substituted Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                NT: {
                                    type: 'integer',
                                    label: 'Topical Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                }
                            },
                            required: ['address', 'SVA', 'OV', 'BL', 'SB', 'NT', 'IV']
                        },
                        //浮点型测量值 M_ME_NC_1 : IEEE STD 754 + QDS
                        {
                            type: 'object',
                            label: 'Measured Value, Short Floating Point Value Without Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                IEEE_STD_754: {
                                    type: 'number',
                                    label: 'Short Floating Point Value'
                                },
                                OV: {
                                    type: 'integer',
                                    label: 'Overflow Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                BL: {
                                    type: 'integer',
                                    label: 'Blocked Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                SB: {
                                    type: 'integer',
                                    label: 'Substituted Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                NT: {
                                    type: 'integer',
                                    label: 'Topical Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                }
                            },
                            required: ['address', 'IEEE_STD_754', 'OV', 'BL', 'SB', 'NT', 'IV']
                        },
                        //累计值 M_IT_NA_1 : BCR
                        {
                            type: 'object',
                            label: 'Integrated Total Without Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                BCR: {
                                    type: 'number',
                                    label: 'Binary Counter Reading',
                                    minimum: -2147483648,
                                    maximum: 2147483647
                                },
                                SQ: {
                                    type: 'integer',
                                    label: 'Sequence',
                                    minimum: 0,
                                    maximum: 31
                                },
                                CY: {
                                    type: 'integer',
                                    label: 'Carry',
                                    minimum: 0,
                                    maximum: 1
                                },
                                CA: {
                                    type: 'integer',
                                    label: 'Counter Adjusted',
                                    minimum: 0,
                                    maximum: 1
                                },
                                IV: {
                                    type: 'integer',
                                    label: 'Invalid',
                                    minimum: 0,
                                    maximum: 1
                                }
                            },
                            required: ['address', 'BCR', 'SQ', 'CY', 'CA', 'IV']
                        },
                        //带状态检出的成组单点信息 M_PS_NA_1 : SCD + QDS
                        {
                            type: 'object',
                            label: 'Packed Single Point Information With Status Change Detection',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                SCD: {
                                    type: 'integer',
                                    label: 'Status And Status Change Detection',
                                    minimum: 0,
                                    maximum: 4294967295
                                },
                                OV: {
                                    type: 'integer',
                                    label: 'Overflow Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                BL: {
                                    type: 'integer',
                                    label: 'Blocked Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                SB: {
                                    type: 'integer',
                                    label: 'Substituted Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                NT: {
                                    type: 'integer',
                                    label: 'Topical Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                }
                            },
                            required: ['address', 'OV', 'BL', 'SB', 'NT', 'IV']
                        },
                        //不带品质描述的归一化测量值 M_ME_ND_1 : NVA
                        {
                            type: 'object',
                            label: 'Measured value, Normalized Value Without Quality Descriptor',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                NVA: {
                                    type: 'integer',
                                    label: 'Normalized Value',
                                    minimum: 0,
                                    maximum: 65535
                                }
                            },
                            required: ['address', 'NVA']
                        },
                        //带时标CP56time2a的单点信息 M_SP_TB_1 : SIQ + CP56Time2a
                        {
                            type: 'object',
                            label: 'Single-point Information With CP56Time2a Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                SPI: {
                                    type: 'integer',
                                    label: 'Single-point Information',
                                    minimum: 0,
                                    maximum: 1
                                },
                                BL: {
                                    type: 'integer',
                                    label: 'Blocked Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                SB: {
                                    type: 'integer',
                                    label: 'Substituted Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                NT: {
                                    type: 'integer',
                                    label: 'Topical Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Milliseconds: {
                                    type: 'integer',
                                    label: 'Milliseconds',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                Minutes: {
                                    type: 'integer',
                                    label: 'Minute',
                                    minimum: 0,
                                    maximum: 63
                                },
                                GEN: {
                                    type: 'integer',
                                    label: 'Reserved',
                                    minimum: 0,
                                    maximum: 1
                                },
                                MIN_IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Hours: {
                                    type: 'integer',
                                    label: 'Hour ',
                                    minimum: 0,
                                    maximum: 31
                                },
                                SU: {
                                    type: 'integer',
                                    label: 'Summer Time',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Day: {
                                    type: 'integer',
                                    label: 'Day Of The Month',
                                    minimum: 0,
                                    maximum: 31
                                },
                                DOW: {
                                    type: 'integer',
                                    label: 'Day Of The Week',
                                    minimum: 0,
                                    maximum: 7
                                },
                                Month: {
                                    type: 'integer',
                                    label: 'Month',
                                    minimum: 0,
                                    maximum: 15
                                },
                                Year: {
                                    type: 'integer',
                                    label: 'Year',
                                    minimum: 0,
                                    maximum: 127
                                }
                            },
                            required: ['address', 'SPI', 'BL', 'SB', 'NT', 'IV', 'Milliseconds', 'Minutes', 'GEN', 'MIN_IV', 'Hours', 'SU', 'Day', 'DOW', 'Month', 'Year']
                        },
                        //带时标CP56time2a的双点信息 M_DP_TB_1 : DIQ + CP56Time2a
                        {
                            type: 'object',
                            label: 'Double-point Information With CP56Time2a Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                DPI: {
                                    type: 'integer',
                                    label: 'Double-point Information',
                                    minimum: 0,
                                    maximum: 3
                                },
                                BL: {
                                    type: 'integer',
                                    label: 'Blocked Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                SB: {
                                    type: 'integer',
                                    label: 'Substituted Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                NT: {
                                    type: 'integer',
                                    label: 'Topical Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Milliseconds: {
                                    type: 'integer',
                                    label: 'Milliseconds',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                Minutes: {
                                    type: 'integer',
                                    label: 'Minute',
                                    minimum: 0,
                                    maximum: 63
                                },
                                GEN: {
                                    type: 'integer',
                                    label: 'Reserved',
                                    minimum: 0,
                                    maximum: 1
                                },
                                MIN_IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Hours: {
                                    type: 'integer',
                                    label: 'Hour ',
                                    minimum: 0,
                                    maximum: 31
                                },
                                SU: {
                                    type: 'integer',
                                    label: 'Summer Time',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Day: {
                                    type: 'integer',
                                    label: 'Day Of The Month',
                                    minimum: 0,
                                    maximum: 31
                                },
                                DOW: {
                                    type: 'integer',
                                    label: 'Day Of The Week',
                                    minimum: 0,
                                    maximum: 7
                                },
                                Month: {
                                    type: 'integer',
                                    label: 'Month',
                                    minimum: 0,
                                    maximum: 15
                                },
                                Year: {
                                    type: 'integer',
                                    label: 'Year',
                                    minimum: 0,
                                    maximum: 127
                                }
                            },
                            required: ['address', 'DPI', 'BL', 'SB', 'NT', 'IV', 'Milliseconds', 'Minutes', 'GEN', 'MIN_IV', 'Hours', 'SU', 'Day', 'DOW', 'Month', 'Year']
                        },
                        //带时标CP56time2a的步位置信息 M_ST_TB_1 : VTI + QDS + CP56Time2a
                        {
                            type: 'object',
                            label: 'Step Position Information With CP56Time2a Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                VTI: {
                                    type: 'integer',
                                    label: 'Value With Transient State Indication',
                                    minimum: -64,
                                    maximum: 63
                                },
                                T: {
                                    type: 'integer',
                                    label: 'Transient State',
                                    minimum: 0,
                                    maximum: 1
                                },
                                OV: {
                                    type: 'integer',
                                    label: 'Overflow Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                BL: {
                                    type: 'integer',
                                    label: 'Blocked Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                SB: {
                                    type: 'integer',
                                    label: 'Substituted Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                NT: {
                                    type: 'integer',
                                    label: 'Topical Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Milliseconds: {
                                    type: 'integer',
                                    label: 'Milliseconds',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                Minutes: {
                                    type: 'integer',
                                    label: 'Minute',
                                    minimum: 0,
                                    maximum: 63
                                },
                                GEN: {
                                    type: 'integer',
                                    label: 'Reserved',
                                    minimum: 0,
                                    maximum: 1
                                },
                                MIN_IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Hours: {
                                    type: 'integer',
                                    label: 'Hour ',
                                    minimum: 0,
                                    maximum: 31
                                },
                                SU: {
                                    type: 'integer',
                                    label: 'Summer Time',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Day: {
                                    type: 'integer',
                                    label: 'Day Of The Month',
                                    minimum: 0,
                                    maximum: 31
                                },
                                DOW: {
                                    type: 'integer',
                                    label: 'Day Of The Week',
                                    minimum: 0,
                                    maximum: 7
                                },
                                Month: {
                                    type: 'integer',
                                    label: 'Month',
                                    minimum: 0,
                                    maximum: 15
                                },
                                Year: {
                                    type: 'integer',
                                    label: 'Year',
                                    minimum: 0,
                                    maximum: 127
                                }
                            },
                            required: ['address', 'VTI', 'T', 'OV', 'BL', 'SB', 'NT', 'IV', 'Milliseconds', 'Minutes', 'GEN', 'MIN_IV', 'Hours', 'SU', 'Day', 'DOW', 'Month', 'Year']
                        },
                        //带时标CP56time2a的32比特串 M_BO_TB_1 : BSI + QDS + CP56Time2a
                        {
                            type: 'object',
                            label: 'Bitstring Of 32 Bits With CP56Time2a Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                BSI: {
                                    type: 'integer',
                                    label: 'Bitstring Of 32 Bits',
                                    minimum: 0,
                                    maximum: 4294967295
                                },
                                OV: {
                                    type: 'integer',
                                    label: 'Overflow Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                BL: {
                                    type: 'integer',
                                    label: 'Blocked Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                SB: {
                                    type: 'integer',
                                    label: 'Substituted Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                NT: {
                                    type: 'integer',
                                    label: 'Topical Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Milliseconds: {
                                    type: 'integer',
                                    label: 'Milliseconds',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                Minutes: {
                                    type: 'integer',
                                    label: 'Minute',
                                    minimum: 0,
                                    maximum: 63
                                },
                                GEN: {
                                    type: 'integer',
                                    label: 'Reserved',
                                    minimum: 0,
                                    maximum: 1
                                },
                                MIN_IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Hours: {
                                    type: 'integer',
                                    label: 'Hour ',
                                    minimum: 0,
                                    maximum: 31
                                },
                                SU: {
                                    type: 'integer',
                                    label: 'Summer Time',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Day: {
                                    type: 'integer',
                                    label: 'Day Of The Month',
                                    minimum: 0,
                                    maximum: 31
                                },
                                DOW: {
                                    type: 'integer',
                                    label: 'Day Of The Week',
                                    minimum: 0,
                                    maximum: 7
                                },
                                Month: {
                                    type: 'integer',
                                    label: 'Month',
                                    minimum: 0,
                                    maximum: 15
                                },
                                Year: {
                                    type: 'integer',
                                    label: 'Year',
                                    minimum: 0,
                                    maximum: 127
                                }
                            },
                            required: ['address', 'BSI', 'OV', 'BL', 'SB', 'NT', 'IV', 'Milliseconds', 'Minutes', 'GEN', 'MIN_IV', 'Hours', 'SU', 'Day', 'DOW', 'Month', 'Year']
                        },
                        //带时标CP56time2a的归一化测量值 M_ME_TD_1 = NVA + QDS +CP56Time2a
                        {
                            type: 'object',
                            label: 'Measured Value, Normalized Value With CP56Time2a Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                NVA: {
                                    type: 'integer',
                                    label: 'Normalized Value',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                OV: {
                                    type: 'integer',
                                    label: 'Overflow Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                BL: {
                                    type: 'integer',
                                    label: 'Blocked Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                SB: {
                                    type: 'integer',
                                    label: 'Substituted Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                NT: {
                                    type: 'integer',
                                    label: 'Topical Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Milliseconds: {
                                    type: 'integer',
                                    label: 'Milliseconds',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                Minutes: {
                                    type: 'integer',
                                    label: 'Minute',
                                    minimum: 0,
                                    maximum: 63
                                },
                                GEN: {
                                    type: 'integer',
                                    label: 'Reserved',
                                    minimum: 0,
                                    maximum: 1
                                },
                                MIN_IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Hours: {
                                    type: 'integer',
                                    label: 'Hour ',
                                    minimum: 0,
                                    maximum: 31
                                },
                                SU: {
                                    type: 'integer',
                                    label: 'Summer Time',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Day: {
                                    type: 'integer',
                                    label: 'Day Of The Month',
                                    minimum: 0,
                                    maximum: 31
                                },
                                DOW: {
                                    type: 'integer',
                                    label: 'Day Of The Week',
                                    minimum: 0,
                                    maximum: 7
                                },
                                Month: {
                                    type: 'integer',
                                    label: 'Month',
                                    minimum: 0,
                                    maximum: 15
                                },
                                Year: {
                                    type: 'integer',
                                    label: 'Year',
                                    minimum: 0,
                                    maximum: 127
                                }
                            },
                            required: ['address', 'NVA', 'OV', 'BL', 'SB', 'NT', 'IV', 'Milliseconds', 'Minutes', 'GEN', 'MIN_IV', 'Hours', 'SU', 'Day', 'DOW', 'Month', 'Year']
                        },
                        //带时标CP56time2a的标量化测量值 M_ME_TE_1 = SVA + QDS +CP56Time2a
                        {
                            type: 'object',
                            label: 'Measured Value, Scaled Value With CP56Time2a Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                SVA: {
                                    type: 'integer',
                                    label: 'Scaled Value',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                OV: {
                                    type: 'integer',
                                    label: 'Overflow Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                BL: {
                                    type: 'integer',
                                    label: 'Blocked Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                SB: {
                                    type: 'integer',
                                    label: 'Substituted Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                NT: {
                                    type: 'integer',
                                    label: 'Topical Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Milliseconds: {
                                    type: 'integer',
                                    label: 'Milliseconds',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                Minutes: {
                                    type: 'integer',
                                    label: 'Minute',
                                    minimum: 0,
                                    maximum: 63
                                },
                                GEN: {
                                    type: 'integer',
                                    label: 'Reserved',
                                    minimum: 0,
                                    maximum: 1
                                },
                                MIN_IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Hours: {
                                    type: 'integer',
                                    label: 'Hour ',
                                    minimum: 0,
                                    maximum: 31
                                },
                                SU: {
                                    type: 'integer',
                                    label: 'Summer Time',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Day: {
                                    type: 'integer',
                                    label: 'Day Of The Month',
                                    minimum: 0,
                                    maximum: 31
                                },
                                DOW: {
                                    type: 'integer',
                                    label: 'Day Of The Week',
                                    minimum: 0,
                                    maximum: 7
                                },
                                Month: {
                                    type: 'integer',
                                    label: 'Month',
                                    minimum: 0,
                                    maximum: 15
                                },
                                Year: {
                                    type: 'integer',
                                    label: 'Year',
                                    minimum: 0,
                                    maximum: 127
                                }
                            },
                            required: ['address', 'SVA', 'OV', 'BL', 'SB', 'NT', 'IV', 'Milliseconds', 'Minutes', 'GEN', 'MIN_IV', 'Hours', 'SU', 'Day', 'DOW', 'Month', 'Year']
                        },
                        //带时标CP56time2a的浮点型测量值 M_ME_TF_1 = IEEE STD 754 + QDS +CP56Time2a
                        {
                            type: 'object',
                            label: 'Measured Value, Short Floating Point Value With CP56Time2a Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                IEEE_STD_754: {
                                    type: 'number',
                                    label: 'Short Floating Point Value'
                                },
                                OV: {
                                    type: 'integer',
                                    label: 'Overflow Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                BL: {
                                    type: 'integer',
                                    label: 'Blocked Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                SB: {
                                    type: 'integer',
                                    label: 'Substituted Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                NT: {
                                    type: 'integer',
                                    label: 'Topical Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Milliseconds: {
                                    type: 'integer',
                                    label: 'Milliseconds',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                Minutes: {
                                    type: 'integer',
                                    label: 'Minute',
                                    minimum: 0,
                                    maximum: 63
                                },
                                GEN: {
                                    type: 'integer',
                                    label: 'Reserved',
                                    minimum: 0,
                                    maximum: 1
                                },
                                MIN_IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Hours: {
                                    type: 'integer',
                                    label: 'Hour ',
                                    minimum: 0,
                                    maximum: 31
                                },
                                SU: {
                                    type: 'integer',
                                    label: 'Summer Time',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Day: {
                                    type: 'integer',
                                    label: 'Day Of The Month',
                                    minimum: 0,
                                    maximum: 31
                                },
                                DOW: {
                                    type: 'integer',
                                    label: 'Day Of The Week',
                                    minimum: 0,
                                    maximum: 7
                                },
                                Month: {
                                    type: 'integer',
                                    label: 'Month',
                                    minimum: 0,
                                    maximum: 15
                                },
                                Year: {
                                    type: 'integer',
                                    label: 'Year',
                                    minimum: 0,
                                    maximum: 127
                                }
                            },
                            required: ['address', 'IEEE_STD_754', 'OV', 'BL', 'SB', 'NT', 'IV', 'Milliseconds', 'Minutes', 'GEN', 'MIN_IV', 'Hours', 'SU', 'Day', 'DOW', 'Month', 'Year']
                        },
                        //带时标CP56time2a的累计值 M_IT_TB_1 = BCR + CP56Time2a
                        {
                            type: 'object',
                            label: 'Integrated Total With CP56Time2a Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                BCR: {
                                    type: 'number',
                                    label: 'Binary Counter Reading',
                                    minimum: -2147483648,
                                    maximum: 2147483647
                                },
                                SQ: {
                                    type: 'integer',
                                    label: 'Sequence',
                                    minimum: 0,
                                    maximum: 31
                                },
                                CY: {
                                    type: 'integer',
                                    label: 'Carry',
                                    minimum: 0,
                                    maximum: 1
                                },
                                CA: {
                                    type: 'integer',
                                    label: 'Counter Adjusted',
                                    minimum: 0,
                                    maximum: 1
                                },
                                IV: {
                                    type: 'integer',
                                    label: 'Invalid',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Milliseconds: {
                                    type: 'integer',
                                    label: 'Milliseconds',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                Minutes: {
                                    type: 'integer',
                                    label: 'Minute',
                                    minimum: 0,
                                    maximum: 63
                                },
                                GEN: {
                                    type: 'integer',
                                    label: 'Reserved',
                                    minimum: 0,
                                    maximum: 1
                                },
                                MIN_IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Hours: {
                                    type: 'integer',
                                    label: 'Hour ',
                                    minimum: 0,
                                    maximum: 31
                                },
                                SU: {
                                    type: 'integer',
                                    label: 'Summer Time',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Day: {
                                    type: 'integer',
                                    label: 'Day Of The Month',
                                    minimum: 0,
                                    maximum: 31
                                },
                                DOW: {
                                    type: 'integer',
                                    label: 'Day Of The Week',
                                    minimum: 0,
                                    maximum: 7
                                },
                                Month: {
                                    type: 'integer',
                                    label: 'Month',
                                    minimum: 0,
                                    maximum: 15
                                },
                                Year: {
                                    type: 'integer',
                                    label: 'Year',
                                    minimum: 0,
                                    maximum: 127
                                }
                            },
                            required: ['address', 'BCR', 'SQ', 'CY', 'CA', 'IV', 'Milliseconds', 'Minutes', 'GEN', 'MIN_IV', 'Hours', 'SU', 'Day', 'DOW', 'Month', 'Year']
                        },
                        //带时标CP56time2a的继电器保护装置事件 M_EP_TD_1 = SEP + CP16Time2a +CP56Time2a
                        {
                            type: 'object',
                            label: 'Event Of Protection Equipment With CP56Time2a Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                ES: {
                                    type: 'number',
                                    label: 'Event State',
                                    minimum: 0,
                                    maximum: 3
                                },
                                EI: {
                                    type: 'number',
                                    label: 'Elapsed Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                BL: {
                                    type: 'integer',
                                    label: 'Blocked Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                SB: {
                                    type: 'integer',
                                    label: 'Substituted Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                NT: {
                                    type: 'integer',
                                    label: 'Topical Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Milliseconds_16: {
                                    type: 'integer',
                                    label: 'Milliseconds',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                Milliseconds_56: {
                                    type: 'integer',
                                    label: 'Milliseconds',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                Minutes: {
                                    type: 'integer',
                                    label: 'Minute',
                                    minimum: 0,
                                    maximum: 63
                                },
                                GEN: {
                                    type: 'integer',
                                    label: 'Reserved',
                                    minimum: 0,
                                    maximum: 1
                                },
                                MIN_IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Hours: {
                                    type: 'integer',
                                    label: 'Hour ',
                                    minimum: 0,
                                    maximum: 31
                                },
                                SU: {
                                    type: 'integer',
                                    label: 'Summer Time',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Day: {
                                    type: 'integer',
                                    label: 'Day Of The Month',
                                    minimum: 0,
                                    maximum: 31
                                },
                                DOW: {
                                    type: 'integer',
                                    label: 'Day Of The Week',
                                    minimum: 0,
                                    maximum: 7
                                },
                                Month: {
                                    type: 'integer',
                                    label: 'Month',
                                    minimum: 0,
                                    maximum: 15
                                },
                                Year: {
                                    type: 'integer',
                                    label: 'Year',
                                    minimum: 0,
                                    maximum: 127
                                }
                            },
                            required: ['address', 'ES', 'EI', 'BL', 'SB', 'NT', 'IV', 'Milliseconds_16', 'Milliseconds_56', 'Minutes', 'GEN', 'MIN_IV', 'Hours', 'SU', 'Day', 'DOW', 'Month', 'Year']
                        },
                        //带时标CP56time2a的继电器保护装置成组启动事件 M_EP_TE_1 = SEP + QDP + CP16Time2a +CP56Time2a
                        {
                            type: 'object',
                            label: 'Packed Start Events Of Protection Equipment With CP56Time2a Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                GS: {
                                    type: 'number',
                                    label: 'General Start',
                                    minimum: 0,
                                    maximum: 1
                                },
                                SL1: {
                                    type: 'number',
                                    label: 'Start Of Line 1',
                                    minimum: 0,
                                    maximum: 1
                                },
                                SL2: {
                                    type: 'integer',
                                    label: 'Start Of Line 2',
                                    minimum: 0,
                                    maximum: 1
                                },
                                SL3: {
                                    type: 'integer',
                                    label: 'Start Of Line 3',
                                    minimum: 0,
                                    maximum: 1
                                },
                                SIE: {
                                    type: 'integer',
                                    label: 'Start Of Inverse Event',
                                    minimum: 0,
                                    maximum: 1
                                },
                                SIF: {
                                    type: 'integer',
                                    label: 'Start Of Forward Event',
                                    minimum: 0,
                                    maximum: 1
                                },
                                EI: {
                                    type: 'number',
                                    label: 'Elapsed Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                BL: {
                                    type: 'integer',
                                    label: 'Blocked Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                SB: {
                                    type: 'integer',
                                    label: 'Substituted Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                NT: {
                                    type: 'integer',
                                    label: 'Topical Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Milliseconds_16: {
                                    type: 'integer',
                                    label: 'Milliseconds',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                Milliseconds_56: {
                                    type: 'integer',
                                    label: 'Milliseconds',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                Minutes: {
                                    type: 'integer',
                                    label: 'Minute',
                                    minimum: 0,
                                    maximum: 63
                                },
                                GEN: {
                                    type: 'integer',
                                    label: 'Reserved',
                                    minimum: 0,
                                    maximum: 1
                                },
                                MIN_IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Hours: {
                                    type: 'integer',
                                    label: 'Hour ',
                                    minimum: 0,
                                    maximum: 31
                                },
                                SU: {
                                    type: 'integer',
                                    label: 'Summer Time',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Day: {
                                    type: 'integer',
                                    label: 'Day Of The Month',
                                    minimum: 0,
                                    maximum: 31
                                },
                                DOW: {
                                    type: 'integer',
                                    label: 'Day Of The Week',
                                    minimum: 0,
                                    maximum: 7
                                },
                                Month: {
                                    type: 'integer',
                                    label: 'Month',
                                    minimum: 0,
                                    maximum: 15
                                },
                                Year: {
                                    type: 'integer',
                                    label: 'Year',
                                    minimum: 0,
                                    maximum: 127
                                }
                            },
                            required: ['address', 'GS', 'SL1', 'SL2', 'SL3', 'SIE', 'SIF', 'EI', 'BL', 'SB', 'NT', 'IV', 'Milliseconds_16', 'Milliseconds_56', 'Minutes', 'GEN', 'MIN_IV', 'Hours', 'SU', 'Day', 'DOW', 'Month', 'Year']
                        },
                        //带时标CP56time2a的继电器保护装置成组输出电路信息 M_EP_TF_1 = OCI + QDP + CP16Time2a + CP56Time2a
                        {
                            type: 'object',
                            label: 'Packed Output Circuit Information Of Protection Equipment With CP56Time2a Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                GC: {
                                    type: 'number',
                                    label: 'General Command To Output Circuit',
                                    minimum: 0,
                                    maximum: 1
                                },
                                CL1: {
                                    type: 'number',
                                    label: 'Command To Line 1',
                                    minimum: 0,
                                    maximum: 1
                                },
                                CL2: {
                                    type: 'integer',
                                    label: 'Command To Line 2',
                                    minimum: 0,
                                    maximum: 1
                                },
                                CL3: {
                                    type: 'integer',
                                    label: 'Command To Line 3',
                                    minimum: 0,
                                    maximum: 1
                                },
                                EI: {
                                    type: 'number',
                                    label: 'Elapsed Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                BL: {
                                    type: 'integer',
                                    label: 'Blocked Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                SB: {
                                    type: 'integer',
                                    label: 'Substituted Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                NT: {
                                    type: 'integer',
                                    label: 'Topical Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Milliseconds_16: {
                                    type: 'integer',
                                    label: 'Milliseconds',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                Milliseconds_56: {
                                    type: 'integer',
                                    label: 'Milliseconds',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                Minutes: {
                                    type: 'integer',
                                    label: 'Minute',
                                    minimum: 0,
                                    maximum: 63
                                },
                                GEN: {
                                    type: 'integer',
                                    label: 'Reserved',
                                    minimum: 0,
                                    maximum: 1
                                },
                                MIN_IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Hours: {
                                    type: 'integer',
                                    label: 'Hour ',
                                    minimum: 0,
                                    maximum: 31
                                },
                                SU: {
                                    type: 'integer',
                                    label: 'Summer Time',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Day: {
                                    type: 'integer',
                                    label: 'Day Of The Month',
                                    minimum: 0,
                                    maximum: 31
                                },
                                DOW: {
                                    type: 'integer',
                                    label: 'Day Of The Week',
                                    minimum: 0,
                                    maximum: 7
                                },
                                Month: {
                                    type: 'integer',
                                    label: 'Month',
                                    minimum: 0,
                                    maximum: 15
                                },
                                Year: {
                                    type: 'integer',
                                    label: 'Year',
                                    minimum: 0,
                                    maximum: 127
                                }
                            },
                            required: ['address', 'GC', 'CL1', 'CL2', 'CL3', 'EI', 'BL', 'SB', 'NT', 'IV', 'Milliseconds_16', 'Milliseconds_56', 'Minutes', 'GEN', 'MIN_IV', 'Hours', 'SU', 'Day', 'DOW', 'Month', 'Year']
                        },
                        //单命令 C_SC_NA_1 = SCO
                        {
                            type: 'object',
                            label: 'Single Command Without Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                SCS: {
                                    type: 'number',
                                    label: 'Single Command State',
                                    minimum: 0,
                                    maximum: 1
                                },
                                QU: {
                                    type: 'number',
                                    label: 'Qualifier For The Commands',
                                    minimum: 0,
                                    maximum: 31
                                },
                                S_OR_E: {
                                    type: 'integer',
                                    label: 'Select/Execute State',
                                    minimum: 0,
                                    maximum: 1
                                }
                            },
                            required: ['address', 'SCS', 'QU', 'S_OR_E']
                        },
                        //双命令 C_DC_NA_1 = DCO
                        {
                            type: 'object',
                            label: 'Double Command Without Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                DCS: {
                                    type: 'number',
                                    label: 'Double Command State',
                                    minimum: 0,
                                    maximum: 3
                                },
                                QU: {
                                    type: 'number',
                                    label: 'Qualifier For The Commands',
                                    minimum: 0,
                                    maximum: 31
                                },
                                S_OR_E: {
                                    type: 'integer',
                                    label: 'Select/Execute State',
                                    minimum: 0,
                                    maximum: 1
                                }
                            },
                            required: ['address', 'DCS', 'QU', 'S_OR_E']
                        },
                        //步调节命令 C_RC_NA_1 = RCO
                        {
                            type: 'object',
                            label: 'Regulating Step Command Without Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                RCS: {
                                    type: 'number',
                                    label: 'Status Information Of The Step Command',
                                    minimum: 0,
                                    maximum: 3
                                },
                                QU: {
                                    type: 'number',
                                    label: 'Qualifier For The Commands',
                                    minimum: 0,
                                    maximum: 31
                                },
                                S_OR_E: {
                                    type: 'integer',
                                    label: 'Select/Execute State',
                                    minimum: 0,
                                    maximum: 1
                                }
                            },
                            required: ['address', 'RCS', 'QU', 'S_OR_E']
                        },
                        //设点命令，归一化值 C_SE_NA_1 = NVA + QOS
                        {
                            type: 'object',
                            label: 'Set-point Command, Normalized Value Without Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                NVA: {
                                    type: 'integer',
                                    label: 'Normalized Value',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                QL: {
                                    type: 'number',
                                    label: 'Qualifier Of Set-point Command',
                                    minimum: 0,
                                    maximum: 127
                                },
                                S_OR_E: {
                                    type: 'integer',
                                    label: 'Select/Execute State',
                                    minimum: 0,
                                    maximum: 1
                                }
                            },
                            required: ['address', 'NVA', 'QL', 'S_OR_E']
                        },
                        // //设点命令，标量值 C_SE_NB_1 = SVA + QOS
                        {
                            type: 'object',
                            label: 'Set-point Command, Scaled Value Without Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                SVA: {
                                    type: 'integer',
                                    label: 'Scaled Value',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                QL: {
                                    type: 'number',
                                    label: 'Qualifier Of Set-point Command',
                                    minimum: 0,
                                    maximum: 127
                                },
                                S_OR_E: {
                                    type: 'integer',
                                    label: 'Select/Execute State',
                                    minimum: 0,
                                    maximum: 1
                                }
                            },
                            required: ['address', 'SVA', 'QL', 'S_OR_E']
                        },
                        //设点命令，短浮点值 C_SE_NC_1 = IEEE STD 754 + QOS
                        {
                            type: 'object',
                            label: 'Set-point Command, Short Floating Point Value Without Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                IEEE_STD_754: {
                                    type: 'number',
                                    label: 'Short Floating Point Value'
                                },
                                QL: {
                                    type: 'integer',
                                    label: 'Qualifier Of Set-point Command',
                                    minimum: 0,
                                    maximum: 127
                                },
                                S_OR_E: {
                                    type: 'integer',
                                    label: 'Select/Execute State',
                                    minimum: 0,
                                    maximum: 1
                                }
                            },
                            required: ['address', 'IEEE_STD_754', 'QL', 'S_OR_E']
                        },
                        //32比特串 C_BO_NA_1 = BSI
                        {
                            type: 'object',
                            label: 'Bitstring Of 32 Bits Command Without Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                BSI: {
                                    type: 'integer',
                                    label: 'Bitstring Of 32 Bits',
                                    minimum: 0,
                                    maximum: 4294967295
                                }
                            },
                            required: ['address', 'BSI']
                        },
                        //带时标CP56time2a的单命令 C_SC_TA_1 = SCO + CP56Time2a
                        {
                            type: 'object',
                            label: 'Single Command With CP56Time2a Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                SCS: {
                                    type: 'number',
                                    label: 'Single Command State',
                                    minimum: 0,
                                    maximum: 1
                                },
                                QU: {
                                    type: 'number',
                                    label: 'Qualifier For The Commands',
                                    minimum: 0,
                                    maximum: 31
                                },
                                S_OR_E: {
                                    type: 'integer',
                                    label: 'Select/Execute State',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Milliseconds: {
                                    type: 'integer',
                                    label: 'Milliseconds',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                Minutes: {
                                    type: 'integer',
                                    label: 'Minute',
                                    minimum: 0,
                                    maximum: 63
                                },
                                GEN: {
                                    type: 'integer',
                                    label: 'Reserved',
                                    minimum: 0,
                                    maximum: 1
                                },
                                MIN_IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Hours: {
                                    type: 'integer',
                                    label: 'Hour ',
                                    minimum: 0,
                                    maximum: 31
                                },
                                SU: {
                                    type: 'integer',
                                    label: 'Summer Time',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Day: {
                                    type: 'integer',
                                    label: 'Day Of The Month',
                                    minimum: 0,
                                    maximum: 31
                                },
                                DOW: {
                                    type: 'integer',
                                    label: 'Day Of The Week',
                                    minimum: 0,
                                    maximum: 7
                                },
                                Month: {
                                    type: 'integer',
                                    label: 'Month',
                                    minimum: 0,
                                    maximum: 15
                                },
                                Year: {
                                    type: 'integer',
                                    label: 'Year',
                                    minimum: 0,
                                    maximum: 127
                                }
                            },
                            required: ['address', 'SCS', 'QU', 'S_OR_E', 'Milliseconds', 'Minutes', 'GEN', 'MIN_IV', 'Hours', 'SU', 'Day', 'DOW', 'Month', 'Year']
                        },
                        //带时标CP56time2a的双命令 C_DC_TA_1 = DCO + CP56Time2a
                        {
                            type: 'object',
                            label: 'Double Command With CP56Time2a Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                DCS: {
                                    type: 'number',
                                    label: 'Double Command State',
                                    minimum: 0,
                                    maximum: 3
                                },
                                QU: {
                                    type: 'number',
                                    label: 'Qualifier For The Commands',
                                    minimum: 0,
                                    maximum: 31
                                },
                                S_OR_E: {
                                    type: 'integer',
                                    label: 'Select/Execute State',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Milliseconds: {
                                    type: 'integer',
                                    label: 'Milliseconds',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                Minutes: {
                                    type: 'integer',
                                    label: 'Minute',
                                    minimum: 0,
                                    maximum: 63
                                },
                                GEN: {
                                    type: 'integer',
                                    label: 'Reserved',
                                    minimum: 0,
                                    maximum: 1
                                },
                                MIN_IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Hours: {
                                    type: 'integer',
                                    label: 'Hour ',
                                    minimum: 0,
                                    maximum: 31
                                },
                                SU: {
                                    type: 'integer',
                                    label: 'Summer Time',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Day: {
                                    type: 'integer',
                                    label: 'Day Of The Month',
                                    minimum: 0,
                                    maximum: 31
                                },
                                DOW: {
                                    type: 'integer',
                                    label: 'Day Of The Week',
                                    minimum: 0,
                                    maximum: 7
                                },
                                Month: {
                                    type: 'integer',
                                    label: 'Month',
                                    minimum: 0,
                                    maximum: 15
                                },
                                Year: {
                                    type: 'integer',
                                    label: 'Year',
                                    minimum: 0,
                                    maximum: 127
                                }
                            },
                            required: ['address', 'DCS', 'QU', 'S_OR_E', 'Milliseconds', 'Minutes', 'GEN', 'MIN_IV', 'Hours', 'SU', 'Day', 'DOW', 'Month', 'Year']
                        },
                        //带时标CP56time2a的步调节命令 C_RC_TA_1 = RCO + CP56Time2a
                        {
                            type: 'object',
                            label: 'Regulating Step Command With CP56Time2a Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                RCS: {
                                    type: 'number',
                                    label: 'Status Information Of The Step Command',
                                    minimum: 0,
                                    maximum: 3
                                },
                                QU: {
                                    type: 'number',
                                    label: 'Qualifier For The Commands',
                                    minimum: 0,
                                    maximum: 31
                                },
                                S_OR_E: {
                                    type: 'integer',
                                    label: 'Select/Execute State',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Milliseconds: {
                                    type: 'integer',
                                    label: 'Milliseconds',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                Minutes: {
                                    type: 'integer',
                                    label: 'Minute',
                                    minimum: 0,
                                    maximum: 63
                                },
                                GEN: {
                                    type: 'integer',
                                    label: 'Reserved',
                                    minimum: 0,
                                    maximum: 1
                                },
                                MIN_IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Hours: {
                                    type: 'integer',
                                    label: 'Hour ',
                                    minimum: 0,
                                    maximum: 31
                                },
                                SU: {
                                    type: 'integer',
                                    label: 'Summer Time',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Day: {
                                    type: 'integer',
                                    label: 'Day Of The Month',
                                    minimum: 0,
                                    maximum: 31
                                },
                                DOW: {
                                    type: 'integer',
                                    label: 'Day Of The Week',
                                    minimum: 0,
                                    maximum: 7
                                },
                                Month: {
                                    type: 'integer',
                                    label: 'Month',
                                    minimum: 0,
                                    maximum: 15
                                },
                                Year: {
                                    type: 'integer',
                                    label: 'Year',
                                    minimum: 0,
                                    maximum: 127
                                }
                            },
                            required: ['address', 'RCS', 'QU', 'S_OR_E', 'Milliseconds', 'Minutes', 'GEN', 'MIN_IV', 'Hours', 'SU', 'Day', 'DOW', 'Month', 'Year']
                        },
                        //带时标CP56time2a的设点命令，归一化值 C_SE_TA_1 = NVA + QOS + CP56Time2a
                        {
                            type: 'object',
                            label: 'Set-point Command, Normalized Value With CP56Time2a Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                NVA: {
                                    type: 'integer',
                                    label: 'Normalized Value',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                QL: {
                                    type: 'number',
                                    label: 'Qualifier Of Set-point Command',
                                    minimum: 0,
                                    maximum: 127
                                },
                                S_OR_E: {
                                    type: 'integer',
                                    label: 'Select/Execute State',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Milliseconds: {
                                    type: 'integer',
                                    label: 'Milliseconds',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                Minutes: {
                                    type: 'integer',
                                    label: 'Minute',
                                    minimum: 0,
                                    maximum: 63
                                },
                                GEN: {
                                    type: 'integer',
                                    label: 'Reserved',
                                    minimum: 0,
                                    maximum: 1
                                },
                                MIN_IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Hours: {
                                    type: 'integer',
                                    label: 'Hour ',
                                    minimum: 0,
                                    maximum: 31
                                },
                                SU: {
                                    type: 'integer',
                                    label: 'Summer Time',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Day: {
                                    type: 'integer',
                                    label: 'Day Of The Month',
                                    minimum: 0,
                                    maximum: 31
                                },
                                DOW: {
                                    type: 'integer',
                                    label: 'Day Of The Week',
                                    minimum: 0,
                                    maximum: 7
                                },
                                Month: {
                                    type: 'integer',
                                    label: 'Month',
                                    minimum: 0,
                                    maximum: 15
                                },
                                Year: {
                                    type: 'integer',
                                    label: 'Year',
                                    minimum: 0,
                                    maximum: 127
                                }
                            },
                            required: ['address', 'NVA', 'QL', 'S_OR_E', 'Milliseconds', 'Minutes', 'GEN', 'MIN_IV', 'Hours', 'SU', 'Day', 'DOW', 'Month', 'Year']
                        },
                        //带时标CP56time2a的设点命令，标量值 C_SE_TB_1 = SVA + QOS + CP56Time2a
                        {
                            type: 'object',
                            label: 'Set-point Command, Scaled Value With CP56Time2a Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                SVA: {
                                    type: 'integer',
                                    label: 'Scaled Value',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                QL: {
                                    type: 'number',
                                    label: 'Qualifier Of Set-point Command',
                                    minimum: 0,
                                    maximum: 127
                                },
                                S_OR_E: {
                                    type: 'integer',
                                    label: 'Select/Execute State',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Milliseconds: {
                                    type: 'integer',
                                    label: 'Milliseconds',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                Minutes: {
                                    type: 'integer',
                                    label: 'Minute',
                                    minimum: 0,
                                    maximum: 63
                                },
                                GEN: {
                                    type: 'integer',
                                    label: 'Reserved',
                                    minimum: 0,
                                    maximum: 1
                                },
                                MIN_IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Hours: {
                                    type: 'integer',
                                    label: 'Hour ',
                                    minimum: 0,
                                    maximum: 31
                                },
                                SU: {
                                    type: 'integer',
                                    label: 'Summer Time',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Day: {
                                    type: 'integer',
                                    label: 'Day Of The Month',
                                    minimum: 0,
                                    maximum: 31
                                },
                                DOW: {
                                    type: 'integer',
                                    label: 'Day Of The Week',
                                    minimum: 0,
                                    maximum: 7
                                },
                                Month: {
                                    type: 'integer',
                                    label: 'Month',
                                    minimum: 0,
                                    maximum: 15
                                },
                                Year: {
                                    type: 'integer',
                                    label: 'Year',
                                    minimum: 0,
                                    maximum: 127
                                }
                            },
                            required: ['address', 'SVA', 'QL', 'S_OR_E', 'Milliseconds', 'Minutes', 'GEN', 'MIN_IV', 'Hours', 'SU', 'Day', 'DOW', 'Month', 'Year']
                        },
                        //带时标CP56time2a的设点命令，短浮点值 C_SE_TC_1 = IEEE STD 754 + QOS + CP56Time2a
                        {
                            type: 'object',
                            label: 'Set-point Command, Short Floating Point Value With CP56Time2a Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                IEEE_STD_754: {
                                    type: 'number',
                                    label: 'Short Floating Point Value'
                                },
                                QL: {
                                    type: 'number',
                                    label: 'Qualifier Of Set-point Command',
                                    minimum: 0,
                                    maximum: 127
                                },
                                S_OR_E: {
                                    type: 'integer',
                                    label: 'Select/Execute State',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Milliseconds: {
                                    type: 'integer',
                                    label: 'Milliseconds',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                Minutes: {
                                    type: 'integer',
                                    label: 'Minute',
                                    minimum: 0,
                                    maximum: 63
                                },
                                GEN: {
                                    type: 'integer',
                                    label: 'Reserved',
                                    minimum: 0,
                                    maximum: 1
                                },
                                MIN_IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Hours: {
                                    type: 'integer',
                                    label: 'Hour ',
                                    minimum: 0,
                                    maximum: 31
                                },
                                SU: {
                                    type: 'integer',
                                    label: 'Summer Time',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Day: {
                                    type: 'integer',
                                    label: 'Day Of The Month',
                                    minimum: 0,
                                    maximum: 31
                                },
                                DOW: {
                                    type: 'integer',
                                    label: 'Day Of The Week',
                                    minimum: 0,
                                    maximum: 7
                                },
                                Month: {
                                    type: 'integer',
                                    label: 'Month',
                                    minimum: 0,
                                    maximum: 15
                                },
                                Year: {
                                    type: 'integer',
                                    label: 'Year',
                                    minimum: 0,
                                    maximum: 127
                                }
                            },
                            required: ['address', 'IEEE_STD_754', 'QL', 'S_OR_E', 'Milliseconds', 'Minutes', 'GEN', 'MIN_IV', 'Hours', 'SU', 'Day', 'DOW', 'Month', 'Year']
                        },
                        //带时标CP56time2a的32比特串 C_BO_TA_1 = BSI + CP56Time2a
                        {
                            type: 'object',
                            label: 'Bitstring Of 32 Bits Command With CP56Time2a Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                BSI: {
                                    type: 'integer',
                                    label: 'Bitstring Of 32 Bits',
                                    minimum: 0,
                                    maximum: 4294967295
                                },
                                Milliseconds: {
                                    type: 'integer',
                                    label: 'Milliseconds',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                Minutes: {
                                    type: 'integer',
                                    label: 'Minute',
                                    minimum: 0,
                                    maximum: 63
                                },
                                GEN: {
                                    type: 'integer',
                                    label: 'Reserved',
                                    minimum: 0,
                                    maximum: 1
                                },
                                MIN_IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Hours: {
                                    type: 'integer',
                                    label: 'Hour ',
                                    minimum: 0,
                                    maximum: 31
                                },
                                SU: {
                                    type: 'integer',
                                    label: 'Summer Time',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Day: {
                                    type: 'integer',
                                    label: 'Day Of The Month',
                                    minimum: 0,
                                    maximum: 31
                                },
                                DOW: {
                                    type: 'integer',
                                    label: 'Day Of The Week',
                                    minimum: 0,
                                    maximum: 7
                                },
                                Month: {
                                    type: 'integer',
                                    label: 'Month',
                                    minimum: 0,
                                    maximum: 15
                                },
                                Year: {
                                    type: 'integer',
                                    label: 'Year',
                                    minimum: 0,
                                    maximum: 127
                                }
                            },
                            required: ['address', 'BSI', 'Milliseconds', 'Minutes', 'GEN', 'MIN_IV', 'Hours', 'SU', 'Day', 'DOW', 'Month', 'Year']
                        },
                        //初始化结束 M_EI_NA_1 = COI
                        {
                            type: 'object',
                            label: 'End Of Initialization',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                COI_R: {
                                    type: 'integer',
                                    label: 'Cause Of Initialization',
                                    minimum: 0,
                                    maximum: 127
                                },
                                COI_I: {
                                    type: 'integer',
                                    label: 'Local Parameter Change Flag',
                                    minimum: 0,
                                    maximum: 1
                                }
                            },
                            required: ['address', 'COI_R', 'COI_I']
                        },
                        //总召唤命令 C_IC_NA_1 = QOI
                        {
                            type: 'object',
                            label: 'Interrogation Command',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                QOI: {
                                    type: 'integer',
                                    label: 'Qualifier Of Interrogation Command',
                                    minimum: 0,
                                    maximum: 255
                                }
                            },
                            required: ['address', 'QOI']
                        },
                        //电能脉冲召唤命令 C_CI_NA_1 = QCC
                        {
                            type: 'object',
                            label: 'Counter Interrogation Command',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                RQT: {
                                    type: 'integer',
                                    label: 'Request Qualifier Of Counter Interrogation Command',
                                    minimum: 0,
                                    maximum: 63
                                },
                                FRZ: {
                                    type: 'integer',
                                    label: 'Freeze/reset Qualifier Of Counter Interrogation Command',
                                    minimum: 0,
                                    maximum: 3
                                }
                            },
                            required: ['address', 'RQT', 'FRZ']
                        },
                        //读命令 C_RD_NA_1 = NULL: the information object is its address alone (IEC 60870-5-101
                        //7.3.4.1), no information element. READ is accepted for input written before and
                        //ignored with a warning; additionalProperties keeps this address-only branch from
                        //accepting another type's item.
                        {
                            type: 'object',
                            label: 'Read Command',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                READ: {
                                    type: 'integer',
                                    label: 'Read (not on the wire, ignored)',
                                    hidden: true,
                                    minimum: 0,
                                    maximum: 255
                                }
                            },
                            required: ['address'],
                            additionalProperties: false
                        },
                        //时钟同步命令 C_CS_NA_1 = CP56Time2a
                        {
                            type: 'object',
                            label: 'CP56Time2a Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                Milliseconds: {
                                    type: 'integer',
                                    label: 'Milliseconds',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                Minutes: {
                                    type: 'integer',
                                    label: 'Minute',
                                    minimum: 0,
                                    maximum: 63
                                },
                                GEN: {
                                    type: 'integer',
                                    label: 'Reserved',
                                    minimum: 0,
                                    maximum: 1
                                },
                                MIN_IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Hours: {
                                    type: 'integer',
                                    label: 'Hour ',
                                    minimum: 0,
                                    maximum: 31
                                },
                                SU: {
                                    type: 'integer',
                                    label: 'Summer Time',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Day: {
                                    type: 'integer',
                                    label: 'Day Of The Month',
                                    minimum: 0,
                                    maximum: 31
                                },
                                DOW: {
                                    type: 'integer',
                                    label: 'Day Of The Week',
                                    minimum: 0,
                                    maximum: 7
                                },
                                Month: {
                                    type: 'integer',
                                    label: 'Month',
                                    minimum: 0,
                                    maximum: 15
                                },
                                Year: {
                                    type: 'integer',
                                    label: 'Year',
                                    minimum: 0,
                                    maximum: 127
                                }
                            },
                            required: ['address', 'Milliseconds', 'Minutes', 'GEN', 'MIN_IV', 'Hours', 'SU', 'Day', 'DOW', 'Month', 'Year']
                        },
                        //(IEC101)Test Command C_TS_NA_1 = FBP
                        {
                            type: 'object',
                            label: 'Test Command Without Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                FBP: {
                                    type: 'integer',
                                    label: 'Fixed Test Pattern',
                                    minimum: 0,
                                    maximum: 65535
                                }
                            },
                            required: ['address', 'FBP']
                        },
                        //复位进程命令 C_RP_NA_1 = QRP
                        {
                            type: 'object',
                            label: 'Reset Process Command',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                QRP: {
                                    type: 'integer',
                                    label: 'Qualifier for the process reset command',
                                    minimum: 0,
                                    maximum: 255
                                }
                            },
                            required: ['address', 'QRP']
                        },
                        //带时标CP56time2a的测试命令 C_TS_TA_1 = TSC + CP56time2a
                        {
                            type: 'object',
                            label: 'Test Command With CP56Time2a Time Tag',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                TSC: {
                                    type: 'integer',
                                    label: 'Test Counter',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                Milliseconds: {
                                    type: 'integer',
                                    label: 'Milliseconds',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                Minutes: {
                                    type: 'integer',
                                    label: 'Minute',
                                    minimum: 0,
                                    maximum: 63
                                },
                                GEN: {
                                    type: 'integer',
                                    label: 'Reserved',
                                    minimum: 0,
                                    maximum: 1
                                },
                                MIN_IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Hours: {
                                    type: 'integer',
                                    label: 'Hour ',
                                    minimum: 0,
                                    maximum: 31
                                },
                                SU: {
                                    type: 'integer',
                                    label: 'Summer Time',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Day: {
                                    type: 'integer',
                                    label: 'Day Of The Month',
                                    minimum: 0,
                                    maximum: 31
                                },
                                DOW: {
                                    type: 'integer',
                                    label: 'Day Of The Week',
                                    minimum: 0,
                                    maximum: 7
                                },
                                Month: {
                                    type: 'integer',
                                    label: 'Month',
                                    minimum: 0,
                                    maximum: 15
                                },
                                Year: {
                                    type: 'integer',
                                    label: 'Year',
                                    minimum: 0,
                                    maximum: 127
                                }
                            },
                            required: ['address', 'TSC', 'Milliseconds', 'Minutes', 'GEN', 'MIN_IV', 'Hours', 'SU', 'Day', 'DOW', 'Month', 'Year']
                        },
                        //归一化测量值 P_ME_NA_1 = NVA + QPM
                        {
                            type: 'object',
                            label: 'Parameter Of Measured Value, Normalized Value',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                NVA: {
                                    type: 'integer',
                                    label: 'Normalized Value',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                KPA: {
                                    type: 'integer',
                                    label: 'Kind Of Parameter',
                                    minimum: 0,
                                    maximum: 63
                                },
                                POP: {
                                    type: 'integer',
                                    label: 'POP',
                                    minimum: 0,
                                    maximum: 1
                                },
                                LPC: {
                                    type: 'integer',
                                    label: 'Local Parameter Change Flag',
                                    minimum: 0,
                                    maximum: 1
                                }
                            },
                            required: ['address', 'NVA', 'KPA', 'POP', 'LPC']
                        },
                        //标量化测量值 P_ME_NB_1 = SVA + QPM
                        {
                            type: 'object',
                            label: 'Parameter Of Measured Value, Scaled Value',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                SVA: {
                                    type: 'integer',
                                    label: 'Scaled Value',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                KPA: {
                                    type: 'integer',
                                    label: 'Kind Of Parameter',
                                    minimum: 0,
                                    maximum: 63
                                },
                                POP: {
                                    type: 'integer',
                                    label: 'POP',
                                    minimum: 0,
                                    maximum: 1
                                },
                                LPC: {
                                    type: 'integer',
                                    label: 'Local Parameter Change Flag',
                                    minimum: 0,
                                    maximum: 1
                                }
                            },
                            required: ['address', 'SVA', 'KPA', 'POP', 'LPC']
                        },
                        //浮点测量值 P_ME_NC_1 = IEEE STD 754 + QPM
                        {
                            type: 'object',
                            label: 'Parameter Of Measured Value, Short Floating Point Value',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                IEEE_STD_754: {
                                    type: 'number',
                                    label: 'Short Floating Point Value'
                                },
                                KPA: {
                                    type: 'integer',
                                    label: 'Kind Of Parameter',
                                    minimum: 0,
                                    maximum: 63
                                },
                                POP: {
                                    type: 'integer',
                                    label: 'POP',
                                    minimum: 0,
                                    maximum: 1
                                },
                                LPC: {
                                    type: 'integer',
                                    label: 'Local Parameter Change Flag',
                                    minimum: 0,
                                    maximum: 1
                                }
                            },
                            required: ['address', 'IEEE_STD_754', 'KPA', 'POP', 'LPC']
                        },
                        //参数激活 P_AC_NA_1 = QPA
                        {
                            type: 'object',
                            label: 'Parameter Activation',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                QPA: {
                                    type: 'integer',
                                    label: 'Qualifier Of The Parameter Activation',
                                    minimum: 0,
                                    maximum: 255
                                }
                            },
                            required: ['address', 'QPA']
                        },
                        //文件已准备好 F_FR_NA_1 = NOF + LOF + FRQ
                        {
                            type: 'object',
                            label: 'File Ready',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                NOF: {
                                    type: 'integer',
                                    label: 'Name Of File',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                LOF: {
                                    type: 'integer',
                                    label: 'Length Of File',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                FRQ: {
                                    type: 'integer',
                                    label: 'File Ready Qualifier',
                                    minimum: 0,
                                    maximum: 255
                                }
                            },
                            required: ['address', 'NOF', 'LOF', 'FRQ']
                        },
                        //节点已准备好 F_SR_NA_1 = NOF + NOS + LOF + SRQ
                        {
                            type: 'object',
                            label: 'Section ready',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                NOF: {
                                    type: 'integer',
                                    label: 'Name Of File',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                NOS: {
                                    type: 'integer',
                                    label: 'Name Of Section',
                                    minimum: 0,
                                    maximum: 255
                                },
                                LOF: {
                                    type: 'integer',
                                    label: 'Length Of File',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                SRQ: {
                                    type: 'integer',
                                    label: 'Section Ready Qualifier',
                                    minimum: 0,
                                    maximum: 255
                                }
                            },
                            required: ['address', 'NOF', 'NOS', 'LOF', 'SRQ']
                        },
                        //召唤目录，选择文件，召唤文件，选择节 F_SC_NA_1 = NOF + NOS + SCQ
                        {
                            type: 'object',
                            label: 'Call Directory, Select File, Call File, Call Section',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                NOF: {
                                    type: 'integer',
                                    label: 'Name Of File',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                NOS: {
                                    type: 'integer',
                                    label: 'Name Of Section',
                                    minimum: 0,
                                    maximum: 255
                                },
                                SCQ: {
                                    type: 'integer',
                                    label: 'Selection And Call Qualifier',
                                    minimum: 0,
                                    maximum: 255
                                }
                            },
                            required: ['address', 'NOF', 'NOS', 'SCQ']
                        },
                        //最后的节，最后的段 F_LS_NA_1 = NOF + NOS + LSQ + CHS
                        {
                            type: 'object',
                            label: 'Last Section, Last Segment',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                NOF: {
                                    type: 'integer',
                                    label: 'Name Of File',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                NOS: {
                                    type: 'integer',
                                    label: 'Name Of Section',
                                    minimum: 0,
                                    maximum: 255
                                },
                                LSQ: {
                                    type: 'integer',
                                    label: 'Last Segment Qualifier',
                                    minimum: 0,
                                    maximum: 255
                                },
                                CHS: {
                                    type: 'integer',
                                    label: 'Checksum',
                                    minimum: 0,
                                    maximum: 255
                                }
                            },
                            required: ['address', 'NOF', 'NOS', 'LSQ', 'CHS']
                        },
                        //确认文件，确认节 F_FA_NA_1 = NOF + NOS + AFQ
                        {
                            type: 'object',
                            label: 'ACK File, ACK Section',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                NOF: {
                                    type: 'integer',
                                    label: 'Name Of File',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                NOS: {
                                    type: 'integer',
                                    label: 'Name Of Section',
                                    minimum: 0,
                                    maximum: 255
                                },
                                AFQ: {
                                    type: 'integer',
                                    label: 'Confirmation Qualifier',
                                    minimum: 0,
                                    maximum: 255
                                }
                            },
                            required: ['address', 'NOF', 'NOS', 'AFQ']
                        },
                        //段 F_SG_NA_1 = NOF + NOS + LOS + Segment
                        {
                            type: 'object',
                            label: 'Segment',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                NOF: {
                                    type: 'integer',
                                    label: 'Name Of File',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                NOS: {
                                    type: 'integer',
                                    label: 'Name Of Section',
                                    minimum: 0,
                                    maximum: 255
                                },
                                LOS: {
                                    type: 'integer',
                                    label: 'Length Of Segment',
                                    minimum: 0,
                                    maximum: 255
                                },
                                Segment: {
                                    type: 'string',
                                    contentEncoding: StringContentEncodingEnum.HEX,
                                    label: 'Segment'
                                }
                            },
                            required: ['address', 'NOF', 'NOS', 'LOS', 'Segment']
                        },
                        //目录 F_DR_TA_1 = NOF + LOF + SOF + CP56Time2a
                        {
                            type: 'object',
                            label: 'Directory',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                NOF: {
                                    type: 'integer',
                                    label: 'Name Of File',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                LOF: {
                                    type: 'integer',
                                    label: 'Length Of File',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                SOF: {
                                    type: 'integer',
                                    label: 'Status Of File',
                                    minimum: 0,
                                    maximum: 255
                                },
                                Milliseconds: {
                                    type: 'integer',
                                    label: 'Milliseconds',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                Minutes: {
                                    type: 'integer',
                                    label: 'Minute',
                                    minimum: 0,
                                    maximum: 63
                                },
                                GEN: {
                                    type: 'integer',
                                    label: 'Reserved',
                                    minimum: 0,
                                    maximum: 1
                                },
                                MIN_IV: {
                                    type: 'integer',
                                    label: 'Invalid Quality Flag',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Hours: {
                                    type: 'integer',
                                    label: 'Hour ',
                                    minimum: 0,
                                    maximum: 31
                                },
                                SU: {
                                    type: 'integer',
                                    label: 'Summer Time',
                                    minimum: 0,
                                    maximum: 1
                                },
                                Day: {
                                    type: 'integer',
                                    label: 'Day Of The Month',
                                    minimum: 0,
                                    maximum: 31
                                },
                                DOW: {
                                    type: 'integer',
                                    label: 'Day Of The Week',
                                    minimum: 0,
                                    maximum: 7
                                },
                                Month: {
                                    type: 'integer',
                                    label: 'Month',
                                    minimum: 0,
                                    maximum: 15
                                },
                                Year: {
                                    type: 'integer',
                                    label: 'Year',
                                    minimum: 0,
                                    maximum: 127
                                }
                            },
                            required: ['address', 'NOF', 'LOF', 'SOF', 'Milliseconds', 'Minutes', 'GEN', 'MIN_IV', 'Hours', 'SU', 'Day', 'DOW', 'Month', 'Year']
                        },
                        //日志查询，请求存档文件 F_SC_NB_1 = NOF + CP56Time2a (range start) + CP56Time2a (range stop)
                        {
                            type: 'object',
                            label: 'Query Log, Request Archive File',
                            properties: {
                                address: {
                                    type: 'integer',
                                    label: 'Address',
                                    minimum: 0,
                                    maximum: 16777215
                                },
                                NOF: {
                                    type: 'integer',
                                    label: 'Name Of File',
                                    minimum: 0,
                                    maximum: 65535
                                },
                                RangeStartTime: cp56Time2aSchema('Range Start Time'),
                                RangeStopTime: cp56Time2aSchema('Range Stop Time')
                            },
                            required: ['address', 'NOF', 'RangeStartTime', 'RangeStopTime']
                        }

                    ]
                },

                decode: (): void => {
                    const numberOfObject: number = this.instance.numberOfObject.getValue(0, (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    const typeId: number = this.instance.messageTypeId.getValue(0, (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    const apduLength: number = this.instance.apduLength.getValue(0, (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    //SQ=0: each object is [IOA(3)][element]. SQ=1: a single [IOA(3)] followed by N
                    //addressless elements whose addresses increment from that base. objectOffset is the
                    //per-object base; for SQ=1 it advances by the element size (no per-object address),
                    //so element fields (objectOffset+3+…) still land correctly. Objects are read one after
                    //another at their type's element size, from the start of the object area, and only
                    //while a whole object lies inside the APDU; whatever follows the last whole object up
                    //to the APDU end is kept as `trailing` and reported, so it re-encodes as captured.
                    const sq: number = this.instance.sqBit.getValue(0)
                    const layout: boolean = this.hasElementLayout(typeId)
                    const apduEnd: number = Math.min(2 + apduLength, this.packet.length - this.startPos)
                    let nextOffset: number = 12
                    let objectsEnd: number = 12
                    let complete: number = 0
                    const IOA_arr: any[] = []
                    Loop: for (let i: number = 1; i <= numberOfObject; i++) {
                        const objectOffset: number = nextOffset
                        const elementOctets: number | undefined = layout ? this.decodedElementOctets(typeId, objectOffset, apduEnd) : undefined
                        if (layout && (elementOctets === undefined || objectOffset + 3 + elementOctets > apduEnd)) break
                        const address: number = sq === 1
                            ? this.readBytes(12, 3).readUIntLE(0, 3) + (i - 1)
                            : this.readBytes(objectOffset, 3).readUIntLE(0, 3)
                        const buffer: Buffer = Buffer.alloc(3)
                        buffer.writeUintBE(address, 0, 3)
                        if (!(0 <= address && address <= 16777215)) {
                            this.recordError(this.instance.IOA_address.getPath(), 'Illegal value')
                        }
                        switch (typeId) {
                            //单点信息 M_SP_NA_1 : SIQ
                            case 1: {
                                const SPI: number = this.readBits(objectOffset + 3, 1, 7, 1)
                                const BL: number = this.readBits(objectOffset + 3, 1, 3, 1)
                                const SB: number = this.readBits(objectOffset + 3, 1, 2, 1)
                                const NT: number = this.readBits(objectOffset + 3, 1, 1, 1)
                                const IV: number = this.readBits(objectOffset + 3, 1, 0, 1)
                                const M_SP_NA_1: {
                                    address: number,
                                    SPI: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                } = {
                                    address: 0,
                                    SPI: 0,
                                    BL: 0,
                                    SB: 0,
                                    NT: 0,
                                    IV: 0
                                }
                                M_SP_NA_1.address = buffer.readUintBE(0, 3)
                                M_SP_NA_1.SPI = SPI
                                M_SP_NA_1.BL = BL
                                M_SP_NA_1.SB = SB
                                M_SP_NA_1.NT = NT
                                M_SP_NA_1.IV = IV
                                IOA_arr.push(M_SP_NA_1)
                            }
                                break
                            //双点信息 M_DP_NA_1 : DIQ
                            case 3: {
                                const DPI: number = this.readBits(objectOffset + 3, 1, 6, 2)
                                const BL: number = this.readBits(objectOffset + 3, 1, 3, 1)
                                const SB: number = this.readBits(objectOffset + 3, 1, 2, 1)
                                const NT: number = this.readBits(objectOffset + 3, 1, 1, 1)
                                const IV: number = this.readBits(objectOffset + 3, 1, 0, 1)
                                const M_DP_NA_1: {
                                    address: number,
                                    DPI: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                } = {
                                    address: 0,
                                    DPI: 0,
                                    BL: 0,
                                    SB: 0,
                                    NT: 0,
                                    IV: 0
                                }
                                M_DP_NA_1.address = buffer.readUintBE(0, 3)
                                M_DP_NA_1.DPI = DPI
                                M_DP_NA_1.BL = BL
                                M_DP_NA_1.SB = SB
                                M_DP_NA_1.NT = NT
                                M_DP_NA_1.IV = IV
                                IOA_arr.push(M_DP_NA_1)
                            }
                                break
                            //步位置信息 M_ST_NA_1 : VTI + QDS
                            case 5: {
                                const VTI: number = IEC104_I_Frame.#signed7(this.readBits(objectOffset + 3, 1, 1, 7))
                                const T: number = this.readBits(objectOffset + 3, 1, 0, 1)
                                const OV: number = this.readBits(objectOffset + 4, 1, 7, 1)
                                const BL: number = this.readBits(objectOffset + 4, 1, 3, 1)
                                const SB: number = this.readBits(objectOffset + 4, 1, 2, 1)
                                const NT: number = this.readBits(objectOffset + 4, 1, 1, 1)
                                const IV: number = this.readBits(objectOffset + 4, 1, 0, 1)
                                const M_ST_NA_1: {
                                    address: number,
                                    VTI: number,
                                    T: number,
                                    OV: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                } = {
                                    address: 0,
                                    VTI: 0,
                                    T: 0,
                                    OV: 0,
                                    BL: 0,
                                    SB: 0,
                                    NT: 0,
                                    IV: 0
                                }
                                M_ST_NA_1.address = buffer.readUintBE(0, 3)
                                M_ST_NA_1.VTI = VTI
                                M_ST_NA_1.T = T
                                M_ST_NA_1.OV = OV
                                M_ST_NA_1.BL = BL
                                M_ST_NA_1.SB = SB
                                M_ST_NA_1.NT = NT
                                M_ST_NA_1.IV = IV
                                IOA_arr.push(M_ST_NA_1)
                            }
                                break
                            //32比特串 M_BO_NA_1 : BSI + QDS
                            case 7: {
                                const BSI: number = this.readBytes(objectOffset + 3, 4).readUInt32LE()
                                const OV: number = this.readBits(objectOffset + 7, 1, 7, 1)
                                const BL: number = this.readBits(objectOffset + 7, 1, 3, 1)
                                const SB: number = this.readBits(objectOffset + 7, 1, 2, 1)
                                const NT: number = this.readBits(objectOffset + 7, 1, 1, 1)
                                const IV: number = this.readBits(objectOffset + 7, 1, 0, 1)
                                const M_BO_NA_1: {
                                    address: number,
                                    BSI: number,
                                    OV: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                } = {
                                    address: 0,
                                    BSI: 0,
                                    OV: 0,
                                    BL: 0,
                                    SB: 0,
                                    NT: 0,
                                    IV: 0
                                }
                                M_BO_NA_1.address = buffer.readUintBE(0, 3)
                                M_BO_NA_1.BSI = BSI
                                M_BO_NA_1.OV = OV
                                M_BO_NA_1.BL = BL
                                M_BO_NA_1.SB = SB
                                M_BO_NA_1.NT = NT
                                M_BO_NA_1.IV = IV
                                IOA_arr.push(M_BO_NA_1)
                            }
                                break
                            //归一化测量值 M_ME_NA_1 : NVA + QDS
                            case 9: {
                                const NVA: number = this.readBytes(objectOffset + 3, 2).readUInt16LE()
                                const OV: number = this.readBits(objectOffset + 5, 1, 7, 1)
                                const BL: number = this.readBits(objectOffset + 5, 1, 3, 1)
                                const SB: number = this.readBits(objectOffset + 5, 1, 2, 1)
                                const NT: number = this.readBits(objectOffset + 5, 1, 1, 1)
                                const IV: number = this.readBits(objectOffset + 5, 1, 0, 1)
                                const M_ME_NA_1: {
                                    address: number,
                                    NVA: number,
                                    OV: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                } = {
                                    address: 0,
                                    NVA: 0,
                                    OV: 0,
                                    BL: 0,
                                    SB: 0,
                                    NT: 0,
                                    IV: 0
                                }
                                M_ME_NA_1.address = buffer.readUintBE(0, 3)
                                M_ME_NA_1.NVA = NVA
                                M_ME_NA_1.OV = OV
                                M_ME_NA_1.BL = BL
                                M_ME_NA_1.SB = SB
                                M_ME_NA_1.NT = NT
                                M_ME_NA_1.IV = IV
                                IOA_arr.push(M_ME_NA_1)
                            }
                                break
                            //标量化测量值 M_ME_NB_1 : SVA + QDS
                            case 11: {
                                const SVA: number = this.readBytes(objectOffset + 3, 2).readUInt16LE()
                                const OV: number = this.readBits(objectOffset + 5, 1, 7, 1)
                                const BL: number = this.readBits(objectOffset + 5, 1, 3, 1)
                                const SB: number = this.readBits(objectOffset + 5, 1, 2, 1)
                                const NT: number = this.readBits(objectOffset + 5, 1, 1, 1)
                                const IV: number = this.readBits(objectOffset + 5, 1, 0, 1)
                                const M_ME_NB_1: {
                                    address: number,
                                    SVA: number,
                                    OV: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                } = {
                                    address: 0,
                                    SVA: 0,
                                    OV: 0,
                                    BL: 0,
                                    SB: 0,
                                    NT: 0,
                                    IV: 0
                                }
                                M_ME_NB_1.address = buffer.readUintBE(0, 3)
                                M_ME_NB_1.SVA = SVA
                                M_ME_NB_1.OV = OV
                                M_ME_NB_1.BL = BL
                                M_ME_NB_1.SB = SB
                                M_ME_NB_1.NT = NT
                                M_ME_NB_1.IV = IV
                                IOA_arr.push(M_ME_NB_1)
                            }
                                break
                            //浮点型测量值 M_ME_NC_1 : IEEE STD 754 + QDS
                            case 13: {
                                const IEEE_STD_754: number = this.readBytes(objectOffset + 3, 4).readFloatLE()
                                const OV: number = this.readBits(objectOffset + 7, 1, 7, 1)
                                const BL: number = this.readBits(objectOffset + 7, 1, 3, 1)
                                const SB: number = this.readBits(objectOffset + 7, 1, 2, 1)
                                const NT: number = this.readBits(objectOffset + 7, 1, 1, 1)
                                const IV: number = this.readBits(objectOffset + 7, 1, 0, 1)
                                const M_ME_NC_1: {
                                    address: number,
                                    IEEE_STD_754: number,
                                    OV: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                } = {
                                    address: 0,
                                    IEEE_STD_754: 0,
                                    OV: 0,
                                    BL: 0,
                                    SB: 0,
                                    NT: 0,
                                    IV: 0
                                }
                                M_ME_NC_1.address = buffer.readUintBE(0, 3)
                                M_ME_NC_1.IEEE_STD_754 = IEEE_STD_754
                                M_ME_NC_1.OV = OV
                                M_ME_NC_1.BL = BL
                                M_ME_NC_1.SB = SB
                                M_ME_NC_1.NT = NT
                                M_ME_NC_1.IV = IV
                                IOA_arr.push(M_ME_NC_1)
                            }
                                break
                            //累计值 M_IT_NA_1 : BCR
                            case 15: {
                                const BCR: number = this.readBytes(objectOffset + 3, 4).readInt32LE()
                                const SQ: number = this.readBits(objectOffset + 7, 1, 3, 5)
                                const IV: number = this.readBits(objectOffset + 7, 1, 0, 1)
                                const CA: number = this.readBits(objectOffset + 7, 1, 1, 1)
                                const CY: number = this.readBits(objectOffset + 7, 1, 2, 1)
                                const M_IT_NA_1: {
                                    address: number,
                                    BCR: number,
                                    SQ: number,
                                    CY: number,
                                    CA: number,
                                    IV: number,
                                } = {
                                    address: 0,
                                    BCR: 0,
                                    SQ: 0,
                                    CY: 0,
                                    CA: 0,
                                    IV: 0
                                }
                                M_IT_NA_1.address = buffer.readUintBE(0, 3)
                                M_IT_NA_1.BCR = BCR
                                M_IT_NA_1.SQ = SQ
                                M_IT_NA_1.CY = CY
                                M_IT_NA_1.CA = CA
                                M_IT_NA_1.IV = IV
                                IOA_arr.push(M_IT_NA_1)
                            }
                                break
                            //带状态检出的成组单点信息 M_PS_NA_1 : SCD + QDS
                            case 20: {
                                const SCD: number = this.readBytes(objectOffset + 3, 4).readUInt32LE()
                                const OV: number = this.readBits(objectOffset + 7, 1, 7, 1)
                                const BL: number = this.readBits(objectOffset + 7, 1, 3, 1)
                                const SB: number = this.readBits(objectOffset + 7, 1, 2, 1)
                                const NT: number = this.readBits(objectOffset + 7, 1, 1, 1)
                                const IV: number = this.readBits(objectOffset + 7, 1, 0, 1)
                                const M_PS_NA_1: {
                                    address: number,
                                    SCD: number,
                                    OV: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                } = {
                                    address: 0,
                                    SCD: 0,
                                    OV: 0,
                                    BL: 0,
                                    SB: 0,
                                    NT: 0,
                                    IV: 0
                                }
                                M_PS_NA_1.address = buffer.readUintBE(0, 3)
                                M_PS_NA_1.SCD = SCD
                                M_PS_NA_1.OV = OV
                                M_PS_NA_1.BL = BL
                                M_PS_NA_1.SB = SB
                                M_PS_NA_1.NT = NT
                                M_PS_NA_1.IV = IV
                                IOA_arr.push(M_PS_NA_1)
                            }
                                break
                            //不带品质描述的归一化测量值 M_ME_ND_1 : NVA
                            case 21: {
                                const NVA: number = this.readBytes(objectOffset + 3, 2).readUInt16LE()
                                const M_ME_ND_1: {
                                    address: number,
                                    NVA: number,
                                } = {
                                    address: 0,
                                    NVA: 0
                                }
                                M_ME_ND_1.address = buffer.readUintBE(0, 3)
                                M_ME_ND_1.NVA = NVA
                                IOA_arr.push(M_ME_ND_1)
                            }
                                break
                            //带时标CP56time2a的单点信息 M_SP_TB_1 : SIQ + CP56Time2a
                            case 30: {
                                const SPI: number = this.readBits(objectOffset + 3, 1, 7, 1)
                                const BL: number = this.readBits(objectOffset + 3, 1, 3, 1)
                                const SB: number = this.readBits(objectOffset + 3, 1, 2, 1)
                                const NT: number = this.readBits(objectOffset + 3, 1, 1, 1)
                                const IV: number = this.readBits(objectOffset + 3, 1, 0, 1)
                                const Milliseconds: number = this.readBytes(objectOffset + 4, 2).readUInt16LE()
                                const Minutes: number = this.readBits(objectOffset + 6, 1, 2, 6)
                                const GEN: number = this.readBits(objectOffset + 6, 1, 1, 1)
                                const MIN_IV: number = this.readBits(objectOffset + 6, 1, 0, 1)
                                const Hours: number = this.readBits(objectOffset + 7, 1, 3, 5)
                                const SU: number = this.readBits(objectOffset + 7, 1, 0, 1)
                                const Day: number = this.readBits(objectOffset + 8, 1, 3, 5)
                                const DOW: number = this.readBits(objectOffset + 8, 1, 0, 3)
                                const Month: number = this.readBits(objectOffset + 9, 1, 4, 4)
                                const Year: number = this.readBits(objectOffset + 10, 1, 1, 7)
                                const M_SP_TB_1: {
                                    address: number,
                                    SPI: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                } = {
                                    address: 0,
                                    SPI: 0,
                                    BL: 0,
                                    SB: 0,
                                    NT: 0,
                                    IV: 0,
                                    Milliseconds: 0,
                                    Minutes: 0,
                                    GEN: 0,
                                    MIN_IV: 0,
                                    Hours: 0,
                                    SU: 0,
                                    Day: 0,
                                    DOW: 0,
                                    Month: 0,
                                    Year: 0
                                }
                                M_SP_TB_1.address = buffer.readUintBE(0, 3)
                                M_SP_TB_1.SPI = SPI
                                M_SP_TB_1.BL = BL
                                M_SP_TB_1.SB = SB
                                M_SP_TB_1.NT = NT
                                M_SP_TB_1.IV = IV
                                M_SP_TB_1.Milliseconds = Milliseconds
                                M_SP_TB_1.Minutes = Minutes
                                M_SP_TB_1.GEN = GEN
                                M_SP_TB_1.MIN_IV = MIN_IV
                                M_SP_TB_1.Hours = Hours
                                M_SP_TB_1.SU = SU
                                M_SP_TB_1.Day = Day
                                M_SP_TB_1.DOW = DOW
                                M_SP_TB_1.Month = Month
                                M_SP_TB_1.Year = Year
                                IOA_arr.push(M_SP_TB_1)
                            }
                                break
                            //带时标CP56time2a的双点信息 M_DP_TB_1 : DIQ + CP56Time2a
                            case 31: {
                                const DPI: number = this.readBits(objectOffset + 3, 1, 6, 2)
                                //DIQ quality bits (same layout as SIQ/type 1 and DIQ/type 3):
                                //BL=IEC bit4 (pos3), SB=bit5 (pos2), NT=bit6 (pos1), IV=bit7 (pos0).
                                const BL: number = this.readBits(objectOffset + 3, 1, 3, 1)
                                const SB: number = this.readBits(objectOffset + 3, 1, 2, 1)
                                const NT: number = this.readBits(objectOffset + 3, 1, 1, 1)
                                const IV: number = this.readBits(objectOffset + 3, 1, 0, 1)
                                const Milliseconds: number = this.readBytes(objectOffset + 4, 2).readUInt16LE()
                                const Minutes: number = this.readBits(objectOffset + 6, 1, 2, 6)
                                const GEN: number = this.readBits(objectOffset + 6, 1, 1, 1)
                                const MIN_IV: number = this.readBits(objectOffset + 6, 1, 0, 1)
                                const Hours: number = this.readBits(objectOffset + 7, 1, 3, 5)
                                const SU: number = this.readBits(objectOffset + 7, 1, 0, 1)
                                const Day: number = this.readBits(objectOffset + 8, 1, 3, 5)
                                const DOW: number = this.readBits(objectOffset + 8, 1, 0, 3)
                                const Month: number = this.readBits(objectOffset + 9, 1, 4, 4)
                                const Year: number = this.readBits(objectOffset + 10, 1, 1, 7)
                                const M_DP_TB_1: {
                                    address: number,
                                    DPI: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                } = {
                                    address: 0,
                                    DPI: 0,
                                    BL: 0,
                                    SB: 0,
                                    NT: 0,
                                    IV: 0,
                                    Milliseconds: 0,
                                    Minutes: 0,
                                    GEN: 0,
                                    MIN_IV: 0,
                                    Hours: 0,
                                    SU: 0,
                                    Day: 0,
                                    DOW: 0,
                                    Month: 0,
                                    Year: 0
                                }
                                M_DP_TB_1.address = buffer.readUintBE(0, 3)
                                M_DP_TB_1.DPI = DPI
                                M_DP_TB_1.BL = BL
                                M_DP_TB_1.SB = SB
                                M_DP_TB_1.NT = NT
                                M_DP_TB_1.IV = IV
                                M_DP_TB_1.Milliseconds = Milliseconds
                                M_DP_TB_1.Minutes = Minutes
                                M_DP_TB_1.GEN = GEN
                                M_DP_TB_1.MIN_IV = MIN_IV
                                M_DP_TB_1.Hours = Hours
                                M_DP_TB_1.SU = SU
                                M_DP_TB_1.Day = Day
                                M_DP_TB_1.DOW = DOW
                                M_DP_TB_1.Month = Month
                                M_DP_TB_1.Year = Year
                                IOA_arr.push(M_DP_TB_1)
                            }
                                break
                            //带时标CP56time2a的步位置信息 M_ST_TB_1 : VTI + QDS + CP56Time2a
                            case 32: {
                                const VTI: number = IEC104_I_Frame.#signed7(this.readBits(objectOffset + 3, 1, 1, 7))
                                const T: number = this.readBits(objectOffset + 3, 1, 0, 1)
                                const OV: number = this.readBits(objectOffset + 4, 1, 7, 1)
                                const BL: number = this.readBits(objectOffset + 4, 1, 3, 1)
                                const SB: number = this.readBits(objectOffset + 4, 1, 2, 1)
                                const NT: number = this.readBits(objectOffset + 4, 1, 1, 1)
                                const IV: number = this.readBits(objectOffset + 4, 1, 0, 1)
                                const Milliseconds: number = this.readBytes(objectOffset + 5, 2).readUInt16LE()
                                const Minutes: number = this.readBits(objectOffset + 7, 1, 2, 6)
                                const GEN: number = this.readBits(objectOffset + 7, 1, 1, 1)
                                const MIN_IV: number = this.readBits(objectOffset + 7, 1, 0, 1)
                                const Hours: number = this.readBits(objectOffset + 8, 1, 3, 5)
                                const SU: number = this.readBits(objectOffset + 8, 1, 0, 1)
                                const Day: number = this.readBits(objectOffset + 9, 1, 3, 5)
                                const DOW: number = this.readBits(objectOffset + 9, 1, 0, 3)
                                const Month: number = this.readBits(objectOffset + 10, 1, 4, 4)
                                const Year: number = this.readBits(objectOffset + 11, 1, 1, 7)
                                const M_ST_TB_1: {
                                    address: number,
                                    VTI: number,
                                    T: number,
                                    OV: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                } = {
                                    address: 0,
                                    VTI: 0,
                                    T: 0,
                                    OV: 0,
                                    BL: 0,
                                    SB: 0,
                                    NT: 0,
                                    IV: 0,
                                    Milliseconds: 0,
                                    Minutes: 0,
                                    GEN: 0,
                                    MIN_IV: 0,
                                    Hours: 0,
                                    SU: 0,
                                    Day: 0,
                                    DOW: 0,
                                    Month: 0,
                                    Year: 0
                                }
                                M_ST_TB_1.address = buffer.readUintBE(0, 3)
                                M_ST_TB_1.VTI = VTI
                                M_ST_TB_1.T = T
                                M_ST_TB_1.OV = OV
                                M_ST_TB_1.BL = BL
                                M_ST_TB_1.SB = SB
                                M_ST_TB_1.NT = NT
                                M_ST_TB_1.IV = IV
                                M_ST_TB_1.Milliseconds = Milliseconds
                                M_ST_TB_1.Minutes = Minutes
                                M_ST_TB_1.GEN = GEN
                                M_ST_TB_1.MIN_IV = MIN_IV
                                M_ST_TB_1.Hours = Hours
                                M_ST_TB_1.SU = SU
                                M_ST_TB_1.Day = Day
                                M_ST_TB_1.DOW = DOW
                                M_ST_TB_1.Month = Month
                                M_ST_TB_1.Year = Year
                                IOA_arr.push(M_ST_TB_1)
                            }
                                break
                            //带时标CP56time2a的32比特串 M_BO_TB_1 : BSI + QDS + CP56Time2a
                            case 33: {
                                const BSI: number = this.readBytes(objectOffset + 3, 4).readUInt32LE()
                                const OV: number = this.readBits(objectOffset + 7, 1, 7, 1)
                                const BL: number = this.readBits(objectOffset + 7, 1, 3, 1)
                                const SB: number = this.readBits(objectOffset + 7, 1, 2, 1)
                                const NT: number = this.readBits(objectOffset + 7, 1, 1, 1)
                                const IV: number = this.readBits(objectOffset + 7, 1, 0, 1)
                                const Milliseconds: number = this.readBytes(objectOffset + 8, 2).readUInt16LE()
                                const Minutes: number = this.readBits(objectOffset + 10, 1, 2, 6)
                                const GEN: number = this.readBits(objectOffset + 10, 1, 1, 1)
                                const MIN_IV: number = this.readBits(objectOffset + 10, 1, 0, 1)
                                const Hours: number = this.readBits(objectOffset + 11, 1, 3, 5)
                                const SU: number = this.readBits(objectOffset + 11, 1, 0, 1)
                                const Day: number = this.readBits(objectOffset + 12, 1, 3, 5)
                                const DOW: number = this.readBits(objectOffset + 12, 1, 0, 3)
                                const Month: number = this.readBits(objectOffset + 13, 1, 4, 4)
                                const Year: number = this.readBits(objectOffset + 14, 1, 1, 7)
                                const M_BO_TB_1: {
                                    address: number,
                                    BSI: number,
                                    OV: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                } = {
                                    address: 0,
                                    BSI: 0,
                                    OV: 0,
                                    BL: 0,
                                    SB: 0,
                                    NT: 0,
                                    IV: 0,
                                    Milliseconds: 0,
                                    Minutes: 0,
                                    GEN: 0,
                                    MIN_IV: 0,
                                    Hours: 0,
                                    SU: 0,
                                    Day: 0,
                                    DOW: 0,
                                    Month: 0,
                                    Year: 0
                                }
                                M_BO_TB_1.address = buffer.readUintBE(0, 3)
                                M_BO_TB_1.BSI = BSI
                                M_BO_TB_1.OV = OV
                                M_BO_TB_1.BL = BL
                                M_BO_TB_1.SB = SB
                                M_BO_TB_1.NT = NT
                                M_BO_TB_1.IV = IV
                                M_BO_TB_1.Milliseconds = Milliseconds
                                M_BO_TB_1.Minutes = Minutes
                                M_BO_TB_1.GEN = GEN
                                M_BO_TB_1.MIN_IV = MIN_IV
                                M_BO_TB_1.Hours = Hours
                                M_BO_TB_1.SU = SU
                                M_BO_TB_1.Day = Day
                                M_BO_TB_1.DOW = DOW
                                M_BO_TB_1.Month = Month
                                M_BO_TB_1.Year = Year
                                IOA_arr.push(M_BO_TB_1)
                            }
                                break
                            //带时标CP56time2a的归一化测量值 M_ME_TD_1 = NVA + QDS +CP56Time2a
                            case 34: {
                                const NVA: number = this.readBytes(objectOffset + 3, 2).readUInt16LE()
                                const OV: number = this.readBits(objectOffset + 5, 1, 7, 1)
                                const BL: number = this.readBits(objectOffset + 5, 1, 3, 1)
                                const SB: number = this.readBits(objectOffset + 5, 1, 2, 1)
                                const NT: number = this.readBits(objectOffset + 5, 1, 1, 1)
                                const IV: number = this.readBits(objectOffset + 5, 1, 0, 1)
                                const Milliseconds: number = this.readBytes(objectOffset + 6, 2).readUInt16LE()
                                const Minutes: number = this.readBits(objectOffset + 8, 1, 2, 6)
                                const GEN: number = this.readBits(objectOffset + 8, 1, 1, 1)
                                const MIN_IV: number = this.readBits(objectOffset + 8, 1, 0, 1)
                                const Hours: number = this.readBits(objectOffset + 9, 1, 3, 5)
                                const SU: number = this.readBits(objectOffset + 9, 1, 0, 1)
                                const Day: number = this.readBits(objectOffset + 10, 1, 3, 5)
                                const DOW: number = this.readBits(objectOffset + 10, 1, 0, 3)
                                const Month: number = this.readBits(objectOffset + 11, 1, 4, 4)
                                const Year: number = this.readBits(objectOffset + 12, 1, 1, 7)
                                const M_ME_TD_1: {
                                    address: number,
                                    NVA: number,
                                    OV: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                } = {
                                    address: 0,
                                    NVA: 0,
                                    OV: 0,
                                    BL: 0,
                                    SB: 0,
                                    NT: 0,
                                    IV: 0,
                                    Milliseconds: 0,
                                    Minutes: 0,
                                    GEN: 0,
                                    MIN_IV: 0,
                                    Hours: 0,
                                    SU: 0,
                                    Day: 0,
                                    DOW: 0,
                                    Month: 0,
                                    Year: 0
                                }
                                M_ME_TD_1.address = buffer.readUintBE(0, 3)
                                M_ME_TD_1.NVA = NVA
                                M_ME_TD_1.OV = OV
                                M_ME_TD_1.BL = BL
                                M_ME_TD_1.SB = SB
                                M_ME_TD_1.NT = NT
                                M_ME_TD_1.IV = IV
                                M_ME_TD_1.Milliseconds = Milliseconds
                                M_ME_TD_1.Minutes = Minutes
                                M_ME_TD_1.GEN = GEN
                                M_ME_TD_1.MIN_IV = MIN_IV
                                M_ME_TD_1.Hours = Hours
                                M_ME_TD_1.SU = SU
                                M_ME_TD_1.Day = Day
                                M_ME_TD_1.DOW = DOW
                                M_ME_TD_1.Month = Month
                                M_ME_TD_1.Year = Year
                                IOA_arr.push(M_ME_TD_1)
                            }
                                break
                            //带时标CP56time2a的标量化测量值 M_ME_TE_1 = SVA + QDS +CP56Time2a
                            case 35: {
                                const SVA: number = this.readBytes(objectOffset + 3, 2).readUInt16LE()
                                const OV: number = this.readBits(objectOffset + 5, 1, 7, 1)
                                const BL: number = this.readBits(objectOffset + 5, 1, 3, 1)
                                const SB: number = this.readBits(objectOffset + 5, 1, 2, 1)
                                const NT: number = this.readBits(objectOffset + 5, 1, 1, 1)
                                const IV: number = this.readBits(objectOffset + 5, 1, 0, 1)
                                const Milliseconds: number = this.readBytes(objectOffset + 6, 2).readUInt16LE()
                                const Minutes: number = this.readBits(objectOffset + 8, 1, 2, 6)
                                const GEN: number = this.readBits(objectOffset + 8, 1, 1, 1)
                                const MIN_IV: number = this.readBits(objectOffset + 8, 1, 0, 1)
                                const Hours: number = this.readBits(objectOffset + 9, 1, 3, 5)
                                const SU: number = this.readBits(objectOffset + 9, 1, 0, 1)
                                const Day: number = this.readBits(objectOffset + 10, 1, 3, 5)
                                const DOW: number = this.readBits(objectOffset + 10, 1, 0, 3)
                                const Month: number = this.readBits(objectOffset + 11, 1, 4, 4)
                                const Year: number = this.readBits(objectOffset + 12, 1, 1, 7)
                                const M_ME_TE_1: {
                                    address: number,
                                    SVA: number,
                                    OV: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                } = {
                                    address: 0,
                                    SVA: 0,
                                    OV: 0,
                                    BL: 0,
                                    SB: 0,
                                    NT: 0,
                                    IV: 0,
                                    Milliseconds: 0,
                                    Minutes: 0,
                                    GEN: 0,
                                    MIN_IV: 0,
                                    Hours: 0,
                                    SU: 0,
                                    Day: 0,
                                    DOW: 0,
                                    Month: 0,
                                    Year: 0
                                }
                                M_ME_TE_1.address = buffer.readUintBE(0, 3)
                                M_ME_TE_1.SVA = SVA
                                M_ME_TE_1.OV = OV
                                M_ME_TE_1.BL = BL
                                M_ME_TE_1.SB = SB
                                M_ME_TE_1.NT = NT
                                M_ME_TE_1.IV = IV
                                M_ME_TE_1.Milliseconds = Milliseconds
                                M_ME_TE_1.Minutes = Minutes
                                M_ME_TE_1.GEN = GEN
                                M_ME_TE_1.MIN_IV = MIN_IV
                                M_ME_TE_1.Hours = Hours
                                M_ME_TE_1.SU = SU
                                M_ME_TE_1.Day = Day
                                M_ME_TE_1.DOW = DOW
                                M_ME_TE_1.Month = Month
                                M_ME_TE_1.Year = Year
                                IOA_arr.push(M_ME_TE_1)
                            }
                                break
                            //带时标CP56time2a的浮点型测量值 M_ME_TF_1 = IEEE STD 754 + QDS +CP56Time2a
                            case 36: {
                                const IEEE_STD_754: number = this.readBytes(objectOffset + 3, 4).readFloatLE()
                                const OV: number = this.readBits(objectOffset + 7, 1, 7, 1)
                                const BL: number = this.readBits(objectOffset + 7, 1, 3, 1)
                                const SB: number = this.readBits(objectOffset + 7, 1, 2, 1)
                                const NT: number = this.readBits(objectOffset + 7, 1, 1, 1)
                                const IV: number = this.readBits(objectOffset + 7, 1, 0, 1)
                                const Milliseconds: number = this.readBytes(objectOffset + 8, 2).readUInt16LE()
                                const Minutes: number = this.readBits(objectOffset + 10, 1, 2, 6)
                                const GEN: number = this.readBits(objectOffset + 10, 1, 1, 1)
                                const MIN_IV: number = this.readBits(objectOffset + 10, 1, 0, 1)
                                const Hours: number = this.readBits(objectOffset + 11, 1, 3, 5)
                                const SU: number = this.readBits(objectOffset + 11, 1, 0, 1)
                                const Day: number = this.readBits(objectOffset + 12, 1, 3, 5)
                                const DOW: number = this.readBits(objectOffset + 12, 1, 0, 3)
                                const Month: number = this.readBits(objectOffset + 13, 1, 4, 4)
                                const Year: number = this.readBits(objectOffset + 14, 1, 1, 7)
                                const M_ME_TF_1: {
                                    address: number,
                                    IEEE_STD_754: number,
                                    OV: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                } = {
                                    address: 0,
                                    IEEE_STD_754: 0,
                                    OV: 0,
                                    BL: 0,
                                    SB: 0,
                                    NT: 0,
                                    IV: 0,
                                    Milliseconds: 0,
                                    Minutes: 0,
                                    GEN: 0,
                                    MIN_IV: 0,
                                    Hours: 0,
                                    SU: 0,
                                    Day: 0,
                                    DOW: 0,
                                    Month: 0,
                                    Year: 0
                                }
                                M_ME_TF_1.address = buffer.readUintBE(0, 3)
                                M_ME_TF_1.IEEE_STD_754 = IEEE_STD_754
                                M_ME_TF_1.OV = OV
                                M_ME_TF_1.BL = BL
                                M_ME_TF_1.SB = SB
                                M_ME_TF_1.NT = NT
                                M_ME_TF_1.IV = IV
                                M_ME_TF_1.Milliseconds = Milliseconds
                                M_ME_TF_1.Minutes = Minutes
                                M_ME_TF_1.GEN = GEN
                                M_ME_TF_1.MIN_IV = MIN_IV
                                M_ME_TF_1.Hours = Hours
                                M_ME_TF_1.SU = SU
                                M_ME_TF_1.Day = Day
                                M_ME_TF_1.DOW = DOW
                                M_ME_TF_1.Month = Month
                                M_ME_TF_1.Year = Year
                                IOA_arr.push(M_ME_TF_1)
                            }
                                break
                            //带时标CP56time2a的累计值 M_IT_TB_1 = BCR + CP56Time2a
                            case 37: {
                                const BCR: number = this.readBytes(objectOffset + 3, 4).readInt32LE()
                                const SQ: number = this.readBits(objectOffset + 7, 1, 3, 5)
                                const IV: number = this.readBits(objectOffset + 7, 1, 0, 1)
                                const CA: number = this.readBits(objectOffset + 7, 1, 1, 1)
                                const CY: number = this.readBits(objectOffset + 7, 1, 2, 1)
                                const Milliseconds: number = this.readBytes(objectOffset + 8, 2).readUInt16LE()
                                const Minutes: number = this.readBits(objectOffset + 10, 1, 2, 6)
                                const GEN: number = this.readBits(objectOffset + 10, 1, 1, 1)
                                const MIN_IV: number = this.readBits(objectOffset + 10, 1, 0, 1)
                                const Hours: number = this.readBits(objectOffset + 11, 1, 3, 5)
                                const SU: number = this.readBits(objectOffset + 11, 1, 0, 1)
                                const Day: number = this.readBits(objectOffset + 12, 1, 3, 5)
                                const DOW: number = this.readBits(objectOffset + 12, 1, 0, 3)
                                const Month: number = this.readBits(objectOffset + 13, 1, 4, 4)
                                const Year: number = this.readBits(objectOffset + 14, 1, 1, 7)
                                const M_IT_TB_1: {
                                    address: number,
                                    BCR: number,
                                    SQ: number,
                                    IV: number,
                                    CA: number,
                                    CY: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                } = {
                                    address: 0,
                                    BCR: 0,
                                    SQ: 0,
                                    IV: 0,
                                    CA: 0,
                                    CY: 0,
                                    Milliseconds: 0,
                                    Minutes: 0,
                                    GEN: 0,
                                    MIN_IV: 0,
                                    Hours: 0,
                                    SU: 0,
                                    Day: 0,
                                    DOW: 0,
                                    Month: 0,
                                    Year: 0
                                }
                                M_IT_TB_1.address = buffer.readUintBE(0, 3)
                                M_IT_TB_1.BCR = BCR
                                M_IT_TB_1.SQ = SQ
                                M_IT_TB_1.IV = IV
                                M_IT_TB_1.CA = CA
                                M_IT_TB_1.CY = CY
                                M_IT_TB_1.Milliseconds = Milliseconds
                                M_IT_TB_1.Minutes = Minutes
                                M_IT_TB_1.GEN = GEN
                                M_IT_TB_1.MIN_IV = MIN_IV
                                M_IT_TB_1.Hours = Hours
                                M_IT_TB_1.SU = SU
                                M_IT_TB_1.Day = Day
                                M_IT_TB_1.DOW = DOW
                                M_IT_TB_1.Month = Month
                                M_IT_TB_1.Year = Year
                                IOA_arr.push(M_IT_TB_1)
                            }
                                break
                            //带时标CP56time2a的继电器保护装置事件 M_EP_TD_1 = SEP + CP16Time2a +CP56Time2a
                            case 38: {
                                const ES: number = this.readBits(objectOffset + 3, 1, 6, 2)
                                const EI: number = this.readBits(objectOffset + 3, 1, 4, 1)
                                const BL: number = this.readBits(objectOffset + 3, 1, 3, 1)
                                const SB: number = this.readBits(objectOffset + 3, 1, 2, 1)
                                const NT: number = this.readBits(objectOffset + 3, 1, 1, 1)
                                const IV: number = this.readBits(objectOffset + 3, 1, 0, 1)
                                const Milliseconds_16: number = this.readBytes(objectOffset + 4, 2).readUInt16LE()
                                const Milliseconds_56: number = this.readBytes(objectOffset + 6, 2).readUInt16LE()
                                const Minutes: number = this.readBits(objectOffset + 8, 1, 2, 6)
                                const GEN: number = this.readBits(objectOffset + 8, 1, 1, 1)
                                const MIN_IV: number = this.readBits(objectOffset + 8, 1, 0, 1)
                                const Hours: number = this.readBits(objectOffset + 9, 1, 3, 5)
                                const SU: number = this.readBits(objectOffset + 9, 1, 0, 1)
                                const Day: number = this.readBits(objectOffset + 10, 1, 3, 5)
                                const DOW: number = this.readBits(objectOffset + 10, 1, 0, 3)
                                const Month: number = this.readBits(objectOffset + 11, 1, 4, 4)
                                const Year: number = this.readBits(objectOffset + 12, 1, 1, 7)
                                const M_EP_TD_1: {
                                    address: number,
                                    ES: number,
                                    EI: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                    Milliseconds_16: number,
                                    Milliseconds_56: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                } = {
                                    address: 0,
                                    ES: 0,
                                    EI: 0,
                                    BL: 0,
                                    SB: 0,
                                    NT: 0,
                                    IV: 0,
                                    Milliseconds_16: 0,
                                    Milliseconds_56: 0,
                                    Minutes: 0,
                                    GEN: 0,
                                    MIN_IV: 0,
                                    Hours: 0,
                                    SU: 0,
                                    Day: 0,
                                    DOW: 0,
                                    Month: 0,
                                    Year: 0
                                }
                                M_EP_TD_1.address = buffer.readUintBE(0, 3)
                                M_EP_TD_1.ES = ES
                                M_EP_TD_1.EI = EI
                                M_EP_TD_1.BL = BL
                                M_EP_TD_1.SB = SB
                                M_EP_TD_1.NT = NT
                                M_EP_TD_1.IV = IV
                                M_EP_TD_1.Milliseconds_16 = Milliseconds_16
                                M_EP_TD_1.Milliseconds_56 = Milliseconds_56
                                M_EP_TD_1.Minutes = Minutes
                                M_EP_TD_1.GEN = GEN
                                M_EP_TD_1.MIN_IV = MIN_IV
                                M_EP_TD_1.Hours = Hours
                                M_EP_TD_1.SU = SU
                                M_EP_TD_1.Day = Day
                                M_EP_TD_1.DOW = DOW
                                M_EP_TD_1.Month = Month
                                M_EP_TD_1.Year = Year
                                IOA_arr.push(M_EP_TD_1)
                            }
                                break
                            //带时标CP56time2a的继电器保护装置成组启动事件 M_EP_TE_1 = SPE + QDP + CP16Time2a +CP56Time2a
                            case 39: {
                                const GS: number = this.readBits(objectOffset + 3, 1, 7, 1)
                                const SL1: number = this.readBits(objectOffset + 3, 1, 6, 1)
                                const SL2: number = this.readBits(objectOffset + 3, 1, 5, 1)
                                const SL3: number = this.readBits(objectOffset + 3, 1, 4, 1)
                                const SIE: number = this.readBits(objectOffset + 3, 1, 3, 1)
                                const SIF: number = this.readBits(objectOffset + 3, 1, 2, 1)
                                const EI: number = this.readBits(objectOffset + 4, 1, 4, 1)
                                const BL: number = this.readBits(objectOffset + 4, 1, 3, 1)
                                const SB: number = this.readBits(objectOffset + 4, 1, 2, 1)
                                const NT: number = this.readBits(objectOffset + 4, 1, 1, 1)
                                const IV: number = this.readBits(objectOffset + 4, 1, 0, 1)
                                const Milliseconds_16: number = this.readBytes(objectOffset + 5, 2).readUInt16LE()
                                const Milliseconds_56: number = this.readBytes(objectOffset + 7, 2).readUInt16LE()
                                const Minutes: number = this.readBits(objectOffset + 9, 1, 2, 6)
                                const GEN: number = this.readBits(objectOffset + 9, 1, 1, 1)
                                const MIN_IV: number = this.readBits(objectOffset + 9, 1, 0, 1)
                                const Hours: number = this.readBits(objectOffset + 10, 1, 3, 5)
                                const SU: number = this.readBits(objectOffset + 10, 1, 0, 1)
                                const Day: number = this.readBits(objectOffset + 11, 1, 3, 5)
                                const DOW: number = this.readBits(objectOffset + 11, 1, 0, 3)
                                const Month: number = this.readBits(objectOffset + 12, 1, 4, 4)
                                const Year: number = this.readBits(objectOffset + 13, 1, 1, 7)
                                const M_EP_TE_1: {
                                    address: number,
                                    GS: number,
                                    SL1: number,
                                    SL2: number,
                                    SL3: number,
                                    SIE: number,
                                    SIF: number,
                                    EI: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                    Milliseconds_16: number,
                                    Milliseconds_56: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                } = {
                                    address: 0,
                                    GS: 0,
                                    SL1: 0,
                                    SL2: 0,
                                    SL3: 0,
                                    SIE: 0,
                                    SIF: 0,
                                    EI: 0,
                                    BL: 0,
                                    SB: 0,
                                    NT: 0,
                                    IV: 0,
                                    Milliseconds_16: 0,
                                    Milliseconds_56: 0,
                                    Minutes: 0,
                                    GEN: 0,
                                    MIN_IV: 0,
                                    Hours: 0,
                                    SU: 0,
                                    Day: 0,
                                    DOW: 0,
                                    Month: 0,
                                    Year: 0
                                }
                                M_EP_TE_1.address = buffer.readUintBE(0, 3)
                                M_EP_TE_1.GS = GS
                                M_EP_TE_1.SL1 = SL1
                                M_EP_TE_1.SL2 = SL2
                                M_EP_TE_1.SL3 = SL3
                                M_EP_TE_1.SIE = SIE
                                M_EP_TE_1.SIF = SIF
                                M_EP_TE_1.EI = EI
                                M_EP_TE_1.BL = BL
                                M_EP_TE_1.SB = SB
                                M_EP_TE_1.NT = NT
                                M_EP_TE_1.IV = IV
                                M_EP_TE_1.Milliseconds_16 = Milliseconds_16
                                M_EP_TE_1.Milliseconds_56 = Milliseconds_56
                                M_EP_TE_1.Minutes = Minutes
                                M_EP_TE_1.GEN = GEN
                                M_EP_TE_1.MIN_IV = MIN_IV
                                M_EP_TE_1.Hours = Hours
                                M_EP_TE_1.SU = SU
                                M_EP_TE_1.Day = Day
                                M_EP_TE_1.DOW = DOW
                                M_EP_TE_1.Month = Month
                                M_EP_TE_1.Year = Year
                                IOA_arr.push(M_EP_TE_1)
                            }
                                break
                            //带时标CP56time2a的继电器保护装置成组输出电路信息 M_EP_TF_1 = OCI + QDP + CP16Time2a + CP56Time2a
                            //(IEC 60870-5-101): OCI and QDP are separate octets, 11 octets in all.
                            case 40: {
                                const GC: number = this.readBits(objectOffset + 3, 1, 7, 1)
                                const CL1: number = this.readBits(objectOffset + 3, 1, 6, 1)
                                const CL2: number = this.readBits(objectOffset + 3, 1, 5, 1)
                                const CL3: number = this.readBits(objectOffset + 3, 1, 4, 1)
                                const EI: number = this.readBits(objectOffset + 4, 1, 4, 1)
                                const BL: number = this.readBits(objectOffset + 4, 1, 3, 1)
                                const SB: number = this.readBits(objectOffset + 4, 1, 2, 1)
                                const NT: number = this.readBits(objectOffset + 4, 1, 1, 1)
                                const IV: number = this.readBits(objectOffset + 4, 1, 0, 1)
                                const Milliseconds_16: number = this.readBytes(objectOffset + 5, 2).readUInt16LE()
                                const Milliseconds_56: number = this.readBytes(objectOffset + 7, 2).readUInt16LE()
                                const Minutes: number = this.readBits(objectOffset + 9, 1, 2, 6)
                                const GEN: number = this.readBits(objectOffset + 9, 1, 1, 1)
                                const MIN_IV: number = this.readBits(objectOffset + 9, 1, 0, 1)
                                const Hours: number = this.readBits(objectOffset + 10, 1, 3, 5)
                                const SU: number = this.readBits(objectOffset + 10, 1, 0, 1)
                                const Day: number = this.readBits(objectOffset + 11, 1, 3, 5)
                                const DOW: number = this.readBits(objectOffset + 11, 1, 0, 3)
                                const Month: number = this.readBits(objectOffset + 12, 1, 4, 4)
                                const Year: number = this.readBits(objectOffset + 13, 1, 1, 7)
                                const M_EP_TF_1: {
                                    address: number,
                                    GC: number,
                                    CL1: number,
                                    CL2: number,
                                    CL3: number,
                                    EI: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                    Milliseconds_16: number,
                                    Milliseconds_56: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                } = {
                                    address: 0,
                                    GC: 0,
                                    CL1: 0,
                                    CL2: 0,
                                    CL3: 0,
                                    EI: 0,
                                    BL: 0,
                                    SB: 0,
                                    NT: 0,
                                    IV: 0,
                                    Milliseconds_16: 0,
                                    Milliseconds_56: 0,
                                    Minutes: 0,
                                    GEN: 0,
                                    MIN_IV: 0,
                                    Hours: 0,
                                    SU: 0,
                                    Day: 0,
                                    DOW: 0,
                                    Month: 0,
                                    Year: 0
                                }
                                M_EP_TF_1.address = buffer.readUintBE(0, 3)
                                M_EP_TF_1.GC = GC
                                M_EP_TF_1.CL1 = CL1
                                M_EP_TF_1.CL2 = CL2
                                M_EP_TF_1.CL3 = CL3
                                M_EP_TF_1.EI = EI
                                M_EP_TF_1.BL = BL
                                M_EP_TF_1.SB = SB
                                M_EP_TF_1.NT = NT
                                M_EP_TF_1.IV = IV
                                M_EP_TF_1.Milliseconds_16 = Milliseconds_16
                                M_EP_TF_1.Milliseconds_56 = Milliseconds_56
                                M_EP_TF_1.Minutes = Minutes
                                M_EP_TF_1.GEN = GEN
                                M_EP_TF_1.MIN_IV = MIN_IV
                                M_EP_TF_1.Hours = Hours
                                M_EP_TF_1.SU = SU
                                M_EP_TF_1.Day = Day
                                M_EP_TF_1.DOW = DOW
                                M_EP_TF_1.Month = Month
                                M_EP_TF_1.Year = Year
                                IOA_arr.push(M_EP_TF_1)
                            }
                                break
                            //单命令 C_SC_NA_1 = SCO
                            case 45: {
                                const SCS: number = this.readBits(objectOffset + 3, 1, 7, 1)
                                const QU: number = this.readBits(objectOffset + 3, 1, 1, 5)
                                const S_OR_E: number = this.readBits(objectOffset + 3, 1, 0, 1)
                                const C_SC_NA_1: {
                                    address: number,
                                    SCS: number,
                                    QU: number,
                                    S_OR_E: number,
                                } = {
                                    address: 0,
                                    SCS: 0,
                                    QU: 0,
                                    S_OR_E: 0
                                }
                                C_SC_NA_1.address = buffer.readUintBE(0, 3)
                                C_SC_NA_1.SCS = SCS
                                C_SC_NA_1.QU = QU
                                C_SC_NA_1.S_OR_E = S_OR_E
                                IOA_arr.push(C_SC_NA_1)
                            }
                                break
                            //双命令 C_DC_NA_1 = DCO
                            case 46: {
                                const DCS: number = this.readBits(objectOffset + 3, 1, 6, 2)
                                const QU: number = this.readBits(objectOffset + 3, 1, 1, 5)
                                const S_OR_E: number = this.readBits(objectOffset + 3, 1, 0, 1)
                                const C_DC_NA_1: {
                                    address: number,
                                    DCS: number,
                                    QU: number,
                                    S_OR_E: number,
                                } = {
                                    address: 0,
                                    DCS: 0,
                                    QU: 0,
                                    S_OR_E: 0
                                }
                                C_DC_NA_1.address = buffer.readUintBE(0, 3)
                                C_DC_NA_1.DCS = DCS
                                C_DC_NA_1.QU = QU
                                C_DC_NA_1.S_OR_E = S_OR_E
                                IOA_arr.push(C_DC_NA_1)
                            }
                                break
                            //步调节命令 C_RC_NA_1 = RCO
                            case 47: {
                                const RCS: number = this.readBits(objectOffset + 3, 1, 6, 2)
                                const QU: number = this.readBits(objectOffset + 3, 1, 1, 5)
                                const S_OR_E: number = this.readBits(objectOffset + 3, 1, 0, 1)
                                const C_RC_NA_1: {
                                    address: number,
                                    RCS: number,
                                    QU: number,
                                    S_OR_E: number,
                                } = {
                                    address: 0,
                                    RCS: 0,
                                    QU: 0,
                                    S_OR_E: 0
                                }
                                C_RC_NA_1.address = buffer.readUintBE(0, 3)
                                C_RC_NA_1.RCS = RCS
                                C_RC_NA_1.QU = QU
                                C_RC_NA_1.S_OR_E = S_OR_E
                                IOA_arr.push(C_RC_NA_1)
                            }
                                break
                            //设点命令，归一化值 C_SE_NA_1 = NVA + QOS
                            case 48: {
                                const NVA: number = this.readBytes(objectOffset + 3, 2).readUInt16LE()
                                const QL: number = this.readBits(objectOffset + 5, 1, 1, 7)
                                const S_OR_E: number = this.readBits(objectOffset + 5, 1, 0, 1)
                                const C_SE_NA_1: {
                                    address: number,
                                    NVA: number,
                                    QL: number,
                                    S_OR_E: number,
                                } = {
                                    address: 0,
                                    NVA: 0,
                                    QL: 0,
                                    S_OR_E: 0
                                }
                                C_SE_NA_1.address = buffer.readUintBE(0, 3)
                                C_SE_NA_1.NVA = NVA
                                C_SE_NA_1.QL = QL
                                C_SE_NA_1.S_OR_E = S_OR_E
                                IOA_arr.push(C_SE_NA_1)
                            }
                                break
                            //设点命令，标量值 C_SE_NB_1 = SVA + QOS
                            case 49: {
                                const SVA: number = this.readBytes(objectOffset + 3, 2).readUInt16LE()
                                const QL: number = this.readBits(objectOffset + 5, 1, 1, 7)
                                const S_OR_E: number = this.readBits(objectOffset + 5, 1, 0, 1)
                                const C_SE_NB_1: {
                                    address: number,
                                    SVA: number,
                                    QL: number,
                                    S_OR_E: number,
                                } = {
                                    address: 0,
                                    SVA: 0,
                                    QL: 0,
                                    S_OR_E: 0
                                }
                                C_SE_NB_1.address = buffer.readUintBE(0, 3)
                                C_SE_NB_1.SVA = SVA
                                C_SE_NB_1.QL = QL
                                C_SE_NB_1.S_OR_E = S_OR_E
                                IOA_arr.push(C_SE_NB_1)
                            }
                                break
                            //设点命令，短浮点值 C_SE_NC_1 = IEEE STD 754 + QOS
                            case 50: {
                                const IEEE_STD_754: number = this.readBytes(objectOffset + 3, 4).readFloatLE()
                                const QL: number = this.readBits(objectOffset + 7, 1, 1, 7)
                                const S_OR_E: number = this.readBits(objectOffset + 7, 1, 0, 1)
                                const C_SE_NC_1: {
                                    address: number,
                                    IEEE_STD_754: number,
                                    QL: number,
                                    S_OR_E: number,
                                } = {
                                    address: 0,
                                    IEEE_STD_754: 0,
                                    QL: 0,
                                    S_OR_E: 0
                                }
                                C_SE_NC_1.address = buffer.readUintBE(0, 3)
                                C_SE_NC_1.IEEE_STD_754 = IEEE_STD_754
                                C_SE_NC_1.QL = QL
                                C_SE_NC_1.S_OR_E = S_OR_E
                                IOA_arr.push(C_SE_NC_1)
                            }
                                break
                            //32比特串 C_BO_NA_1 = BSI
                            case 51: {
                                const BSI: number = this.readBytes(objectOffset + 3, 4).readUInt32LE()
                                const C_BO_NA_1: {
                                    address: number,
                                    BSI: number,
                                } = {
                                    address: 0,
                                    BSI: 0
                                }
                                C_BO_NA_1.address = buffer.readUintBE(0, 3)
                                C_BO_NA_1.BSI = BSI
                                IOA_arr.push(C_BO_NA_1)
                            }
                                break
                            //带时标CP56time2a的单命令 C_SC_TA_1 = SCO + CP56Time2a
                            case 58: {
                                const SCS: number = this.readBits(objectOffset + 3, 1, 7, 1)
                                const QU: number = this.readBits(objectOffset + 3, 1, 1, 5)
                                const S_OR_E: number = this.readBits(objectOffset + 3, 1, 0, 1)
                                const Milliseconds: number = this.readBytes(objectOffset + 4, 2).readUInt16LE()
                                const Minutes: number = this.readBits(objectOffset + 6, 1, 2, 6)
                                const GEN: number = this.readBits(objectOffset + 6, 1, 1, 1)
                                const MIN_IV: number = this.readBits(objectOffset + 6, 1, 0, 1)
                                const Hours: number = this.readBits(objectOffset + 7, 1, 3, 5)
                                const SU: number = this.readBits(objectOffset + 7, 1, 0, 1)
                                const Day: number = this.readBits(objectOffset + 8, 1, 3, 5)
                                const DOW: number = this.readBits(objectOffset + 8, 1, 0, 3)
                                const Month: number = this.readBits(objectOffset + 9, 1, 4, 4)
                                const Year: number = this.readBits(objectOffset + 10, 1, 1, 7)
                                const C_SC_TA_1: {
                                    address: number,
                                    SCS: number,
                                    QU: number,
                                    S_OR_E: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                } = {
                                    address: 0,
                                    SCS: 0,
                                    QU: 0,
                                    S_OR_E: 0,
                                    Milliseconds: 0,
                                    Minutes: 0,
                                    GEN: 0,
                                    MIN_IV: 0,
                                    Hours: 0,
                                    SU: 0,
                                    Day: 0,
                                    DOW: 0,
                                    Month: 0,
                                    Year: 0
                                }
                                C_SC_TA_1.address = buffer.readUintBE(0, 3)
                                C_SC_TA_1.SCS = SCS
                                C_SC_TA_1.QU = QU
                                C_SC_TA_1.S_OR_E = S_OR_E
                                C_SC_TA_1.Milliseconds = Milliseconds
                                C_SC_TA_1.Minutes = Minutes
                                C_SC_TA_1.GEN = GEN
                                C_SC_TA_1.MIN_IV = MIN_IV
                                C_SC_TA_1.Hours = Hours
                                C_SC_TA_1.SU = SU
                                C_SC_TA_1.Day = Day
                                C_SC_TA_1.DOW = DOW
                                C_SC_TA_1.Month = Month
                                C_SC_TA_1.Year = Year
                                IOA_arr.push(C_SC_TA_1)
                            }
                                break
                            //带时标CP56time2a的双命令 C_DC_TA_1 = DCO + CP56Time2a
                            case 59: {
                                const DCS: number = this.readBits(objectOffset + 3, 1, 6, 2)
                                const QU: number = this.readBits(objectOffset + 3, 1, 1, 5)
                                const S_OR_E: number = this.readBits(objectOffset + 3, 1, 0, 1)
                                const Milliseconds: number = this.readBytes(objectOffset + 4, 2).readUInt16LE()
                                const Minutes: number = this.readBits(objectOffset + 6, 1, 2, 6)
                                const GEN: number = this.readBits(objectOffset + 6, 1, 1, 1)
                                const MIN_IV: number = this.readBits(objectOffset + 6, 1, 0, 1)
                                const Hours: number = this.readBits(objectOffset + 7, 1, 3, 5)
                                const SU: number = this.readBits(objectOffset + 7, 1, 0, 1)
                                const Day: number = this.readBits(objectOffset + 8, 1, 3, 5)
                                const DOW: number = this.readBits(objectOffset + 8, 1, 0, 3)
                                const Month: number = this.readBits(objectOffset + 9, 1, 4, 4)
                                const Year: number = this.readBits(objectOffset + 10, 1, 1, 7)
                                const C_DC_TA_1: {
                                    address: number,
                                    DCS: number,
                                    QU: number,
                                    S_OR_E: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                } = {
                                    address: 0,
                                    DCS: 0,
                                    QU: 0,
                                    S_OR_E: 0,
                                    Milliseconds: 0,
                                    Minutes: 0,
                                    GEN: 0,
                                    MIN_IV: 0,
                                    Hours: 0,
                                    SU: 0,
                                    Day: 0,
                                    DOW: 0,
                                    Month: 0,
                                    Year: 0
                                }
                                C_DC_TA_1.address = buffer.readUintBE(0, 3)
                                C_DC_TA_1.DCS = DCS
                                C_DC_TA_1.QU = QU
                                C_DC_TA_1.S_OR_E = S_OR_E
                                C_DC_TA_1.Milliseconds = Milliseconds
                                C_DC_TA_1.Minutes = Minutes
                                C_DC_TA_1.GEN = GEN
                                C_DC_TA_1.MIN_IV = MIN_IV
                                C_DC_TA_1.Hours = Hours
                                C_DC_TA_1.SU = SU
                                C_DC_TA_1.Day = Day
                                C_DC_TA_1.DOW = DOW
                                C_DC_TA_1.Month = Month
                                C_DC_TA_1.Year = Year
                                IOA_arr.push(C_DC_TA_1)
                            }
                                break
                            //带时标CP56time2a的步调节命令 C_RC_TA_1 = RCO + CP56Time2a
                            case 60: {
                                const RCS: number = this.readBits(objectOffset + 3, 1, 6, 2)
                                const QU: number = this.readBits(objectOffset + 3, 1, 1, 5)
                                const S_OR_E: number = this.readBits(objectOffset + 3, 1, 0, 1)
                                const Milliseconds: number = this.readBytes(objectOffset + 4, 2).readUInt16LE()
                                const Minutes: number = this.readBits(objectOffset + 6, 1, 2, 6)
                                const GEN: number = this.readBits(objectOffset + 6, 1, 1, 1)
                                const MIN_IV: number = this.readBits(objectOffset + 6, 1, 0, 1)
                                const Hours: number = this.readBits(objectOffset + 7, 1, 3, 5)
                                const SU: number = this.readBits(objectOffset + 7, 1, 0, 1)
                                const Day: number = this.readBits(objectOffset + 8, 1, 3, 5)
                                const DOW: number = this.readBits(objectOffset + 8, 1, 0, 3)
                                const Month: number = this.readBits(objectOffset + 9, 1, 4, 4)
                                const Year: number = this.readBits(objectOffset + 10, 1, 1, 7)
                                const C_RC_TA_1: {
                                    address: number,
                                    RCS: number,
                                    QU: number,
                                    S_OR_E: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                } = {
                                    address: 0,
                                    RCS: 0,
                                    QU: 0,
                                    S_OR_E: 0,
                                    Milliseconds: 0,
                                    Minutes: 0,
                                    GEN: 0,
                                    MIN_IV: 0,
                                    Hours: 0,
                                    SU: 0,
                                    Day: 0,
                                    DOW: 0,
                                    Month: 0,
                                    Year: 0
                                }
                                C_RC_TA_1.address = buffer.readUintBE(0, 3)
                                C_RC_TA_1.RCS = RCS
                                C_RC_TA_1.QU = QU
                                C_RC_TA_1.S_OR_E = S_OR_E
                                C_RC_TA_1.Milliseconds = Milliseconds
                                C_RC_TA_1.Minutes = Minutes
                                C_RC_TA_1.GEN = GEN
                                C_RC_TA_1.MIN_IV = MIN_IV
                                C_RC_TA_1.Hours = Hours
                                C_RC_TA_1.SU = SU
                                C_RC_TA_1.Day = Day
                                C_RC_TA_1.DOW = DOW
                                C_RC_TA_1.Month = Month
                                C_RC_TA_1.Year = Year
                                IOA_arr.push(C_RC_TA_1)
                            }
                                break
                            //带时标CP56time2a的设点命令，归一化值 C_SE_TA_1 = NVA + QOS + CP56Time2a
                            case 61: {
                                const NVA: number = this.readBytes(objectOffset + 3, 2).readUInt16LE()
                                const QL: number = this.readBits(objectOffset + 5, 1, 1, 7)
                                const S_OR_E: number = this.readBits(objectOffset + 5, 1, 0, 1)
                                const Milliseconds: number = this.readBytes(objectOffset + 6, 2).readUInt16LE()
                                const Minutes: number = this.readBits(objectOffset + 8, 1, 2, 6)
                                const GEN: number = this.readBits(objectOffset + 8, 1, 1, 1)
                                const MIN_IV: number = this.readBits(objectOffset + 8, 1, 0, 1)
                                const Hours: number = this.readBits(objectOffset + 9, 1, 3, 5)
                                const SU: number = this.readBits(objectOffset + 9, 1, 0, 1)
                                const Day: number = this.readBits(objectOffset + 10, 1, 3, 5)
                                const DOW: number = this.readBits(objectOffset + 10, 1, 0, 3)
                                const Month: number = this.readBits(objectOffset + 11, 1, 4, 4)
                                const Year: number = this.readBits(objectOffset + 12, 1, 1, 7)
                                const C_SE_TA_1: {
                                    address: number,
                                    NVA: number,
                                    QL: number,
                                    S_OR_E: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                } = {
                                    address: 0,
                                    NVA: 0,
                                    QL: 0,
                                    S_OR_E: 0,
                                    Milliseconds: 0,
                                    Minutes: 0,
                                    GEN: 0,
                                    MIN_IV: 0,
                                    Hours: 0,
                                    SU: 0,
                                    Day: 0,
                                    DOW: 0,
                                    Month: 0,
                                    Year: 0
                                }
                                C_SE_TA_1.address = buffer.readUintBE(0, 3)
                                C_SE_TA_1.NVA = NVA
                                C_SE_TA_1.QL = QL
                                C_SE_TA_1.S_OR_E = S_OR_E
                                C_SE_TA_1.Milliseconds = Milliseconds
                                C_SE_TA_1.Minutes = Minutes
                                C_SE_TA_1.GEN = GEN
                                C_SE_TA_1.MIN_IV = MIN_IV
                                C_SE_TA_1.Hours = Hours
                                C_SE_TA_1.SU = SU
                                C_SE_TA_1.Day = Day
                                C_SE_TA_1.DOW = DOW
                                C_SE_TA_1.Month = Month
                                C_SE_TA_1.Year = Year
                                IOA_arr.push(C_SE_TA_1)
                            }
                                break
                            //带时标CP56time2a的设点命令，标量值 C_SE_TB_1 = SVA + QOS + CP56Time2a
                            case 62: {
                                const SVA: number = this.readBytes(objectOffset + 3, 2).readUint16LE()
                                const QL: number = this.readBits(objectOffset + 5, 1, 1, 7)
                                const S_OR_E: number = this.readBits(objectOffset + 5, 1, 0, 1)
                                const Milliseconds: number = this.readBytes(objectOffset + 6, 2).readUInt16LE()
                                const Minutes: number = this.readBits(objectOffset + 8, 1, 2, 6)
                                const GEN: number = this.readBits(objectOffset + 8, 1, 1, 1)
                                const MIN_IV: number = this.readBits(objectOffset + 8, 1, 0, 1)
                                const Hours: number = this.readBits(objectOffset + 9, 1, 3, 5)
                                const SU: number = this.readBits(objectOffset + 9, 1, 0, 1)
                                const Day: number = this.readBits(objectOffset + 10, 1, 3, 5)
                                const DOW: number = this.readBits(objectOffset + 10, 1, 0, 3)
                                const Month: number = this.readBits(objectOffset + 11, 1, 4, 4)
                                const Year: number = this.readBits(objectOffset + 12, 1, 1, 7)
                                const C_SE_TB_1: {
                                    address: number,
                                    SVA: number,
                                    QL: number,
                                    S_OR_E: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                } = {
                                    address: 0,
                                    SVA: 0,
                                    QL: 0,
                                    S_OR_E: 0,
                                    Milliseconds: 0,
                                    Minutes: 0,
                                    GEN: 0,
                                    MIN_IV: 0,
                                    Hours: 0,
                                    SU: 0,
                                    Day: 0,
                                    DOW: 0,
                                    Month: 0,
                                    Year: 0
                                }
                                C_SE_TB_1.address = buffer.readUintBE(0, 3)
                                C_SE_TB_1.SVA = SVA
                                C_SE_TB_1.QL = QL
                                C_SE_TB_1.S_OR_E = S_OR_E
                                C_SE_TB_1.Milliseconds = Milliseconds
                                C_SE_TB_1.Minutes = Minutes
                                C_SE_TB_1.GEN = GEN
                                C_SE_TB_1.MIN_IV = MIN_IV
                                C_SE_TB_1.Hours = Hours
                                C_SE_TB_1.SU = SU
                                C_SE_TB_1.Day = Day
                                C_SE_TB_1.DOW = DOW
                                C_SE_TB_1.Month = Month
                                C_SE_TB_1.Year = Year
                                IOA_arr.push(C_SE_TB_1)
                            }
                                break
                            //带时标CP56time2a的设点命令，短浮点值 C_SE_TC_1 = IEEE STD 754 + QOS + CP56Time2a
                            case 63: {
                                const IEEE_STD_754: number = this.readBytes(objectOffset + 3, 4).readFloatLE()
                                const QL: number = this.readBits(objectOffset + 7, 1, 1, 7)
                                const S_OR_E: number = this.readBits(objectOffset + 7, 1, 0, 1)
                                const Milliseconds: number = this.readBytes(objectOffset + 8, 2).readUInt16LE()
                                const Minutes: number = this.readBits(objectOffset + 10, 1, 2, 6)
                                const GEN: number = this.readBits(objectOffset + 10, 1, 1, 1)
                                const MIN_IV: number = this.readBits(objectOffset + 10, 1, 0, 1)
                                const Hours: number = this.readBits(objectOffset + 11, 1, 3, 5)
                                const SU: number = this.readBits(objectOffset + 11, 1, 0, 1)
                                const Day: number = this.readBits(objectOffset + 12, 1, 3, 5)
                                const DOW: number = this.readBits(objectOffset + 12, 1, 0, 3)
                                const Month: number = this.readBits(objectOffset + 13, 1, 4, 4)
                                const Year: number = this.readBits(objectOffset + 14, 1, 1, 7)
                                const C_SE_TC_1: {
                                    address: number,
                                    IEEE_STD_754: number,
                                    QL: number,
                                    S_OR_E: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                } = {
                                    address: 0,
                                    IEEE_STD_754: 0,
                                    QL: 0,
                                    S_OR_E: 0,
                                    Milliseconds: 0,
                                    Minutes: 0,
                                    GEN: 0,
                                    MIN_IV: 0,
                                    Hours: 0,
                                    SU: 0,
                                    Day: 0,
                                    DOW: 0,
                                    Month: 0,
                                    Year: 0
                                }
                                C_SE_TC_1.address = buffer.readUintBE(0, 3)
                                C_SE_TC_1.IEEE_STD_754 = IEEE_STD_754
                                C_SE_TC_1.QL = QL
                                C_SE_TC_1.S_OR_E = S_OR_E
                                C_SE_TC_1.Milliseconds = Milliseconds
                                C_SE_TC_1.Minutes = Minutes
                                C_SE_TC_1.GEN = GEN
                                C_SE_TC_1.MIN_IV = MIN_IV
                                C_SE_TC_1.Hours = Hours
                                C_SE_TC_1.SU = SU
                                C_SE_TC_1.Day = Day
                                C_SE_TC_1.DOW = DOW
                                C_SE_TC_1.Month = Month
                                C_SE_TC_1.Year = Year
                                IOA_arr.push(C_SE_TC_1)
                            }
                                break
                            //带时标CP56time2a的32比特串 C_BO_TA_1 = BSI + CP56Time2a
                            case 64: {
                                const BSI: number = this.readBytes(objectOffset + 3, 4).readUInt32LE()
                                const Milliseconds: number = this.readBytes(objectOffset + 7, 2).readUInt16LE()
                                const Minutes: number = this.readBits(objectOffset + 9, 1, 2, 6)
                                const GEN: number = this.readBits(objectOffset + 9, 1, 1, 1)
                                const MIN_IV: number = this.readBits(objectOffset + 9, 1, 0, 1)
                                const Hours: number = this.readBits(objectOffset + 10, 1, 3, 5)
                                const SU: number = this.readBits(objectOffset + 10, 1, 0, 1)
                                const Day: number = this.readBits(objectOffset + 11, 1, 3, 5)
                                const DOW: number = this.readBits(objectOffset + 11, 1, 0, 3)
                                const Month: number = this.readBits(objectOffset + 12, 1, 4, 4)
                                const Year: number = this.readBits(objectOffset + 13, 1, 1, 7)
                                const C_SE_TC_1: {
                                    address: number,
                                    BSI: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                } = {
                                    address: 0,
                                    BSI: 0,
                                    Milliseconds: 0,
                                    Minutes: 0,
                                    GEN: 0,
                                    MIN_IV: 0,
                                    Hours: 0,
                                    SU: 0,
                                    Day: 0,
                                    DOW: 0,
                                    Month: 0,
                                    Year: 0
                                }
                                C_SE_TC_1.address = buffer.readUintBE(0, 3)
                                C_SE_TC_1.BSI = BSI
                                C_SE_TC_1.Milliseconds = Milliseconds
                                C_SE_TC_1.Minutes = Minutes
                                C_SE_TC_1.GEN = GEN
                                C_SE_TC_1.MIN_IV = MIN_IV
                                C_SE_TC_1.Hours = Hours
                                C_SE_TC_1.SU = SU
                                C_SE_TC_1.Day = Day
                                C_SE_TC_1.DOW = DOW
                                C_SE_TC_1.Month = Month
                                C_SE_TC_1.Year = Year
                                IOA_arr.push(C_SE_TC_1)
                            }
                                break
                            //初始化结束 M_EI_NA_1 = COI
                            case 70: {
                                const COI_R: number = this.readBits(objectOffset + 3, 1, 1, 7)
                                const COI_I: number = this.readBits(objectOffset + 3, 1, 0, 1)
                                const M_EI_NA_1: {
                                    address: number,
                                    COI_R: number,
                                    COI_I: number,
                                } = {
                                    address: 0,
                                    COI_R: 0,
                                    COI_I: 0

                                }
                                M_EI_NA_1.address = buffer.readUintBE(0, 3)
                                M_EI_NA_1.COI_R = COI_R
                                M_EI_NA_1.COI_I = COI_I
                                IOA_arr.push(M_EI_NA_1)
                            }
                                break
                            //总召唤命令 C_IC_NA_1 = QOI
                            case 100: {
                                const QOI: number = BufferToUInt8(this.readBytes(objectOffset + 3, 1))
                                const C_IC_NA_1: {
                                    address: number,
                                    QOI: number,
                                } = {
                                    address: 0,
                                    QOI: 0
                                }
                                C_IC_NA_1.address = buffer.readUintBE(0, 3)
                                C_IC_NA_1.QOI = QOI
                                IOA_arr.push(C_IC_NA_1)
                            }
                                break
                            //电能脉冲召唤命令 C_CI_NA_1 = QCC
                            case 101: {
                                const RQT: number = this.readBits(objectOffset + 3, 1, 2, 6)
                                const FRZ: number = this.readBits(objectOffset + 3, 1, 0, 2)
                                const C_CI_NA_1: {
                                    address: number,
                                    RQT: number,
                                    FRZ: number,
                                } = {
                                    address: 0,
                                    RQT: 0,
                                    FRZ: 0

                                }
                                C_CI_NA_1.address = buffer.readUintBE(0, 3)
                                C_CI_NA_1.RQT = RQT
                                C_CI_NA_1.FRZ = FRZ
                                IOA_arr.push(C_CI_NA_1)
                            }
                                break
                            //读命令 C_RD_NA_1 = NULL: the address alone, no information element
                            case 102: {
                                IOA_arr.push({address: buffer.readUintBE(0, 3)})
                            }
                                break
                            //时钟同步命令 C_CS_NA_1 = CP56Time2a
                            case 103: {
                                const Milliseconds: number = this.readBytes(objectOffset + 3, 2).readUInt16LE()
                                const Minutes: number = this.readBits(objectOffset + 5, 1, 2, 6)
                                const GEN: number = this.readBits(objectOffset + 5, 1, 1, 1)
                                const MIN_IV: number = this.readBits(objectOffset + 5, 1, 0, 1)
                                const Hours: number = this.readBits(objectOffset + 6, 1, 3, 5)
                                const SU: number = this.readBits(objectOffset + 6, 1, 0, 1)
                                const Day: number = this.readBits(objectOffset + 7, 1, 3, 5)
                                const DOW: number = this.readBits(objectOffset + 7, 1, 0, 3)
                                const Month: number = this.readBits(objectOffset + 8, 1, 4, 4)
                                const Year: number = this.readBits(objectOffset + 9, 1, 1, 7)
                                const C_CS_NA_1: {
                                    address: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                } = {
                                    address: 0,
                                    Milliseconds: 0,
                                    Minutes: 0,
                                    GEN: 0,
                                    MIN_IV: 0,
                                    Hours: 0,
                                    SU: 0,
                                    Day: 0,
                                    DOW: 0,
                                    Month: 0,
                                    Year: 0
                                }
                                C_CS_NA_1.address = buffer.readUintBE(0, 3)
                                C_CS_NA_1.Milliseconds = Milliseconds
                                C_CS_NA_1.Minutes = Minutes
                                C_CS_NA_1.GEN = GEN
                                C_CS_NA_1.MIN_IV = MIN_IV
                                C_CS_NA_1.Hours = Hours
                                C_CS_NA_1.SU = SU
                                C_CS_NA_1.Day = Day
                                C_CS_NA_1.DOW = DOW
                                C_CS_NA_1.Month = Month
                                C_CS_NA_1.Year = Year
                                IOA_arr.push(C_CS_NA_1)
                            }
                                break
                            //(IEC101)Test Command C_TS_NA_1 = FBP
                            case 104: {
                                const FBP: number = BufferToUInt16(this.readBytes(objectOffset + 3, 2))
                                const C_TS_NA_1: {
                                    address: number,
                                    FBP: number,
                                } = {
                                    address: 0,
                                    FBP: 0
                                }
                                C_TS_NA_1.address = buffer.readUintBE(0, 3)
                                C_TS_NA_1.FBP = FBP
                                IOA_arr.push(C_TS_NA_1)
                            }
                                break
                            //复位进程命令 C_RP_NA_1 = QRP
                            case 105: {
                                const QRP: number = BufferToUInt8(this.readBytes(objectOffset + 3, 1))
                                const C_RP_NA_1: {
                                    address: number,
                                    QRP: number,
                                } = {
                                    address: 0,
                                    QRP: 0
                                }
                                C_RP_NA_1.address = buffer.readUintBE(0, 3)
                                C_RP_NA_1.QRP = QRP
                                IOA_arr.push(C_RP_NA_1)
                            }
                                break
                            //带时标CP56time2a的测试命令 C_TS_TA_1 = TSC + CP56time2a
                            //TSC is a 16-bit test sequence counter (IEC 60870-5-104), so the element is 9 octets.
                            case 107: {
                                const TSC: number = this.readBytes(objectOffset + 3, 2).readUInt16LE()
                                const Milliseconds: number = this.readBytes(objectOffset + 5, 2).readUInt16LE()
                                const Minutes: number = this.readBits(objectOffset + 7, 1, 2, 6)
                                const GEN: number = this.readBits(objectOffset + 7, 1, 1, 1)
                                const MIN_IV: number = this.readBits(objectOffset + 7, 1, 0, 1)
                                const Hours: number = this.readBits(objectOffset + 8, 1, 3, 5)
                                const SU: number = this.readBits(objectOffset + 8, 1, 0, 1)
                                const Day: number = this.readBits(objectOffset + 9, 1, 3, 5)
                                const DOW: number = this.readBits(objectOffset + 9, 1, 0, 3)
                                const Month: number = this.readBits(objectOffset + 10, 1, 4, 4)
                                const Year: number = this.readBits(objectOffset + 11, 1, 1, 7)
                                const C_TS_TA_1: {
                                    address: number,
                                    TSC: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                } = {
                                    address: 0,
                                    TSC: 0,
                                    Milliseconds: 0,
                                    Minutes: 0,
                                    GEN: 0,
                                    MIN_IV: 0,
                                    Hours: 0,
                                    SU: 0,
                                    Day: 0,
                                    DOW: 0,
                                    Month: 0,
                                    Year: 0
                                }
                                C_TS_TA_1.address = buffer.readUintBE(0, 3)
                                C_TS_TA_1.TSC = TSC
                                C_TS_TA_1.Milliseconds = Milliseconds
                                C_TS_TA_1.Minutes = Minutes
                                C_TS_TA_1.GEN = GEN
                                C_TS_TA_1.MIN_IV = MIN_IV
                                C_TS_TA_1.Hours = Hours
                                C_TS_TA_1.SU = SU
                                C_TS_TA_1.Day = Day
                                C_TS_TA_1.DOW = DOW
                                C_TS_TA_1.Month = Month
                                C_TS_TA_1.Year = Year
                                IOA_arr.push(C_TS_TA_1)
                            }
                                break
                            //归一化测量值 P_ME_NA_1 = NVA + QPM
                            case 110: {
                                const NVA: number = this.readBytes(objectOffset + 3, 2).readUInt16LE()
                                const KPA: number = this.readBits(objectOffset + 5, 1, 2, 6)
                                const POP: number = this.readBits(objectOffset + 5, 1, 1, 1)
                                const LPC: number = this.readBits(objectOffset + 5, 1, 0, 1)
                                const P_ME_NA_1: {
                                    address: number,
                                    NVA: number,
                                    KPA: number,
                                    POP: number,
                                    LPC: number,
                                } = {
                                    address: 0,
                                    NVA: 0,
                                    KPA: 0,
                                    POP: 0,
                                    LPC: 0
                                }
                                P_ME_NA_1.address = buffer.readUintBE(0, 3)
                                P_ME_NA_1.NVA = NVA
                                P_ME_NA_1.KPA = KPA
                                P_ME_NA_1.POP = POP
                                P_ME_NA_1.LPC = LPC
                                IOA_arr.push(P_ME_NA_1)
                            }
                                break
                            //标量化测量值 P_ME_NB_1 = SVA + QPM
                            case 111: {
                                const SVA: number = this.readBytes(objectOffset + 3, 2).readUInt16LE()
                                const KPA: number = this.readBits(objectOffset + 5, 1, 2, 6)
                                const POP: number = this.readBits(objectOffset + 5, 1, 1, 1)
                                const LPC: number = this.readBits(objectOffset + 5, 1, 0, 1)
                                const P_ME_NB_1: {
                                    address: number,
                                    SVA: number,
                                    KPA: number,
                                    POP: number,
                                    LPC: number,
                                } = {
                                    address: 0,
                                    SVA: 0,
                                    KPA: 0,
                                    POP: 0,
                                    LPC: 0
                                }
                                P_ME_NB_1.address = buffer.readUintBE(0, 3)
                                P_ME_NB_1.SVA = SVA
                                P_ME_NB_1.KPA = KPA
                                P_ME_NB_1.POP = POP
                                P_ME_NB_1.LPC = LPC
                                IOA_arr.push(P_ME_NB_1)
                            }
                                break
                            //浮点测量值 P_ME_NC_1 = IEEE STD 754 + QPM
                            case 112: {
                                const IEEE_STD_754: number = this.readBytes(objectOffset + 3, 4).readFloatLE()
                                const KPA: number = this.readBits(objectOffset + 7, 1, 2, 6)
                                const POP: number = this.readBits(objectOffset + 7, 1, 1, 1)
                                const LPC: number = this.readBits(objectOffset + 7, 1, 0, 1)
                                const P_ME_NC_1: {
                                    address: number,
                                    IEEE_STD_754: number,
                                    KPA: number,
                                    POP: number,
                                    LPC: number,
                                } = {
                                    address: 0,
                                    IEEE_STD_754: 0,
                                    KPA: 0,
                                    POP: 0,
                                    LPC: 0
                                }
                                P_ME_NC_1.address = buffer.readUintBE(0, 3)
                                P_ME_NC_1.IEEE_STD_754 = IEEE_STD_754
                                P_ME_NC_1.KPA = KPA
                                P_ME_NC_1.POP = POP
                                P_ME_NC_1.LPC = LPC
                                IOA_arr.push(P_ME_NC_1)
                            }
                                break
                            //参数激活 P_AC_NA_1 = QPA
                            case 113: {
                                const QPA: number = BufferToUInt8(this.readBytes(objectOffset + 3, 1))
                                const P_AC_NA_1: {
                                    address: number,
                                    QPA: number,
                                } = {
                                    address: 0,
                                    QPA: 0
                                }
                                P_AC_NA_1.address = buffer.readUintBE(0, 3)
                                P_AC_NA_1.QPA = QPA
                                IOA_arr.push(P_AC_NA_1)
                            }
                                break
                            //文件已准备好 F_FR_NA_1 = NOF + LOF + FRQ
                            //File transfer elements (IEC 60870-5-101): NOF is 2 octets, NOS 1 and LOF 3.
                            case 120: {
                                const NOF: number = this.readBytes(objectOffset + 3, 2).readUInt16LE()
                                const LOF: number = this.readBytes(objectOffset + 5, 3).readUIntLE(0, 3)
                                const FRQ: number = BufferToUInt8(this.readBytes(objectOffset + 8, 1))
                                const F_FR_NA_1: {
                                    address: number,
                                    NOF: number,
                                    LOF: number,
                                    FRQ: number,
                                } = {
                                    address: 0,
                                    NOF: 0,
                                    LOF: 0,
                                    FRQ: 0
                                }
                                F_FR_NA_1.address = buffer.readUintBE(0, 3)
                                F_FR_NA_1.NOF = NOF
                                F_FR_NA_1.LOF = LOF
                                F_FR_NA_1.FRQ = FRQ
                                IOA_arr.push(F_FR_NA_1)
                            }
                                break
                            //节点已准备好 F_SR_NA_1 = NOF + NOS + LOF + SRQ
                            case 121: {
                                const NOF: number = this.readBytes(objectOffset + 3, 2).readUint16LE()
                                const NOS: number = BufferToUInt8(this.readBytes(objectOffset + 5, 1))
                                const LOF: number = this.readBytes(objectOffset + 6, 3).readUIntLE(0, 3)
                                const SRQ: number = BufferToUInt8(this.readBytes(objectOffset + 9, 1))
                                const F_SR_NA_1: {
                                    address: number,
                                    NOF: number,
                                    NOS: number,
                                    LOF: number,
                                    SRQ: number,
                                } = {
                                    address: 0,
                                    NOF: 0,
                                    NOS: 0,
                                    LOF: 0,
                                    SRQ: 0
                                }
                                F_SR_NA_1.address = buffer.readUintBE(0, 3)
                                F_SR_NA_1.NOF = NOF
                                F_SR_NA_1.NOS = NOS
                                F_SR_NA_1.LOF = LOF
                                F_SR_NA_1.SRQ = SRQ
                                IOA_arr.push(F_SR_NA_1)
                            }
                                break
                            //召唤目录，选择文件，召唤文件，选择节 F_SC_NA_1 = NOF + NOS + SCQ
                            case 122: {
                                const NOF: number = this.readBytes(objectOffset + 3, 2).readUint16LE()
                                const NOS: number = BufferToUInt8(this.readBytes(objectOffset + 5, 1))
                                const SCQ: number = BufferToUInt8(this.readBytes(objectOffset + 6, 1))
                                const F_SC_NA_1: {
                                    address: number,
                                    NOF: number,
                                    NOS: number,
                                    SCQ: number,
                                } = {
                                    address: 0,
                                    NOF: 0,
                                    NOS: 0,
                                    SCQ: 0
                                }
                                F_SC_NA_1.address = buffer.readUintBE(0, 3)
                                F_SC_NA_1.NOF = NOF
                                F_SC_NA_1.NOS = NOS
                                F_SC_NA_1.SCQ = SCQ
                                IOA_arr.push(F_SC_NA_1)
                            }
                                break
                            //最后的节，最后的段 F_LS_NA_1 = NOF + NOS + LSQ + CHS
                            case 123: {
                                const NOF: number = this.readBytes(objectOffset + 3, 2).readUint16LE()
                                const NOS: number = BufferToUInt8(this.readBytes(objectOffset + 5, 1))
                                const LSQ: number = BufferToUInt8(this.readBytes(objectOffset + 6, 1))
                                const CHS: number = BufferToUInt8(this.readBytes(objectOffset + 7, 1))
                                const F_LS_NA_1: {
                                    address: number,
                                    NOF: number,
                                    NOS: number,
                                    LSQ: number,
                                    CHS: number,
                                } = {
                                    address: 0,
                                    NOF: 0,
                                    NOS: 0,
                                    LSQ: 0,
                                    CHS: 0
                                }
                                F_LS_NA_1.address = buffer.readUintBE(0, 3)
                                F_LS_NA_1.NOF = NOF
                                F_LS_NA_1.NOS = NOS
                                F_LS_NA_1.LSQ = LSQ
                                F_LS_NA_1.CHS = CHS
                                IOA_arr.push(F_LS_NA_1)
                            }
                                break
                            //确认文件，确认节 F_FA_NA_1 = NOF + NOS + AFQ
                            case 124: {
                                const NOF: number = this.readBytes(objectOffset + 3, 2).readUint16LE()
                                const NOS: number = BufferToUInt8(this.readBytes(objectOffset + 5, 1))
                                const AFQ: number = BufferToUInt8(this.readBytes(objectOffset + 6, 1))
                                const F_FA_NA_1: {
                                    address: number,
                                    NOF: number,
                                    NOS: number,
                                    AFQ: number,
                                } = {
                                    address: 0,
                                    NOF: 0,
                                    NOS: 0,
                                    AFQ: 0
                                }
                                F_FA_NA_1.address = buffer.readUintBE(0, 3)
                                F_FA_NA_1.NOF = NOF
                                F_FA_NA_1.NOS = NOS
                                F_FA_NA_1.AFQ = AFQ
                                IOA_arr.push(F_FA_NA_1)
                            }
                                break
                            //段 F_SG_NA_1 = NOF + NOS + LOS + Segment
                            case 125: {
                                const NOF: number = this.readBytes(objectOffset + 3, 2).readUint16LE()
                                const NOS: number = BufferToUInt8(this.readBytes(objectOffset + 5, 1))
                                const LOS: number = BufferToUInt8(this.readBytes(objectOffset + 6, 1))
                                const Segment: string = BufferToHex(this.readBytes(objectOffset + 7, LOS))
                                const F_SG_NA_1: {
                                    address: number,
                                    NOF: number,
                                    NOS: number,
                                    LOS: number,
                                    Segment: string,
                                } = {
                                    address: 0,
                                    NOF: 0,
                                    NOS: 0,
                                    LOS: 0,
                                    Segment: '0'
                                }
                                F_SG_NA_1.address = buffer.readUintBE(0, 3)
                                F_SG_NA_1.NOF = NOF
                                F_SG_NA_1.NOS = NOS
                                F_SG_NA_1.LOS = LOS
                                F_SG_NA_1.Segment = Segment
                                IOA_arr.push(F_SG_NA_1)
                            }
                                break
                            //目录 F_DR_TA_1 = NOF + LOF + SOF + CP56Time2a
                            case 126: {
                                const NOF: number = this.readBytes(objectOffset + 3, 2).readUint16LE()
                                const LOF: number = this.readBytes(objectOffset + 5, 3).readUIntLE(0, 3)
                                const SOF: number = BufferToUInt8(this.readBytes(objectOffset + 8, 1))
                                const Milliseconds: number = this.readBytes(objectOffset + 9, 2).readUInt16LE()
                                const Minutes: number = this.readBits(objectOffset + 11, 1, 2, 6)
                                const GEN: number = this.readBits(objectOffset + 11, 1, 1, 1)
                                const MIN_IV: number = this.readBits(objectOffset + 11, 1, 0, 1)
                                const Hours: number = this.readBits(objectOffset + 12, 1, 3, 5)
                                const SU: number = this.readBits(objectOffset + 12, 1, 0, 1)
                                const Day: number = this.readBits(objectOffset + 13, 1, 3, 5)
                                const DOW: number = this.readBits(objectOffset + 13, 1, 0, 3)
                                const Month: number = this.readBits(objectOffset + 14, 1, 4, 4)
                                const Year: number = this.readBits(objectOffset + 15, 1, 1, 7)
                                const F_DR_TA_1: {
                                    address: number,
                                    NOF: number,
                                    LOF: number,
                                    SOF: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                } = {
                                    address: 0,
                                    NOF: 0,
                                    LOF: 0,
                                    SOF: 0,
                                    Milliseconds: 0,
                                    Minutes: 0,
                                    GEN: 0,
                                    MIN_IV: 0,
                                    Hours: 0,
                                    SU: 0,
                                    Day: 0,
                                    DOW: 0,
                                    Month: 0,
                                    Year: 0
                                }
                                F_DR_TA_1.address = buffer.readUintBE(0, 3)
                                F_DR_TA_1.NOF = NOF
                                F_DR_TA_1.LOF = LOF
                                F_DR_TA_1.SOF = SOF
                                F_DR_TA_1.Milliseconds = Milliseconds
                                F_DR_TA_1.Minutes = Minutes
                                F_DR_TA_1.GEN = GEN
                                F_DR_TA_1.MIN_IV = MIN_IV
                                F_DR_TA_1.Hours = Hours
                                F_DR_TA_1.SU = SU
                                F_DR_TA_1.Day = Day
                                F_DR_TA_1.DOW = DOW
                                F_DR_TA_1.Month = Month
                                F_DR_TA_1.Year = Year
                                IOA_arr.push(F_DR_TA_1)
                            }
                                break
                            //日志查询，请求存档文件 F_SC_NB_1 = NOF + CP56Time2a (range start) + CP56Time2a (range stop)
                            case 127: {
                                const F_SC_NB_1: {
                                    address: number,
                                    NOF: number,
                                    RangeStartTime: CP56Time2a,
                                    RangeStopTime: CP56Time2a,
                                } = {
                                    address: buffer.readUintBE(0, 3),
                                    NOF: this.readBytes(objectOffset + 3, 2).readUint16LE(),
                                    RangeStartTime: this.readCP56Time2a(objectOffset + 5),
                                    RangeStopTime: this.readCP56Time2a(objectOffset + 12)
                                }
                                IOA_arr.push(F_SC_NB_1)
                            }
                                break
                            default: {
                                this.recordError(this.instance.IOA.getPath(), 'Illegal Type Id')
                                const Data_length: number = apduLength - 4
                                //Unknown/unsupported type id: the ASDU cannot be structured. Preserve
                                //the raw ASDU bytes as a visible `raw` field (rather than an untyped
                                //string inside IOA, which fails Ajv validation on re-encode) so the
                                //analyst sees them and encode can reproduce them verbatim.
                                this.instance.raw.setValue(BufferToHex(this.readBytes(6, Data_length)))
                                break Loop
                            }
                        }
                        this.readReservedBits(typeId, objectOffset + 3, IOA_arr[IOA_arr.length - 1])
                        complete++
                        objectsEnd = objectOffset + 3 + (elementOctets as number)
                        nextOffset = sq === 1 ? objectOffset + (elementOctets as number) : objectsEnd
                    }
                    this.instance.IOA.setValue(IOA_arr)
                    if (layout && apduEnd >= 12 && (objectsEnd !== apduEnd || complete < numberOfObject)) this.#reportObjectArea(typeId, sq, numberOfObject, complete, apduLength, apduEnd, objectsEnd)
                },

                encode: (): void => {
                    if (this.asduRawFallbackActive()) {
                        //Re-emit the unparsed ASDU (from the type-id octet onward) exactly as captured.
                        this.writeBytes(6, HexToBuffer(this.instance.raw.getValue().toString()))
                        return
                    }
                    //Every IOA item is written, whatever numberOfObject says (it is reported when it differs).
                    const items: number = this.ioaItemCount()
                    const typeId: number = this.instance.messageTypeId.getValue(0, (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                    //Objects are written one after another at their type's element size from the start of
                    //the object area, as decode reads them, whatever the APDU length says (a given one is
                    //written as given). The trailing octets decode kept after the last object follow them.
                    const sq: number = this.instance.sqBit.getValue(0)
                    const layout: boolean = this.hasElementLayout(typeId)
                    const ioaItems: any[] = this.instance.IOA.getValue([])
                    let nextOffset: number = 12
                    let objectsEnd: number = 12
                    Loop: for (let i: number = 1; i <= items; i++) {
                        const objectOffset: number = nextOffset
                        const elementOctets: number = layout ? this.encodedElementOctets(typeId, ioaItems[i - 1]) : 0
                        switch (typeId) {
                            //单点信息 M_SP_NA_1 : SIQ
                            case 1: {
                                const IOA_message: {
                                    address: number,
                                    SPI: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBits(objectOffset + 3, 1, 7, 1, IOA_message[i - 1].SPI)
                                this.writeBits(objectOffset + 3, 1, 3, 1, IOA_message[i - 1].BL)
                                this.writeBits(objectOffset + 3, 1, 2, 1, IOA_message[i - 1].SB)
                                this.writeBits(objectOffset + 3, 1, 1, 1, IOA_message[i - 1].NT)
                                this.writeBits(objectOffset + 3, 1, 0, 1, IOA_message[i - 1].IV)
                            }
                                break
                            //双点信息 M_DP_NA_1 : DIQ
                            case 3: {
                                const IOA_message: {
                                    address: number,
                                    DPI: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBits(objectOffset + 3, 1, 6, 2, IOA_message[i - 1].DPI)
                                this.writeBits(objectOffset + 3, 1, 3, 1, IOA_message[i - 1].BL)
                                this.writeBits(objectOffset + 3, 1, 2, 1, IOA_message[i - 1].SB)
                                this.writeBits(objectOffset + 3, 1, 1, 1, IOA_message[i - 1].NT)
                                this.writeBits(objectOffset + 3, 1, 0, 1, IOA_message[i - 1].IV)
                            }
                                break
                            //步位置信息 M_ST_NA_1 : VTI + QDS
                            case 5: {
                                const IOA_message: {
                                    address: number,
                                    VTI: number,
                                    T: number,
                                    OV: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBits(objectOffset + 3, 1, 1, 7, IOA_message[i - 1].VTI & 0x7f)
                                this.writeBits(objectOffset + 3, 1, 0, 1, IOA_message[i - 1].T)
                                this.writeBits(objectOffset + 4, 1, 7, 1, IOA_message[i - 1].OV)
                                this.writeBits(objectOffset + 4, 1, 3, 1, IOA_message[i - 1].BL)
                                this.writeBits(objectOffset + 4, 1, 2, 1, IOA_message[i - 1].SB)
                                this.writeBits(objectOffset + 4, 1, 1, 1, IOA_message[i - 1].NT)
                                this.writeBits(objectOffset + 4, 1, 0, 1, IOA_message[i - 1].IV)
                            }
                                break
                            //32比特串 M_BO_NA_1 : BSI + QDS
                            case 7: {
                                const IOA_message: {
                                    address: number,
                                    BSI: number,
                                    OV: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBytes(objectOffset + 3, UInt32ToBuffer(UInt32ToBuffer(IOA_message[i - 1].BSI).readUInt32LE()))
                                this.writeBits(objectOffset + 7, 1, 7, 1, IOA_message[i - 1].OV)
                                this.writeBits(objectOffset + 7, 1, 3, 1, IOA_message[i - 1].BL)
                                this.writeBits(objectOffset + 7, 1, 2, 1, IOA_message[i - 1].SB)
                                this.writeBits(objectOffset + 7, 1, 1, 1, IOA_message[i - 1].NT)
                                this.writeBits(objectOffset + 7, 1, 0, 1, IOA_message[i - 1].IV)
                            }
                                break
                            //归一化测量值 M_ME_NA_1 : NVA + QDS
                            case 9: {
                                const IOA_message: {
                                    address: number,
                                    NVA: number,
                                    OV: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                const NVA_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].NVA)
                                this.writeBytes(objectOffset + 3, UInt16ToBuffer(NVA_buffer.readUInt16LE()))
                                this.writeBits(objectOffset + 5, 1, 7, 1, IOA_message[i - 1].OV)
                                this.writeBits(objectOffset + 5, 1, 3, 1, IOA_message[i - 1].BL)
                                this.writeBits(objectOffset + 5, 1, 2, 1, IOA_message[i - 1].SB)
                                this.writeBits(objectOffset + 5, 1, 1, 1, IOA_message[i - 1].NT)
                                this.writeBits(objectOffset + 5, 1, 0, 1, IOA_message[i - 1].IV)
                            }
                                break
                            //标量化测量值 M_ME_NB_1 : SVA + QDS
                            case 11: {
                                const IOA_message: {
                                    address: number,
                                    SVA: number,
                                    OV: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                const SVA_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].SVA)
                                this.writeBytes(objectOffset + 3, UInt16ToBuffer(SVA_buffer.readUInt16LE()))
                                this.writeBits(objectOffset + 5, 1, 7, 1, IOA_message[i - 1].OV)
                                this.writeBits(objectOffset + 5, 1, 3, 1, IOA_message[i - 1].BL)
                                this.writeBits(objectOffset + 5, 1, 2, 1, IOA_message[i - 1].SB)
                                this.writeBits(objectOffset + 5, 1, 1, 1, IOA_message[i - 1].NT)
                                this.writeBits(objectOffset + 5, 1, 0, 1, IOA_message[i - 1].IV)
                            }
                                break
                            //浮点型测量值 M_ME_NC_1 : IEEE STD 754 + QDS
                            case 13: {
                                const IOA_message: {
                                    address: number,
                                    IEEE_STD_754: number,
                                    OV: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBytes(objectOffset + 3, Float32ToBuffer(Float32ToBuffer(IOA_message[i - 1].IEEE_STD_754).readFloatLE()))
                                this.writeBits(objectOffset + 7, 1, 7, 1, IOA_message[i - 1].OV)
                                this.writeBits(objectOffset + 7, 1, 3, 1, IOA_message[i - 1].BL)
                                this.writeBits(objectOffset + 7, 1, 2, 1, IOA_message[i - 1].SB)
                                this.writeBits(objectOffset + 7, 1, 1, 1, IOA_message[i - 1].NT)
                                this.writeBits(objectOffset + 7, 1, 0, 1, IOA_message[i - 1].IV)
                            }
                                break
                            //累计值 M_IT_NA_1 : BCR
                            case 15: {
                                const IOA_message: {
                                    address: number,
                                    BCR: number,
                                    SQ: number,
                                    CY: number,
                                    CA: number,
                                    IV: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBytes(objectOffset + 3, Int32ToBuffer(Int32ToBuffer(IOA_message[i - 1].BCR).readInt32LE()))
                                this.writeBits(objectOffset + 7, 1, 3, 5, IOA_message[i - 1].SQ)
                                this.writeBits(objectOffset + 7, 1, 2, 1, IOA_message[i - 1].CY)
                                this.writeBits(objectOffset + 7, 1, 1, 1, IOA_message[i - 1].CA)
                                this.writeBits(objectOffset + 7, 1, 0, 1, IOA_message[i - 1].IV)
                            }
                                break
                            //带状态检出的成组单点信息 M_PS_NA_1 : SCD + QDS
                            case 20: {
                                const IOA_message: {
                                    address: number,
                                    SCD: number,
                                    OV: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBytes(objectOffset + 3, UInt32ToBuffer(UInt32ToBuffer(IOA_message[i - 1].SCD).readUInt32LE()))
                                this.writeBits(objectOffset + 7, 1, 7, 1, IOA_message[i - 1].OV)
                                this.writeBits(objectOffset + 7, 1, 3, 1, IOA_message[i - 1].BL)
                                this.writeBits(objectOffset + 7, 1, 2, 1, IOA_message[i - 1].SB)
                                this.writeBits(objectOffset + 7, 1, 1, 1, IOA_message[i - 1].NT)
                                this.writeBits(objectOffset + 7, 1, 0, 1, IOA_message[i - 1].IV)
                            }
                                break
                            //不带品质描述的归一化测量值 M_ME_ND_1 : NVA
                            case 21: {
                                const IOA_message: {
                                    address: number,
                                    NVA: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                const NVA_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].NVA)
                                this.writeBytes(objectOffset + 3, UInt16ToBuffer(NVA_buffer.readUInt16LE()))
                            }
                                break
                            //带时标CP56time2a的单点信息 M_SP_TB_1 : SIQ + CP56Time2a
                            case 30: {
                                const IOA_message: {
                                    address: number,
                                    SPI: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBits(objectOffset + 3, 1, 7, 1, IOA_message[i - 1].SPI)
                                this.writeBits(objectOffset + 3, 1, 3, 1, IOA_message[i - 1].BL)
                                this.writeBits(objectOffset + 3, 1, 2, 1, IOA_message[i - 1].SB)
                                this.writeBits(objectOffset + 3, 1, 1, 1, IOA_message[i - 1].NT)
                                this.writeBits(objectOffset + 3, 1, 0, 1, IOA_message[i - 1].IV)
                                const Milliseconds_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].Milliseconds)
                                this.writeBytes(objectOffset + 4, UInt16ToBuffer(Milliseconds_buffer.readUInt16LE()))
                                this.writeBits(objectOffset + 6, 1, 2, 6, IOA_message[i - 1].Minutes)
                                this.writeBits(objectOffset + 6, 1, 1, 1, IOA_message[i - 1].GEN)
                                this.writeBits(objectOffset + 6, 1, 0, 1, IOA_message[i - 1].MIN_IV)
                                this.writeBits(objectOffset + 7, 1, 3, 5, IOA_message[i - 1].Hours)
                                this.writeBits(objectOffset + 7, 1, 0, 1, IOA_message[i - 1].SU)
                                this.writeBits(objectOffset + 8, 1, 3, 5, IOA_message[i - 1].Day)
                                this.writeBits(objectOffset + 8, 1, 0, 3, IOA_message[i - 1].DOW)
                                this.writeBits(objectOffset + 9, 1, 4, 4, IOA_message[i - 1].Month)
                                this.writeBits(objectOffset + 10, 1, 1, 7, IOA_message[i - 1].Year)
                            }
                                break
                            //带时标CP56time2a的双点信息 M_DP_TB_1 : DIQ + CP56Time2a
                            case 31: {
                                const IOA_message: {
                                    address: number,
                                    DPI: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBits(objectOffset + 3, 1, 6, 2, IOA_message[i - 1].DPI)
                                this.writeBits(objectOffset + 3, 1, 3, 1, IOA_message[i - 1].BL)
                                this.writeBits(objectOffset + 3, 1, 2, 1, IOA_message[i - 1].SB)
                                this.writeBits(objectOffset + 3, 1, 1, 1, IOA_message[i - 1].NT)
                                this.writeBits(objectOffset + 3, 1, 0, 1, IOA_message[i - 1].IV)
                                const Milliseconds_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].Milliseconds)
                                this.writeBytes(objectOffset + 4, UInt16ToBuffer(Milliseconds_buffer.readUInt16LE()))
                                this.writeBits(objectOffset + 6, 1, 2, 6, IOA_message[i - 1].Minutes)
                                this.writeBits(objectOffset + 6, 1, 1, 1, IOA_message[i - 1].GEN)
                                this.writeBits(objectOffset + 6, 1, 0, 1, IOA_message[i - 1].MIN_IV)
                                this.writeBits(objectOffset + 7, 1, 3, 5, IOA_message[i - 1].Hours)
                                this.writeBits(objectOffset + 7, 1, 0, 1, IOA_message[i - 1].SU)
                                this.writeBits(objectOffset + 8, 1, 3, 5, IOA_message[i - 1].Day)
                                this.writeBits(objectOffset + 8, 1, 0, 3, IOA_message[i - 1].DOW)
                                this.writeBits(objectOffset + 9, 1, 4, 4, IOA_message[i - 1].Month)
                                this.writeBits(objectOffset + 10, 1, 1, 7, IOA_message[i - 1].Year)
                            }
                                break
                            //带时标CP56time2a的步位置信息 M_ST_TB_1 : VTI + QDS + CP56Time2a
                            case 32: {
                                const IOA_message: {
                                    address: number,
                                    VTI: number,
                                    T: number,
                                    OV: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBits(objectOffset + 3, 1, 1, 7, IOA_message[i - 1].VTI & 0x7f)
                                this.writeBits(objectOffset + 3, 1, 0, 1, IOA_message[i - 1].T)
                                this.writeBits(objectOffset + 4, 1, 7, 1, IOA_message[i - 1].OV)
                                this.writeBits(objectOffset + 4, 1, 3, 1, IOA_message[i - 1].BL)
                                this.writeBits(objectOffset + 4, 1, 2, 1, IOA_message[i - 1].SB)
                                this.writeBits(objectOffset + 4, 1, 1, 1, IOA_message[i - 1].NT)
                                this.writeBits(objectOffset + 4, 1, 0, 1, IOA_message[i - 1].IV)
                                const Milliseconds_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].Milliseconds)
                                this.writeBytes(objectOffset + 5, UInt16ToBuffer(Milliseconds_buffer.readUInt16LE()))
                                this.writeBits(objectOffset + 7, 1, 2, 6, IOA_message[i - 1].Minutes)
                                this.writeBits(objectOffset + 7, 1, 1, 1, IOA_message[i - 1].GEN)
                                this.writeBits(objectOffset + 7, 1, 0, 1, IOA_message[i - 1].MIN_IV)
                                this.writeBits(objectOffset + 8, 1, 3, 5, IOA_message[i - 1].Hours)
                                this.writeBits(objectOffset + 8, 1, 0, 1, IOA_message[i - 1].SU)
                                this.writeBits(objectOffset + 9, 1, 3, 5, IOA_message[i - 1].Day)
                                this.writeBits(objectOffset + 9, 1, 0, 3, IOA_message[i - 1].DOW)
                                this.writeBits(objectOffset + 10, 1, 4, 4, IOA_message[i - 1].Month)
                                this.writeBits(objectOffset + 11, 1, 1, 7, IOA_message[i - 1].Year)
                            }
                                break
                            //带时标CP56time2a的32比特串 M_BO_TB_1 : BSI + QDS + CP56Time2a
                            case 33: {
                                const IOA_message: {
                                    address: number,
                                    BSI: number,
                                    OV: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBytes(objectOffset + 3, UInt32ToBuffer(UInt32ToBuffer(IOA_message[i - 1].BSI).readUInt32LE()))
                                this.writeBits(objectOffset + 7, 1, 7, 1, IOA_message[i - 1].OV)
                                this.writeBits(objectOffset + 7, 1, 3, 1, IOA_message[i - 1].BL)
                                this.writeBits(objectOffset + 7, 1, 2, 1, IOA_message[i - 1].SB)
                                this.writeBits(objectOffset + 7, 1, 1, 1, IOA_message[i - 1].NT)
                                this.writeBits(objectOffset + 7, 1, 0, 1, IOA_message[i - 1].IV)
                                const Milliseconds_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].Milliseconds)
                                this.writeBytes(objectOffset + 8, UInt16ToBuffer(Milliseconds_buffer.readUInt16LE()))
                                this.writeBits(objectOffset + 10, 1, 2, 6, IOA_message[i - 1].Minutes)
                                this.writeBits(objectOffset + 10, 1, 1, 1, IOA_message[i - 1].GEN)
                                this.writeBits(objectOffset + 10, 1, 0, 1, IOA_message[i - 1].MIN_IV)
                                this.writeBits(objectOffset + 11, 1, 3, 5, IOA_message[i - 1].Hours)
                                this.writeBits(objectOffset + 11, 1, 0, 1, IOA_message[i - 1].SU)
                                this.writeBits(objectOffset + 12, 1, 3, 5, IOA_message[i - 1].Day)
                                this.writeBits(objectOffset + 12, 1, 0, 3, IOA_message[i - 1].DOW)
                                this.writeBits(objectOffset + 13, 1, 4, 4, IOA_message[i - 1].Month)
                                this.writeBits(objectOffset + 14, 1, 1, 7, IOA_message[i - 1].Year)
                            }
                                break
                            //带时标CP56time2a的归一化测量值 M_ME_TD_1 = NVA + QDS +CP56Time2a
                            case 34: {
                                const IOA_message: {
                                    address: number,
                                    NVA: number,
                                    OV: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                const NVA_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].NVA)
                                this.writeBytes(objectOffset + 3, UInt16ToBuffer(NVA_buffer.readUInt16LE()))
                                this.writeBits(objectOffset + 5, 1, 7, 1, IOA_message[i - 1].OV)
                                this.writeBits(objectOffset + 5, 1, 3, 1, IOA_message[i - 1].BL)
                                this.writeBits(objectOffset + 5, 1, 2, 1, IOA_message[i - 1].SB)
                                this.writeBits(objectOffset + 5, 1, 1, 1, IOA_message[i - 1].NT)
                                this.writeBits(objectOffset + 5, 1, 0, 1, IOA_message[i - 1].IV)
                                const Milliseconds_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].Milliseconds)
                                this.writeBytes(objectOffset + 6, UInt16ToBuffer(Milliseconds_buffer.readUInt16LE()))
                                this.writeBits(objectOffset + 8, 1, 2, 6, IOA_message[i - 1].Minutes)
                                this.writeBits(objectOffset + 8, 1, 1, 1, IOA_message[i - 1].GEN)
                                this.writeBits(objectOffset + 8, 1, 0, 1, IOA_message[i - 1].MIN_IV)
                                this.writeBits(objectOffset + 9, 1, 3, 5, IOA_message[i - 1].Hours)
                                this.writeBits(objectOffset + 9, 1, 0, 1, IOA_message[i - 1].SU)
                                this.writeBits(objectOffset + 10, 1, 3, 5, IOA_message[i - 1].Day)
                                this.writeBits(objectOffset + 10, 1, 0, 3, IOA_message[i - 1].DOW)
                                this.writeBits(objectOffset + 11, 1, 4, 4, IOA_message[i - 1].Month)
                                this.writeBits(objectOffset + 12, 1, 1, 7, IOA_message[i - 1].Year)
                            }
                                break
                            //带时标CP56time2a的标量化测量值 M_ME_TE_1 = SVA + QDS +CP56Time2a
                            case 35: {
                                const IOA_message: {
                                    address: number,
                                    SVA: number,
                                    OV: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                const SVA_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].SVA)
                                this.writeBytes(objectOffset + 3, UInt16ToBuffer(SVA_buffer.readUInt16LE()))
                                this.writeBits(objectOffset + 5, 1, 7, 1, IOA_message[i - 1].OV)
                                this.writeBits(objectOffset + 5, 1, 3, 1, IOA_message[i - 1].BL)
                                this.writeBits(objectOffset + 5, 1, 2, 1, IOA_message[i - 1].SB)
                                this.writeBits(objectOffset + 5, 1, 1, 1, IOA_message[i - 1].NT)
                                this.writeBits(objectOffset + 5, 1, 0, 1, IOA_message[i - 1].IV)
                                const Milliseconds_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].Milliseconds)
                                this.writeBytes(objectOffset + 6, UInt16ToBuffer(Milliseconds_buffer.readUInt16LE()))
                                this.writeBits(objectOffset + 8, 1, 2, 6, IOA_message[i - 1].Minutes)
                                this.writeBits(objectOffset + 8, 1, 1, 1, IOA_message[i - 1].GEN)
                                this.writeBits(objectOffset + 8, 1, 0, 1, IOA_message[i - 1].MIN_IV)
                                this.writeBits(objectOffset + 9, 1, 3, 5, IOA_message[i - 1].Hours)
                                this.writeBits(objectOffset + 9, 1, 0, 1, IOA_message[i - 1].SU)
                                this.writeBits(objectOffset + 10, 1, 3, 5, IOA_message[i - 1].Day)
                                this.writeBits(objectOffset + 10, 1, 0, 3, IOA_message[i - 1].DOW)
                                this.writeBits(objectOffset + 11, 1, 4, 4, IOA_message[i - 1].Month)
                                this.writeBits(objectOffset + 12, 1, 1, 7, IOA_message[i - 1].Year)
                            }
                                break
                            //带时标CP56time2a的浮点型测量值 M_ME_TF_1 = IEEE STD 754 + QDS +CP56Time2a
                            case 36: {
                                const IOA_message: {
                                    address: number,
                                    IEEE_STD_754: number,
                                    OV: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBytes(objectOffset + 3, Float32ToBuffer(Float32ToBuffer(IOA_message[i - 1].IEEE_STD_754).readFloatLE()))
                                this.writeBits(objectOffset + 7, 1, 7, 1, IOA_message[i - 1].OV)
                                this.writeBits(objectOffset + 7, 1, 3, 1, IOA_message[i - 1].BL)
                                this.writeBits(objectOffset + 7, 1, 2, 1, IOA_message[i - 1].SB)
                                this.writeBits(objectOffset + 7, 1, 1, 1, IOA_message[i - 1].NT)
                                this.writeBits(objectOffset + 7, 1, 0, 1, IOA_message[i - 1].IV)
                                const Milliseconds_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].Milliseconds)
                                this.writeBytes(objectOffset + 8, UInt16ToBuffer(Milliseconds_buffer.readUInt16LE()))
                                this.writeBits(objectOffset + 10, 1, 2, 6, IOA_message[i - 1].Minutes)
                                this.writeBits(objectOffset + 10, 1, 1, 1, IOA_message[i - 1].GEN)
                                this.writeBits(objectOffset + 10, 1, 0, 1, IOA_message[i - 1].MIN_IV)
                                this.writeBits(objectOffset + 11, 1, 3, 5, IOA_message[i - 1].Hours)
                                this.writeBits(objectOffset + 11, 1, 0, 1, IOA_message[i - 1].SU)
                                this.writeBits(objectOffset + 12, 1, 3, 5, IOA_message[i - 1].Day)
                                this.writeBits(objectOffset + 12, 1, 0, 3, IOA_message[i - 1].DOW)
                                this.writeBits(objectOffset + 13, 1, 4, 4, IOA_message[i - 1].Month)
                                this.writeBits(objectOffset + 14, 1, 1, 7, IOA_message[i - 1].Year)
                            }
                                break
                            //带时标CP56time2a的累计值 M_IT_TB_1 = BCR + CP56Time2a
                            case 37: {
                                const IOA_message: {
                                    address: number,
                                    BCR: number,
                                    SQ: number,
                                    CY: number,
                                    CA: number,
                                    IV: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBytes(objectOffset + 3, Int32ToBuffer(Int32ToBuffer(IOA_message[i - 1].BCR).readInt32LE()))
                                this.writeBits(objectOffset + 7, 1, 3, 5, IOA_message[i - 1].SQ)
                                this.writeBits(objectOffset + 7, 1, 2, 1, IOA_message[i - 1].CY)
                                this.writeBits(objectOffset + 7, 1, 1, 1, IOA_message[i - 1].CA)
                                this.writeBits(objectOffset + 7, 1, 0, 1, IOA_message[i - 1].IV)
                                const Milliseconds_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].Milliseconds)
                                this.writeBytes(objectOffset + 8, UInt16ToBuffer(Milliseconds_buffer.readUInt16LE()))
                                this.writeBits(objectOffset + 10, 1, 2, 6, IOA_message[i - 1].Minutes)
                                this.writeBits(objectOffset + 10, 1, 1, 1, IOA_message[i - 1].GEN)
                                this.writeBits(objectOffset + 10, 1, 0, 1, IOA_message[i - 1].MIN_IV)
                                this.writeBits(objectOffset + 11, 1, 3, 5, IOA_message[i - 1].Hours)
                                this.writeBits(objectOffset + 11, 1, 0, 1, IOA_message[i - 1].SU)
                                this.writeBits(objectOffset + 12, 1, 3, 5, IOA_message[i - 1].Day)
                                this.writeBits(objectOffset + 12, 1, 0, 3, IOA_message[i - 1].DOW)
                                this.writeBits(objectOffset + 13, 1, 4, 4, IOA_message[i - 1].Month)
                                this.writeBits(objectOffset + 14, 1, 1, 7, IOA_message[i - 1].Year)
                            }
                                break
                            //带时标CP56time2a的继电器保护装置事件 M_EP_TD_1 = QDP + CP16Time2a +CP56Time2a
                            case 38: {
                                const IOA_message: {
                                    address: number,
                                    ES: number,
                                    EI: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                    Milliseconds_16: number,
                                    Milliseconds_56: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBits(objectOffset + 3, 1, 6, 2, IOA_message[i - 1].ES)
                                this.writeBits(objectOffset + 3, 1, 4, 1, IOA_message[i - 1].EI)
                                this.writeBits(objectOffset + 3, 1, 3, 1, IOA_message[i - 1].BL)
                                this.writeBits(objectOffset + 3, 1, 2, 1, IOA_message[i - 1].SB)
                                this.writeBits(objectOffset + 3, 1, 1, 1, IOA_message[i - 1].NT)
                                this.writeBits(objectOffset + 3, 1, 0, 1, IOA_message[i - 1].IV)
                                const Milliseconds_16_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].Milliseconds_16)
                                this.writeBytes(objectOffset + 4, UInt16ToBuffer(Milliseconds_16_buffer.readUInt16LE()))
                                const Milliseconds_56_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].Milliseconds_56)
                                this.writeBytes(objectOffset + 6, UInt16ToBuffer(Milliseconds_56_buffer.readUInt16LE()))
                                this.writeBits(objectOffset + 8, 1, 2, 6, IOA_message[i - 1].Minutes)
                                this.writeBits(objectOffset + 8, 1, 1, 1, IOA_message[i - 1].GEN)
                                this.writeBits(objectOffset + 8, 1, 0, 1, IOA_message[i - 1].MIN_IV)
                                this.writeBits(objectOffset + 9, 1, 3, 5, IOA_message[i - 1].Hours)
                                this.writeBits(objectOffset + 9, 1, 0, 1, IOA_message[i - 1].SU)
                                this.writeBits(objectOffset + 10, 1, 3, 5, IOA_message[i - 1].Day)
                                this.writeBits(objectOffset + 10, 1, 0, 3, IOA_message[i - 1].DOW)
                                this.writeBits(objectOffset + 11, 1, 4, 4, IOA_message[i - 1].Month)
                                this.writeBits(objectOffset + 12, 1, 1, 7, IOA_message[i - 1].Year)
                            }
                                break
                            ////带时标CP56time2a的继电器保护装置成组启动事件 M_EP_TE_1 = SPE + QDP + CP16Time2a +CP56Time2a
                            case 39: {
                                const IOA_message: {
                                    address: number,
                                    GS: number,
                                    SL1: number,
                                    SL2: number,
                                    SL3: number,
                                    SIE: number,
                                    SIF: number,
                                    EI: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                    Milliseconds_16: number,
                                    Milliseconds_56: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBits(objectOffset + 3, 1, 7, 1, IOA_message[i - 1].GS)
                                this.writeBits(objectOffset + 3, 1, 6, 1, IOA_message[i - 1].SL1)
                                this.writeBits(objectOffset + 3, 1, 5, 1, IOA_message[i - 1].SL2)
                                this.writeBits(objectOffset + 3, 1, 4, 1, IOA_message[i - 1].SL3)
                                this.writeBits(objectOffset + 3, 1, 3, 1, IOA_message[i - 1].SIE)
                                this.writeBits(objectOffset + 3, 1, 2, 1, IOA_message[i - 1].SIF)
                                this.writeBits(objectOffset + 4, 1, 4, 1, IOA_message[i - 1].EI)
                                this.writeBits(objectOffset + 4, 1, 3, 1, IOA_message[i - 1].BL)
                                this.writeBits(objectOffset + 4, 1, 2, 1, IOA_message[i - 1].SB)
                                this.writeBits(objectOffset + 4, 1, 1, 1, IOA_message[i - 1].NT)
                                this.writeBits(objectOffset + 4, 1, 0, 1, IOA_message[i - 1].IV)
                                const Milliseconds_16_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].Milliseconds_16)
                                this.writeBytes(objectOffset + 5, UInt16ToBuffer(Milliseconds_16_buffer.readUInt16LE()))
                                const Milliseconds_56_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].Milliseconds_56)
                                this.writeBytes(objectOffset + 7, UInt16ToBuffer(Milliseconds_56_buffer.readUInt16LE()))
                                this.writeBits(objectOffset + 9, 1, 2, 6, IOA_message[i - 1].Minutes)
                                this.writeBits(objectOffset + 9, 1, 1, 1, IOA_message[i - 1].GEN)
                                this.writeBits(objectOffset + 9, 1, 0, 1, IOA_message[i - 1].MIN_IV)
                                this.writeBits(objectOffset + 10, 1, 3, 5, IOA_message[i - 1].Hours)
                                this.writeBits(objectOffset + 10, 1, 0, 1, IOA_message[i - 1].SU)
                                this.writeBits(objectOffset + 11, 1, 3, 5, IOA_message[i - 1].Day)
                                this.writeBits(objectOffset + 11, 1, 0, 3, IOA_message[i - 1].DOW)
                                this.writeBits(objectOffset + 12, 1, 4, 4, IOA_message[i - 1].Month)
                                this.writeBits(objectOffset + 13, 1, 1, 7, IOA_message[i - 1].Year)
                            }
                                break
                            //带时标CP56time2a的继电器保护装置成组输出电路信息 M_EP_TF_1 = OCI + QDP + CP16Time2a + CP56Time2a
                            case 40: {
                                const IOA_message: {
                                    address: number,
                                    GC: number,
                                    CL1: number,
                                    CL2: number,
                                    CL3: number,
                                    EI: number,
                                    BL: number,
                                    SB: number,
                                    NT: number,
                                    IV: number,
                                    Milliseconds_16: number,
                                    Milliseconds_56: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBits(objectOffset + 3, 1, 7, 1, IOA_message[i - 1].GC)
                                this.writeBits(objectOffset + 3, 1, 6, 1, IOA_message[i - 1].CL1)
                                this.writeBits(objectOffset + 3, 1, 5, 1, IOA_message[i - 1].CL2)
                                this.writeBits(objectOffset + 3, 1, 4, 1, IOA_message[i - 1].CL3)
                                this.writeBits(objectOffset + 4, 1, 4, 1, IOA_message[i - 1].EI)
                                this.writeBits(objectOffset + 4, 1, 3, 1, IOA_message[i - 1].BL)
                                this.writeBits(objectOffset + 4, 1, 2, 1, IOA_message[i - 1].SB)
                                this.writeBits(objectOffset + 4, 1, 1, 1, IOA_message[i - 1].NT)
                                this.writeBits(objectOffset + 4, 1, 0, 1, IOA_message[i - 1].IV)
                                const Milliseconds_16_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].Milliseconds_16)
                                this.writeBytes(objectOffset + 5, UInt16ToBuffer(Milliseconds_16_buffer.readUInt16LE()))
                                const Milliseconds_56_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].Milliseconds_56)
                                this.writeBytes(objectOffset + 7, UInt16ToBuffer(Milliseconds_56_buffer.readUInt16LE()))
                                this.writeBits(objectOffset + 9, 1, 2, 6, IOA_message[i - 1].Minutes)
                                this.writeBits(objectOffset + 9, 1, 1, 1, IOA_message[i - 1].GEN)
                                this.writeBits(objectOffset + 9, 1, 0, 1, IOA_message[i - 1].MIN_IV)
                                this.writeBits(objectOffset + 10, 1, 3, 5, IOA_message[i - 1].Hours)
                                this.writeBits(objectOffset + 10, 1, 0, 1, IOA_message[i - 1].SU)
                                this.writeBits(objectOffset + 11, 1, 3, 5, IOA_message[i - 1].Day)
                                this.writeBits(objectOffset + 11, 1, 0, 3, IOA_message[i - 1].DOW)
                                this.writeBits(objectOffset + 12, 1, 4, 4, IOA_message[i - 1].Month)
                                this.writeBits(objectOffset + 13, 1, 1, 7, IOA_message[i - 1].Year)
                            }
                                break
                            //单命令 C_SC_NA_1 = SCO
                            case 45: {
                                const IOA_message: {
                                    address: number,
                                    SCS: number,
                                    QU: number,
                                    S_OR_E: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBits(objectOffset + 3, 1, 7, 1, IOA_message[i - 1].SCS)
                                this.writeBits(objectOffset + 3, 1, 1, 5, IOA_message[i - 1].QU)
                                this.writeBits(objectOffset + 3, 1, 0, 1, IOA_message[i - 1].S_OR_E)
                            }
                                break
                            //双命令 C_DC_NA_1 = DCO
                            case 46: {
                                const IOA_message: {
                                    address: number,
                                    DCS: number,
                                    QU?: number,
                                    S_OR_E: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBits(objectOffset + 3, 1, 6, 2, IOA_message[i - 1].DCS)
                                this.writeBits(objectOffset + 3, 1, 1, 5, IOA_message[i - 1].QU ?? 0)
                                this.writeBits(objectOffset + 3, 1, 0, 1, IOA_message[i - 1].S_OR_E)
                            }
                                break
                            //步调节命令 C_RC_NA_1 = RCO
                            case 47: {
                                const IOA_message: {
                                    address: number,
                                    RCS: number,
                                    QU?: number,
                                    S_OR_E: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBits(objectOffset + 3, 1, 6, 2, IOA_message[i - 1].RCS)
                                this.writeBits(objectOffset + 3, 1, 1, 5, IOA_message[i - 1].QU ?? 0)
                                this.writeBits(objectOffset + 3, 1, 0, 1, IOA_message[i - 1].S_OR_E)
                            }
                                break
                            //设点命令，归一化值 C_SE_NA_1 = NVA + QOS
                            case 48: {
                                const IOA_message: {
                                    address: number,
                                    NVA: number,
                                    QL: number,
                                    S_OR_E: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                const NVA_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].NVA)
                                this.writeBytes(objectOffset + 3, UInt16ToBuffer(NVA_buffer.readUInt16LE()))
                                this.writeBits(objectOffset + 5, 1, 1, 7, IOA_message[i - 1].QL)
                                this.writeBits(objectOffset + 5, 1, 0, 1, IOA_message[i - 1].S_OR_E)
                            }
                                break
                            //设点命令，标量值 C_SE_NB_1 = SVA + QOS
                            case 49: {
                                const IOA_message: {
                                    address: number,
                                    SVA: number,
                                    QL: number,
                                    S_OR_E: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                const SVA_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].SVA)
                                this.writeBytes(objectOffset + 3, UInt16ToBuffer(SVA_buffer.readUInt16LE()))
                                this.writeBits(objectOffset + 5, 1, 1, 7, IOA_message[i - 1].QL)
                                this.writeBits(objectOffset + 5, 1, 0, 1, IOA_message[i - 1].S_OR_E)
                            }
                                break
                            //设点命令，短浮点值 C_SE_NC_1 = IEEE STD 754 + QOS
                            case 50: {
                                const IOA_message: {
                                    address: number,
                                    IEEE_STD_754: number,
                                    QL: number,
                                    S_OR_E: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBytes(objectOffset + 3, Float32ToBuffer(Float32ToBuffer(IOA_message[i - 1].IEEE_STD_754).readFloatLE()))
                                this.writeBits(objectOffset + 7, 1, 1, 7, IOA_message[i - 1].QL)
                                this.writeBits(objectOffset + 7, 1, 0, 1, IOA_message[i - 1].S_OR_E)
                            }
                                break
                            //32比特串 C_BO_NA_1 = BSI
                            case 51: {
                                const IOA_message: {
                                    address: number,
                                    BSI: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBytes(objectOffset + 3, UInt32ToBuffer(UInt32ToBuffer(IOA_message[i - 1].BSI).readUInt32LE()))
                            }
                                break
                            //带时标CP56time2a的单命令 C_SC_TA_1 = SCO + CP56Time2a
                            case 58: {
                                const IOA_message: {
                                    address: number,
                                    SCS: number,
                                    QU: number,
                                    S_OR_E: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBits(objectOffset + 3, 1, 7, 1, IOA_message[i - 1].SCS)
                                this.writeBits(objectOffset + 3, 1, 1, 5, IOA_message[i - 1].QU)
                                this.writeBits(objectOffset + 3, 1, 0, 1, IOA_message[i - 1].S_OR_E)
                                const Milliseconds_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].Milliseconds)
                                this.writeBytes(objectOffset + 4, UInt16ToBuffer(Milliseconds_buffer.readUInt16LE()))
                                this.writeBits(objectOffset + 6, 1, 2, 6, IOA_message[i - 1].Minutes)
                                this.writeBits(objectOffset + 6, 1, 1, 1, IOA_message[i - 1].GEN)
                                this.writeBits(objectOffset + 6, 1, 0, 1, IOA_message[i - 1].MIN_IV)
                                this.writeBits(objectOffset + 7, 1, 3, 5, IOA_message[i - 1].Hours)
                                this.writeBits(objectOffset + 7, 1, 0, 1, IOA_message[i - 1].SU)
                                this.writeBits(objectOffset + 8, 1, 3, 5, IOA_message[i - 1].Day)
                                this.writeBits(objectOffset + 8, 1, 0, 3, IOA_message[i - 1].DOW)
                                this.writeBits(objectOffset + 9, 1, 4, 4, IOA_message[i - 1].Month)
                                this.writeBits(objectOffset + 10, 1, 1, 7, IOA_message[i - 1].Year)
                            }
                                break
                            //带时标CP56time2a的双命令 C_DC_TA_1 = DCO + CP56Time2a
                            case 59: {
                                const IOA_message: {
                                    address: number,
                                    DCS: number,
                                    QU?: number,
                                    S_OR_E: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBits(objectOffset + 3, 1, 6, 2, IOA_message[i - 1].DCS)
                                this.writeBits(objectOffset + 3, 1, 1, 5, IOA_message[i - 1].QU ?? 0)
                                this.writeBits(objectOffset + 3, 1, 0, 1, IOA_message[i - 1].S_OR_E)
                                const Milliseconds_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].Milliseconds)
                                this.writeBytes(objectOffset + 4, UInt16ToBuffer(Milliseconds_buffer.readUInt16LE()))
                                this.writeBits(objectOffset + 6, 1, 2, 6, IOA_message[i - 1].Minutes)
                                this.writeBits(objectOffset + 6, 1, 1, 1, IOA_message[i - 1].GEN)
                                this.writeBits(objectOffset + 6, 1, 0, 1, IOA_message[i - 1].MIN_IV)
                                this.writeBits(objectOffset + 7, 1, 3, 5, IOA_message[i - 1].Hours)
                                this.writeBits(objectOffset + 7, 1, 0, 1, IOA_message[i - 1].SU)
                                this.writeBits(objectOffset + 8, 1, 3, 5, IOA_message[i - 1].Day)
                                this.writeBits(objectOffset + 8, 1, 0, 3, IOA_message[i - 1].DOW)
                                this.writeBits(objectOffset + 9, 1, 4, 4, IOA_message[i - 1].Month)
                                this.writeBits(objectOffset + 10, 1, 1, 7, IOA_message[i - 1].Year)
                            }
                                break
                            //带时标CP56time2a的步调节命令 C_RC_TA_1 = RCO + CP56Time2a
                            case 60: {
                                const IOA_message: {
                                    address: number,
                                    RCS: number,
                                    QU?: number,
                                    S_OR_E: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBits(objectOffset + 3, 1, 6, 2, IOA_message[i - 1].RCS)
                                this.writeBits(objectOffset + 3, 1, 1, 5, IOA_message[i - 1].QU ?? 0)
                                this.writeBits(objectOffset + 3, 1, 0, 1, IOA_message[i - 1].S_OR_E)
                                const Milliseconds_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].Milliseconds)
                                this.writeBytes(objectOffset + 4, UInt16ToBuffer(Milliseconds_buffer.readUInt16LE()))
                                this.writeBits(objectOffset + 6, 1, 2, 6, IOA_message[i - 1].Minutes)
                                this.writeBits(objectOffset + 6, 1, 1, 1, IOA_message[i - 1].GEN)
                                this.writeBits(objectOffset + 6, 1, 0, 1, IOA_message[i - 1].MIN_IV)
                                this.writeBits(objectOffset + 7, 1, 3, 5, IOA_message[i - 1].Hours)
                                this.writeBits(objectOffset + 7, 1, 0, 1, IOA_message[i - 1].SU)
                                this.writeBits(objectOffset + 8, 1, 3, 5, IOA_message[i - 1].Day)
                                this.writeBits(objectOffset + 8, 1, 0, 3, IOA_message[i - 1].DOW)
                                this.writeBits(objectOffset + 9, 1, 4, 4, IOA_message[i - 1].Month)
                                this.writeBits(objectOffset + 10, 1, 1, 7, IOA_message[i - 1].Year)
                            }
                                break
                            //带时标CP56time2a的设点命令，归一化值 C_SE_TA_1 = NVA + QOS + CP56Time2a
                            case 61: {
                                const IOA_message: {
                                    address: number,
                                    NVA: number,
                                    QL: number,
                                    S_OR_E: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                const NVA_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].NVA)
                                this.writeBytes(objectOffset + 3, UInt16ToBuffer(NVA_buffer.readUInt16LE()))
                                this.writeBits(objectOffset + 5, 1, 1, 7, IOA_message[i - 1].QL)
                                this.writeBits(objectOffset + 5, 1, 0, 1, IOA_message[i - 1].S_OR_E)
                                const Milliseconds_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].Milliseconds)
                                this.writeBytes(objectOffset + 6, UInt16ToBuffer(Milliseconds_buffer.readUInt16LE()))
                                this.writeBits(objectOffset + 8, 1, 2, 6, IOA_message[i - 1].Minutes)
                                this.writeBits(objectOffset + 8, 1, 1, 1, IOA_message[i - 1].GEN)
                                this.writeBits(objectOffset + 8, 1, 0, 1, IOA_message[i - 1].MIN_IV)
                                this.writeBits(objectOffset + 9, 1, 3, 5, IOA_message[i - 1].Hours)
                                this.writeBits(objectOffset + 9, 1, 0, 1, IOA_message[i - 1].SU)
                                this.writeBits(objectOffset + 10, 1, 3, 5, IOA_message[i - 1].Day)
                                this.writeBits(objectOffset + 10, 1, 0, 3, IOA_message[i - 1].DOW)
                                this.writeBits(objectOffset + 11, 1, 4, 4, IOA_message[i - 1].Month)
                                this.writeBits(objectOffset + 12, 1, 1, 7, IOA_message[i - 1].Year)
                            }
                                break
                            //带时标CP56time2a的设点命令，标量值 C_SE_TB_1 = SVA + QOS + CP56Time2a
                            case 62: {
                                const IOA_message: {
                                    address: number,
                                    SVA: number,
                                    QL: number,
                                    S_OR_E: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                const SVA_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].SVA)
                                this.writeBytes(objectOffset + 3, UInt16ToBuffer(SVA_buffer.readUInt16LE()))
                                this.writeBits(objectOffset + 5, 1, 1, 7, IOA_message[i - 1].QL)
                                this.writeBits(objectOffset + 5, 1, 0, 1, IOA_message[i - 1].S_OR_E)
                                const Milliseconds_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].Milliseconds)
                                this.writeBytes(objectOffset + 6, UInt16ToBuffer(Milliseconds_buffer.readUInt16LE()))
                                this.writeBits(objectOffset + 8, 1, 2, 6, IOA_message[i - 1].Minutes)
                                this.writeBits(objectOffset + 8, 1, 1, 1, IOA_message[i - 1].GEN)
                                this.writeBits(objectOffset + 8, 1, 0, 1, IOA_message[i - 1].MIN_IV)
                                this.writeBits(objectOffset + 9, 1, 3, 5, IOA_message[i - 1].Hours)
                                this.writeBits(objectOffset + 9, 1, 0, 1, IOA_message[i - 1].SU)
                                this.writeBits(objectOffset + 10, 1, 3, 5, IOA_message[i - 1].Day)
                                this.writeBits(objectOffset + 10, 1, 0, 3, IOA_message[i - 1].DOW)
                                this.writeBits(objectOffset + 11, 1, 4, 4, IOA_message[i - 1].Month)
                                this.writeBits(objectOffset + 12, 1, 1, 7, IOA_message[i - 1].Year)
                            }
                                break
                            //带时标CP56time2a的设点命令，短浮点值 C_SE_TC_1 = IEEE STD 754 + QOS + CP56Time2a
                            case 63: {
                                const IOA_message: {
                                    address: number,
                                    IEEE_STD_754: number,
                                    QL: number,
                                    S_OR_E: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBytes(objectOffset + 3, Float32ToBuffer(Float32ToBuffer(IOA_message[i - 1].IEEE_STD_754).readFloatLE()))
                                this.writeBits(objectOffset + 7, 1, 1, 7, IOA_message[i - 1].QL)
                                this.writeBits(objectOffset + 7, 1, 0, 1, IOA_message[i - 1].S_OR_E)
                                const Milliseconds_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].Milliseconds)
                                this.writeBytes(objectOffset + 8, UInt16ToBuffer(Milliseconds_buffer.readUInt16LE()))
                                this.writeBits(objectOffset + 10, 1, 2, 6, IOA_message[i - 1].Minutes)
                                this.writeBits(objectOffset + 10, 1, 1, 1, IOA_message[i - 1].GEN)
                                this.writeBits(objectOffset + 10, 1, 0, 1, IOA_message[i - 1].MIN_IV)
                                this.writeBits(objectOffset + 11, 1, 3, 5, IOA_message[i - 1].Hours)
                                this.writeBits(objectOffset + 11, 1, 0, 1, IOA_message[i - 1].SU)
                                this.writeBits(objectOffset + 12, 1, 3, 5, IOA_message[i - 1].Day)
                                this.writeBits(objectOffset + 12, 1, 0, 3, IOA_message[i - 1].DOW)
                                this.writeBits(objectOffset + 13, 1, 4, 4, IOA_message[i - 1].Month)
                                this.writeBits(objectOffset + 14, 1, 1, 7, IOA_message[i - 1].Year)
                            }
                                break
                            //带时标CP56time2a的32比特串 C_BO_TA_1 = BSI + CP56Time2a
                            case 64: {
                                const IOA_message: {
                                    address: number,
                                    BSI: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBytes(objectOffset + 3, UInt32ToBuffer(UInt32ToBuffer(IOA_message[i - 1].BSI).readUInt32LE()))
                                const Milliseconds_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].Milliseconds)
                                this.writeBytes(objectOffset + 7, UInt16ToBuffer(Milliseconds_buffer.readUInt16LE()))
                                this.writeBits(objectOffset + 9, 1, 2, 6, IOA_message[i - 1].Minutes)
                                this.writeBits(objectOffset + 9, 1, 1, 1, IOA_message[i - 1].GEN)
                                this.writeBits(objectOffset + 9, 1, 0, 1, IOA_message[i - 1].MIN_IV)
                                this.writeBits(objectOffset + 10, 1, 3, 5, IOA_message[i - 1].Hours)
                                this.writeBits(objectOffset + 10, 1, 0, 1, IOA_message[i - 1].SU)
                                this.writeBits(objectOffset + 11, 1, 3, 5, IOA_message[i - 1].Day)
                                this.writeBits(objectOffset + 11, 1, 0, 3, IOA_message[i - 1].DOW)
                                this.writeBits(objectOffset + 12, 1, 4, 4, IOA_message[i - 1].Month)
                                this.writeBits(objectOffset + 13, 1, 1, 7, IOA_message[i - 1].Year)
                            }
                                break
                            //初始化结束 M_EI_NA_1 = COI
                            case 70: {
                                const IOA_message: {
                                    address: number,
                                    COI_R: number,
                                    COI_I: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBits(objectOffset + 3, 1, 1, 7, IOA_message[i - 1].COI_R)
                                this.writeBits(objectOffset + 3, 1, 0, 1, IOA_message[i - 1].COI_I)
                            }
                                break
                            //总召唤命令 C_IC_NA_1 = QOI
                            case 100: {
                                const IOA_message: {
                                    address: number,
                                    QOI: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBytes(objectOffset + 3, UInt8ToBuffer(IOA_message[i - 1].QOI))
                            }
                                break
                            //电能脉冲召唤命令 C_CI_NA_1 = QCC
                            case 101: {
                                const IOA_message: {
                                    address: number,
                                    RQT: number,
                                    FRZ: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBits(objectOffset + 3, 1, 2, 6, IOA_message[i - 1].RQT)
                                this.writeBits(objectOffset + 3, 1, 0, 2, IOA_message[i - 1].FRZ)
                            }
                                break
                            //读命令 C_RD_NA_1 = NULL: the address alone, no information element
                            case 102: {
                                const IOA_message: {
                                    address: number,
                                    READ?: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                if (IOA_message[i - 1].READ !== undefined) {
                                    this.recordError(`${this.instance.IOA.getPath()}[${i - 1}].READ`, 'A read command (C_RD_NA_1) carries no information element after the address: READ is not written', 'warning')
                                }
                            }
                                break
                            //时钟同步命令 C_CS_NA_1 = CP56Time2a
                            case 103: {
                                const IOA_message: {
                                    address: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                const Milliseconds_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].Milliseconds)
                                this.writeBytes(objectOffset + 3, UInt16ToBuffer(Milliseconds_buffer.readUInt16LE()))
                                this.writeBits(objectOffset + 5, 1, 2, 6, IOA_message[i - 1].Minutes)
                                this.writeBits(objectOffset + 5, 1, 1, 1, IOA_message[i - 1].GEN)
                                this.writeBits(objectOffset + 5, 1, 0, 1, IOA_message[i - 1].MIN_IV)
                                this.writeBits(objectOffset + 6, 1, 3, 5, IOA_message[i - 1].Hours)
                                this.writeBits(objectOffset + 6, 1, 0, 1, IOA_message[i - 1].SU)
                                this.writeBits(objectOffset + 7, 1, 3, 5, IOA_message[i - 1].Day)
                                this.writeBits(objectOffset + 7, 1, 0, 3, IOA_message[i - 1].DOW)
                                this.writeBits(objectOffset + 8, 1, 4, 4, IOA_message[i - 1].Month)
                                this.writeBits(objectOffset + 9, 1, 1, 7, IOA_message[i - 1].Year)
                            }
                                break
                            //(IEC101)Test Command C_TS_NA_1 = FBP
                            case 104: {
                                const IOA_message: {
                                    address: number,
                                    FBP: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBytes(objectOffset + 3, UInt16ToBuffer(IOA_message[i - 1].FBP))
                            }
                                break
                            //复位进程命令 C_RP_NA_1 = QRP
                            case 105: {
                                const IOA_message: {
                                    address: number,
                                    QRP: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBytes(objectOffset + 3, UInt8ToBuffer(IOA_message[i - 1].QRP))
                            }
                                break
                            //带时标CP56time2a的测试命令 C_TS_TA_1 = TSC + CP56time2a
                            case 107: {
                                const IOA_message: {
                                    address: number,
                                    TSC: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                const TSC_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].TSC)
                                this.writeBytes(objectOffset + 3, UInt16ToBuffer(TSC_buffer.readUInt16LE()))
                                const Milliseconds_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].Milliseconds)
                                this.writeBytes(objectOffset + 5, UInt16ToBuffer(Milliseconds_buffer.readUInt16LE()))
                                this.writeBits(objectOffset + 7, 1, 2, 6, IOA_message[i - 1].Minutes)
                                this.writeBits(objectOffset + 7, 1, 1, 1, IOA_message[i - 1].GEN)
                                this.writeBits(objectOffset + 7, 1, 0, 1, IOA_message[i - 1].MIN_IV)
                                this.writeBits(objectOffset + 8, 1, 3, 5, IOA_message[i - 1].Hours)
                                this.writeBits(objectOffset + 8, 1, 0, 1, IOA_message[i - 1].SU)
                                this.writeBits(objectOffset + 9, 1, 3, 5, IOA_message[i - 1].Day)
                                this.writeBits(objectOffset + 9, 1, 0, 3, IOA_message[i - 1].DOW)
                                this.writeBits(objectOffset + 10, 1, 4, 4, IOA_message[i - 1].Month)
                                this.writeBits(objectOffset + 11, 1, 1, 7, IOA_message[i - 1].Year)
                            }
                                break
                            //归一化测量值 P_ME_NA_1 = NVA + QPM
                            case 110: {
                                const IOA_message: {
                                    address: number,
                                    NVA: number,
                                    KPA: number,
                                    POP: number,
                                    LPC: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                const NVA_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].NVA)
                                this.writeBytes(objectOffset + 3, UInt16ToBuffer(NVA_buffer.readUInt16LE()))
                                this.writeBits(objectOffset + 5, 1, 2, 6, IOA_message[i - 1].KPA)
                                this.writeBits(objectOffset + 5, 1, 1, 1, IOA_message[i - 1].POP)
                                this.writeBits(objectOffset + 5, 1, 0, 1, IOA_message[i - 1].LPC)
                            }
                                break
                            //标量化测量值 P_ME_NB_1 = SVA + QPM
                            case 111: {
                                const IOA_message: {
                                    address: number,
                                    SVA: number,
                                    KPA: number,
                                    POP: number,
                                    LPC: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                const SVA_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].SVA)
                                this.writeBytes(objectOffset + 3, UInt16ToBuffer(SVA_buffer.readUInt16LE()))
                                this.writeBits(objectOffset + 5, 1, 2, 6, IOA_message[i - 1].KPA)
                                this.writeBits(objectOffset + 5, 1, 1, 1, IOA_message[i - 1].POP)
                                this.writeBits(objectOffset + 5, 1, 0, 1, IOA_message[i - 1].LPC)
                            }
                                break
                            //浮点测量值 P_ME_NC_1 = IEEE STD 754 + QPM
                            case 112: {
                                const IOA_message: {
                                    address: number,
                                    IEEE_STD_754: number,
                                    KPA: number,
                                    POP: number,
                                    LPC: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBytes(objectOffset + 3, Float32ToBuffer(Float32ToBuffer(IOA_message[i - 1].IEEE_STD_754).readFloatLE()))
                                this.writeBits(objectOffset + 7, 1, 2, 6, IOA_message[i - 1].KPA)
                                this.writeBits(objectOffset + 7, 1, 1, 1, IOA_message[i - 1].POP)
                                this.writeBits(objectOffset + 7, 1, 0, 1, IOA_message[i - 1].LPC)
                            }
                                break
                            //参数激活 P_AC_NA_1 = QPA
                            case 113: {
                                const IOA_message: {
                                    address: number,
                                    QPA: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBytes(objectOffset + 3, UInt8ToBuffer(IOA_message[i - 1].QPA))
                            }
                                break
                            //文件已准备好 F_FR_NA_1 = NOF + LOF + FRQ
                            case 120: {
                                const IOA_message: {
                                    address: number,
                                    NOF: number,
                                    LOF: number,
                                    FRQ: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBytes(objectOffset + 3, UInt16ToBuffer(UInt16ToBuffer(IOA_message[i - 1].NOF).readUInt16LE()))
                                const LOF: Buffer = Buffer.alloc(3)
                                LOF.writeUIntLE(IOA_message[i - 1].LOF, 0, 3)
                                this.writeBytes(objectOffset + 5, LOF)
                                this.writeBytes(objectOffset + 8, UInt8ToBuffer(IOA_message[i - 1].FRQ))
                            }
                                break
                            //节点已准备好 F_SR_NA_1 = NOF + NOS + LOF + SRQ
                            case 121: {
                                const IOA_message: {
                                    address: number,
                                    NOF: number,
                                    NOS: number,
                                    LOF: number,
                                    SRQ: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBytes(objectOffset + 3, UInt16ToBuffer(UInt16ToBuffer(IOA_message[i - 1].NOF).readUInt16LE()))
                                this.writeBytes(objectOffset + 5, UInt8ToBuffer(IOA_message[i - 1].NOS))
                                const LOF: Buffer = Buffer.alloc(3)
                                LOF.writeUIntLE(IOA_message[i - 1].LOF, 0, 3)
                                this.writeBytes(objectOffset + 6, LOF)
                                this.writeBytes(objectOffset + 9, UInt8ToBuffer(IOA_message[i - 1].SRQ))
                            }
                                break
                            //召唤目录，选择文件，召唤文件，选择节 F_SC_NA_1 = NOF + NOS + SCQ
                            case 122: {
                                const IOA_message: {
                                    address: number,
                                    NOF: number,
                                    NOS: number,
                                    SCQ: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBytes(objectOffset + 3, UInt16ToBuffer(UInt16ToBuffer(IOA_message[i - 1].NOF).readUInt16LE()))
                                this.writeBytes(objectOffset + 5, UInt8ToBuffer(IOA_message[i - 1].NOS))
                                this.writeBytes(objectOffset + 6, UInt8ToBuffer(IOA_message[i - 1].SCQ))
                            }
                                break
                            //最后的节，最后的段 F_LS_NA_1 = NOF + NOS + LSQ + CHS
                            case 123: {
                                const IOA_message: {
                                    address: number,
                                    NOF: number,
                                    NOS: number,
                                    LSQ: number,
                                    CHS: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBytes(objectOffset + 3, UInt16ToBuffer(UInt16ToBuffer(IOA_message[i - 1].NOF).readUInt16LE()))
                                this.writeBytes(objectOffset + 5, UInt8ToBuffer(IOA_message[i - 1].NOS))
                                this.writeBytes(objectOffset + 6, UInt8ToBuffer(IOA_message[i - 1].LSQ))
                                this.writeBytes(objectOffset + 7, UInt8ToBuffer(IOA_message[i - 1].CHS))
                            }
                                break
                            //确认文件，确认节 F_FA_NA_1 = NOF + NOS + AFQ
                            case 124: {
                                const IOA_message: {
                                    address: number,
                                    NOF: number,
                                    NOS: number,
                                    AFQ: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBytes(objectOffset + 3, UInt16ToBuffer(UInt16ToBuffer(IOA_message[i - 1].NOF).readUInt16LE()))
                                this.writeBytes(objectOffset + 5, UInt8ToBuffer(IOA_message[i - 1].NOS))
                                this.writeBytes(objectOffset + 6, UInt8ToBuffer(IOA_message[i - 1].AFQ))
                            }
                                break
                            //段 F_SG_NA_1 = NOF + NOS + LOS + Segment
                            case 125: {
                                const IOA_message: {
                                    address: number,
                                    NOF: number,
                                    NOS: number,
                                    LOS: number,
                                    Segment: string,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBytes(objectOffset + 3, UInt16ToBuffer(UInt16ToBuffer(IOA_message[i - 1].NOF).readUInt16LE()))
                                this.writeBytes(objectOffset + 5, UInt8ToBuffer(IOA_message[i - 1].NOS))
                                this.writeBytes(objectOffset + 6, UInt8ToBuffer(IOA_message[i - 1].LOS))
                                this.writeBytes(objectOffset + 7, HexToBuffer(IOA_message[i - 1].Segment))
                            }
                                break
                            //目录 F_DR_TA_1 = NOF + LOF + SOF + CP56Time2a
                            case 126: {
                                const IOA_message: {
                                    address: number,
                                    NOF: number,
                                    LOF: number,
                                    SOF: number,
                                    Milliseconds: number,
                                    Minutes: number,
                                    GEN: number,
                                    MIN_IV: number,
                                    Hours: number,
                                    SU: number,
                                    Day: number,
                                    DOW: number,
                                    Month: number,
                                    Year: number,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBytes(objectOffset + 3, UInt16ToBuffer(UInt16ToBuffer(IOA_message[i - 1].NOF).readUInt16LE()))
                                const LOF: Buffer = Buffer.alloc(3)
                                LOF.writeUIntLE(IOA_message[i - 1].LOF, 0, 3)
                                this.writeBytes(objectOffset + 5, LOF)
                                this.writeBytes(objectOffset + 8, UInt8ToBuffer(IOA_message[i - 1].SOF))
                                const Milliseconds_buffer: Buffer = UInt16ToBuffer(IOA_message[i - 1].Milliseconds)
                                this.writeBytes(objectOffset + 9, UInt16ToBuffer(Milliseconds_buffer.readUInt16LE()))
                                this.writeBits(objectOffset + 11, 1, 2, 6, IOA_message[i - 1].Minutes)
                                this.writeBits(objectOffset + 11, 1, 1, 1, IOA_message[i - 1].GEN)
                                this.writeBits(objectOffset + 11, 1, 0, 1, IOA_message[i - 1].MIN_IV)
                                this.writeBits(objectOffset + 12, 1, 3, 5, IOA_message[i - 1].Hours)
                                this.writeBits(objectOffset + 12, 1, 0, 1, IOA_message[i - 1].SU)
                                this.writeBits(objectOffset + 13, 1, 3, 5, IOA_message[i - 1].Day)
                                this.writeBits(objectOffset + 13, 1, 0, 3, IOA_message[i - 1].DOW)
                                this.writeBits(objectOffset + 14, 1, 4, 4, IOA_message[i - 1].Month)
                                this.writeBits(objectOffset + 15, 1, 1, 7, IOA_message[i - 1].Year)
                            }
                                break
                            //日志查询，请求存档文件 F_SC_NB_1 = NOF + CP56Time2a (range start) + CP56Time2a (range stop)
                            case 127: {
                                const IOA_message: {
                                    address: number,
                                    NOF: number,
                                    RangeStartTime: CP56Time2a,
                                    RangeStopTime: CP56Time2a,
                                }[] = this.instance.IOA.getValue([], (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                                const address_LE: number = IOA_message[i - 1].address
                                const buf: Buffer = Buffer.alloc(3)
                                buf.writeUIntLE(address_LE, 0, 3)
                                this.writeIOAAddress(objectOffset, buf, i)
                                this.writeBytes(objectOffset + 3, UInt16ToBuffer(UInt16ToBuffer(IOA_message[i - 1].NOF).readUInt16LE()))
                                this.writeCP56Time2a(objectOffset + 5, IOA_message[i - 1].RangeStartTime)
                                this.writeCP56Time2a(objectOffset + 12, IOA_message[i - 1].RangeStopTime)
                            }
                                break
                            default: {
                                //No element layout for this type id, so the IOA items cannot be written. The
                                //unparsed ASDU (raw), when given, is written instead, as with no items.
                                const raw: string = `${this.instance.raw.getValue('')}`
                                if (raw) this.writeBytes(6, HexToBuffer(raw))
                                this.recordError(this.instance.IOA.getPath(), `Type id ${typeId} has no element layout: the IOA items are not written${raw ? ', the unparsed ASDU (raw) is' : ''}`, 'error')
                                break Loop
                            }
                        }
                        this.writeReservedBits(typeId, objectOffset + 3, ioaItems[i - 1])
                        objectsEnd = objectOffset + 3 + elementOctets
                        nextOffset = sq === 1 ? objectOffset + elementOctets : objectsEnd
                    }
                    if (layout && !this.isLeftOut(this.instance.trailing)) this.writeBytes(objectsEnd, HexToBuffer(this.instance.trailing.getValue().toString()))

                }
            },
            raw: {
                type: 'string',
                contentEncoding: StringContentEncodingEnum.HEX,
                label: 'Unparsed ASDU'
            },
            //Octets the APDU carries after its last whole information object (an APDU length that does
            //not match NumIx objects of the type). Decode keeps them, reported; encode writes them after
            //the objects, so a left-out APDU length counts them.
            trailing: {
                type: 'string',
                contentEncoding: StringContentEncodingEnum.HEX,
                label: 'Trailing Octets'
            }

        },
        allOf: IEC104_I_Frame.#objectsOfType()
    })
    public id: string = 'IEC104_I_Frame'
    //IEC 104 rides tcp:2404 (IEC 60870-5-104). Fast-path bucket + heuristicFallback (its match() also
    //confirms the 0x68 start byte and the 2404 port, so a stray 0x68 on another port is not mis-decoded).
    public readonly matchKeys: string[] = ['tcpport:2404']
    public readonly heuristicFallback: boolean = true

    //APDUs follow one another in a TCP segment: any I, S or U frame may follow another (its match() still
    //requires TCP port 2404 beneath)
    public readonly heuristicParents: HeuristicParent[] = ['IEC104_I_Frame', 'IEC104_S_Frame', 'IEC104_U_Frame']
    public name: string = 'IEC 60870-5-104'
    public nickname: string = 'iec60870_104'

    public match(): boolean {
        if (!this.prevCodecModules) return false
        //IEC 104 always rides on TCP port 2404. As a content-heuristic codec (no MATCH_KEYS)
        //this is offered every TCP payload, so without the port gate any payload starting with
        //0x68 and an even control octet (e.g. ASCII "http...") would be misread as an I-frame.
        if (!this.prevCodecModules.some((module: CodecModule): boolean =>
            module.id === 'tcp' && (module.instance.srcport.getValue() === 2404 || module.instance.dstport.getValue() === 2404))) return false
        if (BufferToUInt8(this.readBytes(0, 1)) != 104) return false
        const type: number = this.readBits(2, 1, 6, 2)
        switch (type) {
            case 0: {
                return true
            }
            case 2: {
                return true
            }
            default: {
                return false
            }
        }
    };
}