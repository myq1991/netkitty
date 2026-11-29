import {BaseHeader} from '../abstracts/BaseHeader'
import {ProtocolJSONSchema} from '../schema/ProtocolJSONSchema'
import {ProtocolFieldJSONSchema} from '../schema/ProtocolFieldJSONSchema'
import {DemuxProducer} from '../types/DemuxProducer'
import {BufferToHex} from '../helper/BufferToHex'
import {BufferToUInt8, BufferToUInt16, BufferToUInt32} from '../helper/BufferToNumber'
import {UInt8ToBuffer, UInt16ToBuffer, UInt32ToBuffer} from '../helper/NumberToBuffer'
import {StringContentEncodingEnum} from '../lib/StringContentEncodingEnum'

/**
 * A domain name. `value` is the resolved dotted string (following any compression pointers) for
 * display and differential checks; `raw` is the EXACT on-wire bytes of the name at its physical
 * position (local labels + either a null terminator or a 2-byte compression pointer), which is what
 * encode re-emits — so a compressed name round-trips byte-for-byte without having to reconstruct the
 * compression. When crafting a name from scratch (no `raw`), encode falls back to an uncompressed
 * encoding built from `value`.
 */
type DnsName = {value: string, raw: string}

type DnsQuestion = {name: DnsName, qtype: number, qclass: number}

type DnsRecord = {name: DnsName, type: number, class: number, ttl: number, rdlength: number, rdata: string}

/**
 * DNS — Domain Name System (RFC 1035), the message carried over UDP port 53. A 12-byte header (ID,
 * flags, and the four section counts) followed by the Question, Answer, Authority and Additional
 * sections. Names use label compression (RFC 1035 §4.1.4): a length octet with its top two bits set
 * (0xC0) is a 14-bit pointer to an earlier offset in the message.
 *
 * Byte-perfect strategy: every name keeps its exact wire bytes (`raw`) and every record's RDATA is
 * kept as raw hex, so compression pointers — inside names and inside RDATA (CNAME/NS/SOA/MX targets) —
 * are reproduced verbatim; the resolved dotted name (`value`) is a decoded convenience. Per-RDATA
 * semantic decoding (A → address, etc.) is a later enrichment on top of this faithful base. DNS over
 * TCP (which prefixes a 2-byte length and can span segments) is out of scope for this single-packet
 * codec and belongs to the reassembly layer.
 */
export class DNS extends BaseHeader {

    //Running parse/emit cursor shared across the four section closures (they run in schema order:
    //questions → answers → authorities → additionals). Header-relative; the header is 12 bytes.
    #cursor: number = 12

    static #schemaCache: ProtocolJSONSchema | undefined

    public get SCHEMA(): ProtocolJSONSchema {
        return (DNS.#schemaCache ??= DNS.#buildSchema())
    }

    static #flagBit(name: string, byteOffset: number, bitOffset: number, label: string): ProtocolFieldJSONSchema {
        return {
            type: 'boolean',
            label: label,
            decode: function (this: DNS): void {
                (this.instance.flags as any)[name].setValue(!!this.readBits(byteOffset, 1, bitOffset, 1))
            },
            encode: function (this: DNS): void {
                const value: boolean = !!(this.instance.flags as any)[name].getValue()
                ;(this.instance.flags as any)[name].setValue(value)
                this.writeBits(byteOffset, 1, bitOffset, 1, value ? 1 : 0)
            }
        }
    }

    static #flagInt(name: string, byteOffset: number, bitOffset: number, bitLength: number, label: string): ProtocolFieldJSONSchema {
        return {
            type: 'integer',
            label: label,
            minimum: 0,
            maximum: (1 << bitLength) - 1,
            decode: function (this: DNS): void {
                (this.instance.flags as any)[name].setValue(this.readBits(byteOffset, 1, bitOffset, bitLength))
            },
            encode: function (this: DNS): void {
                const value: number = (this.instance.flags as any)[name].getValue(0)
                this.writeBits(byteOffset, 1, bitOffset, bitLength, value)
            }
        }
    }

    static #buildSchema(): ProtocolJSONSchema {
        const nameSchema: ProtocolFieldJSONSchema = {
            type: 'object',
            label: 'Name',
            properties: {
                value: {type: 'string', label: 'Name'},
                raw: {type: 'string', label: 'Raw', autoCalculated: true, contentEncoding: StringContentEncodingEnum.HEX, hidden: true}
            }
        }
        return {
            type: 'object',
            summary: 'DNS ${id} queries=${qdcount} answers=${ancount}',
            properties: {
                id: this.fieldUInt('id', 0, 2, 'Transaction ID'),
                //Byte 2 (bit 0 = MSB): QR, Opcode[4], AA, TC, RD. Byte 3: RA, Z, AD, CD, RCODE[4].
                flags: {
                    type: 'object',
                    label: 'Flags',
                    properties: {
                        qr: this.#flagBit('qr', 2, 0, 'Response'),
                        opcode: this.#flagInt('opcode', 2, 1, 4, 'Opcode'),
                        aa: this.#flagBit('aa', 2, 5, 'Authoritative'),
                        tc: this.#flagBit('tc', 2, 6, 'Truncated'),
                        rd: this.#flagBit('rd', 2, 7, 'Recursion Desired'),
                        ra: this.#flagBit('ra', 3, 0, 'Recursion Available'),
                        z: this.#flagBit('z', 3, 1, 'Reserved'),
                        ad: this.#flagBit('ad', 3, 2, 'Authentic Data'),
                        cd: this.#flagBit('cd', 3, 3, 'Checking Disabled'),
                        rcode: this.#flagInt('rcode', 3, 4, 4, 'Reply Code')
                    }
                },
                qdcount: this.#countField('qdcount', 4, 'Questions', 'questions'),
                ancount: this.#countField('ancount', 6, 'Answer RRs', 'answers'),
                nscount: this.#countField('nscount', 8, 'Authority RRs', 'authorities'),
                arcount: this.#countField('arcount', 10, 'Additional RRs', 'additionals'),
                questions: {
                    type: 'array',
                    label: 'Queries',
                    items: {
                        type: 'object',
                        label: 'Query',
                        properties: {
                            name: nameSchema,
                            qtype: {type: 'integer', label: 'Type', minimum: 0, maximum: 65535},
                            qclass: {type: 'integer', label: 'Class', minimum: 0, maximum: 65535}
                        }
                    },
                    decode: function (this: DNS): void {
                        const count: number = this.instance.qdcount.getValue(0)
                        const available: number = this.packet.length - this.startPos
                        const questions: DnsQuestion[] = []
                        let offset: number = 12
                        for (let i: number = 0; i < count && offset < available; i++) {
                            const nameEnd: {name: DnsName, next: number} = this.readName(offset)
                            let o: number = nameEnd.next
                            const qtype: number = BufferToUInt16(this.readBytes(o, 2))
                            o += 2
                            const qclass: number = BufferToUInt16(this.readBytes(o, 2))
                            o += 2
                            questions.push({name: nameEnd.name, qtype: qtype, qclass: qclass})
                            offset = o
                        }
                        this.#cursor = offset
                        this.instance.questions.setValue(questions)
                    },
                    encode: function (this: DNS): void {
                        const questions: DnsQuestion[] | undefined = this.instance.questions.getValue()
                        let offset: number = 12
                        if (questions) {
                            for (const question of questions) {
                                offset = this.writeName(offset, question.name)
                                this.writeBytes(offset, UInt16ToBuffer(question.qtype ? question.qtype : 0))
                                offset += 2
                                this.writeBytes(offset, UInt16ToBuffer(question.qclass ? question.qclass : 0))
                                offset += 2
                            }
                        }
                        this.#cursor = offset
                    }
                },
                answers: this.#recordSection('answers', 'Answers', 'ancount'),
                authorities: this.#recordSection('authorities', 'Authoritative nameservers', 'nscount'),
                additionals: this.#recordSection('additionals', 'Additional records', 'arcount')
            }
        }
    }

    //A resource-record section (Answer/Authority/Additional): NAME TYPE CLASS TTL RDLENGTH RDATA, each
    //continuing from the shared cursor. RDLENGTH is derived from the RDATA byte length on encode.
    /**
     * A section count at `offset`: left out, the number of entries written in `section`; given, written as
     * given (a count decode reads past, or short of, the entries), with a warning when it differs
     * @param name
     * @param offset
     * @param label
     * @param section
     * @private
     */
    static #countField(name: string, offset: number, label: string, section: string): ProtocolFieldJSONSchema {
        return {
            type: 'integer',
            autoCalculated: true,
            label: label,
            minimum: 0,
            maximum: 65535,
            decode: function (this: DNS): void {
                (this.instance as any)[name].setValue(BufferToUInt16(this.readBytes(offset, 2)))
            },
            encode: function (this: DNS): void {
                const node: any = (this.instance as any)[name]
                const entries: unknown = (this.instance as any)[section].getValue()
                const written: number = Array.isArray(entries) ? entries.length : 0
                if (this.isLeftOut(node)) {
                    if (written > 65535) this.recordError(node.getPath(), 'Maximum value is 65535')
                    node.setValue(Math.min(written, 65535))
                    this.writeBytes(offset, UInt16ToBuffer(Math.min(written, 65535)))
                    return
                }
                let value: number = node.getValue(0)
                if (value > 65535) {
                    this.recordError(node.getPath(), 'Maximum value is 65535')
                    value = 65535
                }
                if (value < 0) {
                    this.recordError(node.getPath(), 'Minimum value is 0')
                    value = 0
                }
                node.setValue(value)
                this.writeBytes(offset, UInt16ToBuffer(value))
                this.warnIfGivenDiffers(node, written)
            }
        }
    }

    static #recordSection(field: string, label: string, countField: string): ProtocolFieldJSONSchema {
        const nameSchema: ProtocolFieldJSONSchema = {
            type: 'object',
            label: 'Name',
            properties: {
                value: {type: 'string', label: 'Name'},
                raw: {type: 'string', label: 'Raw', autoCalculated: true, contentEncoding: StringContentEncodingEnum.HEX, hidden: true}
            }
        }
        return {
            type: 'array',
            label: label,
            items: {
                type: 'object',
                label: 'Resource Record',
                properties: {
                    name: nameSchema,
                    type: {type: 'integer', label: 'Type', minimum: 0, maximum: 65535},
                    class: {type: 'integer', label: 'Class', minimum: 0, maximum: 65535},
                    ttl: {type: 'integer', label: 'Time to Live', minimum: 0, maximum: 4294967295},
                    rdlength: {type: 'integer', label: 'Data Length', readOnly: true, minimum: 0, maximum: 65535},
                    rdata: {type: 'string', label: 'Data', contentEncoding: StringContentEncodingEnum.HEX}
                }
            },
            decode: function (this: DNS): void {
                const count: number = (this.instance as any)[countField].getValue(0)
                const available: number = this.packet.length - this.startPos
                const records: DnsRecord[] = []
                let offset: number = this.#cursor
                for (let i: number = 0; i < count && offset < available; i++) {
                    const nameEnd: {name: DnsName, next: number} = this.readName(offset)
                    let o: number = nameEnd.next
                    const type: number = BufferToUInt16(this.readBytes(o, 2))
                    o += 2
                    const cls: number = BufferToUInt16(this.readBytes(o, 2))
                    o += 2
                    const ttl: number = BufferToUInt32(this.readBytes(o, 4))
                    o += 4
                    const rdlength: number = BufferToUInt16(this.readBytes(o, 2))
                    o += 2
                    let rdata: string = ''
                    if (rdlength) {
                        rdata = BufferToHex(this.readBytes(o, rdlength))
                        o += rdlength
                    }
                    records.push({name: nameEnd.name, type: type, class: cls, ttl: ttl, rdlength: rdlength, rdata: rdata})
                    offset = o
                }
                this.#cursor = offset
                ;(this.instance as any)[field].setValue(records)
            },
            encode: function (this: DNS): void {
                const records: DnsRecord[] | undefined = (this.instance as any)[field].getValue()
                let offset: number = this.#cursor
                if (records) {
                    for (const record of records) {
                        offset = this.writeName(offset, record.name)
                        this.writeBytes(offset, UInt16ToBuffer(record.type ? record.type : 0))
                        offset += 2
                        this.writeBytes(offset, UInt16ToBuffer(record.class ? record.class : 0))
                        offset += 2
                        this.writeBytes(offset, UInt32ToBuffer(record.ttl ? record.ttl : 0))
                        offset += 4
                        const rdata: Buffer = Buffer.from(record.rdata ? record.rdata : '', 'hex')
                        //RDLENGTH is authoritatively the RDATA byte length — derive it (byte-perfect,
                        //since the decoded RDLENGTH equals the RDATA length).
                        this.writeBytes(offset, UInt16ToBuffer(rdata.length))
                        offset += 2
                        if (rdata.length) {
                            this.writeBytes(offset, rdata)
                            offset += rdata.length
                        }
                    }
                }
                this.#cursor = offset
            }
        }
    }

    /**
     * Parse the name at header-relative `offset`. Returns the resolved value + exact physical raw bytes
     * and the offset just past the physical name. Compression pointers are followed only to build the
     * resolved value (dry-run reads that never grow headerLength); the physical bytes are the local
     * labels plus the terminating null OR the 2-byte pointer, so endPos stays exact.
     */
    protected readName(offset: number): {name: DnsName, next: number} {
        const {labels, physicalEnd}: {labels: string[], physicalEnd: number} = this.#resolveName(offset)
        const rawLength: number = physicalEnd - offset
        //Physically read the local name bytes (non-dry-run) so headerLength/endPos cover them.
        const raw: string = rawLength > 0 ? BufferToHex(this.readBytes(offset, rawLength)) : ''
        return {name: {value: this.presentedName(labels.join('.')), raw: raw}, next: physicalEnd}
    }

    /**
     * The labels of the name at header-relative `offset`, following compression pointers (dry-run reads),
     * the offset just past its physical bytes (local labels plus the null or the 2-byte pointer), and the
     * offset just past the furthest byte read (a pointer may lead to a name that runs on past `offset`)
     * @param offset
     * @private
     */
    #resolveName(offset: number): {labels: string[], physicalEnd: number, reach: number} {
        const labels: string[] = []
        const visited: Set<number> = new Set()
        let o: number = offset
        let physicalEnd: number = -1
        let reach: number = offset
        let guard: number = 0
        while (guard++ < 256) {
            if (visited.has(o)) break
            visited.add(o)
            const len: number = BufferToUInt8(this.readBytes(o, 1, true))
            reach = Math.max(reach, o + 1)
            if (len === 0) {
                if (physicalEnd < 0) physicalEnd = o + 1
                break
            }
            if ((len & 0xc0) === 0xc0) {
                const pointer: number = ((len & 0x3f) << 8) | BufferToUInt8(this.readBytes(o + 1, 1, true))
                reach = Math.max(reach, o + 2)
                if (physicalEnd < 0) physicalEnd = o + 2
                o = pointer
                continue
            }
            labels.push(this.readBytes(o + 1, len, true).toString('latin1'))
            reach = Math.max(reach, o + 1 + len)
            o = o + 1 + len
        }
        if (physicalEnd < 0) physicalEnd = o
        return {labels: labels, physicalEnd: physicalEnd, reach: reach}
    }

    /**
     * The name's `value` as this protocol shows it, from the dotted labels on the wire (NBNS decodes its
     * first-level-encoded label)
     * @param labels
     * @protected
     */
    protected presentedName(labels: string): string {
        return labels
    }

    /**
     * The dotted labels a name's `value` is written as (NBNS first-level-encodes its NetBIOS name label)
     * @param value
     * @protected
     */
    protected wireName(value: string): string {
        return value
    }

    /**
     * Whether a name's `raw` wire bytes, written at `offset`, still stand for `value`: its local labels
     * plus, after a compression pointer, the name already written where it points. A pointer to bytes not
     * written yet (forward, or to a name that runs on past `offset`) cannot be told and counts as holding,
     * as does a raw form that is not a name at all (a malformed capture), so a decoded name always re-emits
     * as captured.
     * @param offset
     * @param raw
     * @param value
     * @private
     */
    #rawHolds(offset: number, raw: Buffer, value: string): boolean {
        const labels: string[] = []
        for (let index: number = 0; index < raw.length;) {
            const len: number = raw[index]
            if (len === 0) return index !== raw.length - 1 || this.presentedName(labels.join('.')) === value
            if ((len & 0xc0) === 0xc0) {
                if (index + 2 !== raw.length) return true
                const pointer: number = ((len & 0x3f) << 8) | raw[index + 1]
                if (pointer >= offset) return true
                const target: {labels: string[], physicalEnd: number, reach: number} = this.#resolveName(pointer)
                if (target.reach > offset) return this.#agreesSoFar(pointer, offset, this.wireName(value).split('.').slice(labels.length))
                return this.presentedName([...labels, ...target.labels].join('.')) === value
            }
            if (index + 1 + len > raw.length) return true
            labels.push(raw.subarray(index + 1, index + 1 + len).toString('latin1'))
            index += 1 + len
        }
        return true
    }

    /**
     * For a compression pointer to a name that runs on past `limit` (bytes not written yet): whether the
     * labels written before `limit` are the `expected` ones (the rest of the name as its value spells it),
     * so that raw may still stand for the value; false at the first label that is not
     * @param pointer
     * @param limit
     * @param expected the labels the name at `pointer` should have
     * @private
     */
    #agreesSoFar(pointer: number, limit: number, expected: string[]): boolean {
        const visited: Set<number> = new Set()
        let o: number = pointer
        let index: number = 0
        while (!visited.has(o)) {
            visited.add(o)
            if (o >= limit) return true
            const len: number = BufferToUInt8(this.readBytes(o, 1, true))
            if (len === 0) return index === expected.length
            if ((len & 0xc0) === 0xc0) {
                if (o + 1 >= limit) return true
                o = ((len & 0x3f) << 8) | BufferToUInt8(this.readBytes(o + 1, 1, true))
                continue
            }
            if (index >= expected.length) return false
            const label: Buffer = Buffer.from(expected[index], 'latin1')
            //The last label may be shorter than its length octet says: the capture ended inside it
            if (label.length !== len && !(index === expected.length - 1 && label.length < len)) return false
            index++
            const written: number = Math.min(len, limit - (o + 1))
            const compared: number = Math.min(written, label.length)
            if (compared > 0 && !this.readBytes(o + 1, compared, true).equals(label.subarray(0, compared))) return false
            if (written < len) return true
            o += 1 + len
        }
        return true
    }

    /**
     * Write a name at `offset`. Re-emits the exact `raw` wire bytes while they still stand for `value`
     * (byte-perfect for a decoded name, including its compression pointer); otherwise — `value` edited, or
     * no raw — writes `value` uncompressed (see writeNameValue). Returns the offset past the written name.
     */
    protected writeName(offset: number, name: DnsName | undefined): number {
        const raw: string = name && name.raw ? name.raw : ''
        if (raw) {
            const rawBuffer: Buffer = Buffer.from(raw, 'hex')
            if (!name || typeof name.value !== 'string' || this.#rawHolds(offset, rawBuffer, name.value)) {
                this.writeBytes(offset, rawBuffer)
                return offset + rawBuffer.length
            }
        }
        return this.writeNameValue(offset, name && name.value ? name.value : '')
    }

    /**
     * Write the dotted `value` at `offset` as uncompressed labels and a null; the offset past it
     * @param offset
     * @param value
     * @protected
     */
    protected writeNameValue(offset: number, value: string): number {
        let o: number = offset
        if (value.length) {
            for (const label of this.wireName(value).split('.')) {
                const labelBuffer: Buffer = Buffer.from(label, 'latin1')
                this.writeBytes(o, UInt8ToBuffer(labelBuffer.length))
                o += 1
                this.writeBytes(o, labelBuffer)
                o += labelBuffer.length
            }
        }
        this.writeBytes(o, UInt8ToBuffer(0))
        o += 1
        return o
    }

    public readonly id: string = 'dns'

    public readonly name: string = 'Domain Name System'

    public readonly nickname: string = 'DNS'

    //Port-defined (udp:53). DNS has no content signature, so no heuristicFallback. DNS over TCP uses a
    //2-byte length prefix and can span segments — that is a reassembly-layer concern, not this codec.
    public readonly matchKeys: string[] = ['udpport:53']

    public match(): boolean {
        return !!this.prevCodecModule && this.prevCodecModule.id === 'udp'
    }

    //A leaf header — nothing demuxes above DNS.
    public readonly demuxProducers: DemuxProducer[] = []

}
