import {BaseHeader} from '../abstracts/BaseHeader'
import {ProtocolJSONSchema} from '../schema/ProtocolJSONSchema'
import {ProtocolFieldJSONSchema} from '../schema/ProtocolFieldJSONSchema'
import {DemuxProducer} from '../types/DemuxProducer'
import {StringContentEncodingEnum} from '../lib/StringContentEncodingEnum'
import {EncodeBERElement, MinimalBERLengthOctets} from '../lib/BERElement'

/**
 * One parsed BER TLV within a buffer: its tag byte, where its content starts, its length (clamped to the
 * buffer), the offset just past it, and the length it declared.
 */
type BerTLV = {tag: number, contentStart: number, contentLen: number, next: number, declaredLen: number}

/** One SNMP variable binding: an object identifier and its value (kept by BER type + verbatim hex). */
type SnmpVarBind = {oid: string, valueType: number, value: string, encoding?: LengthForms}

/** Length-octet counts of TLVs whose length was not in minimal form, by element (see SNMP decode). */
type LengthForms = {[element: string]: number}

/**
 * SNMP — Simple Network Management Protocol v1 / v2c (RFC 1157 / RFC 3416). The message is a single
 * ASN.1 BER structure: SEQUENCE { version INTEGER, community OCTET STRING, PDU }, where the PDU is a
 * context tag ([0]=get-request … [2]=get-response/response, [3]=set-request, [5]=get-bulk-request,
 * [7]=snmpV2-trap …) wrapping SEQUENCE { request-id, error-status, error-index, variable-bindings }.
 * Rides UDP ports 161 (agent) and 162 (trap).
 *
 * Byte-perfect strategy: the four INTEGER fields are decoded as signed integers and re-emitted with
 * minimal two's-complement BER; the object identifier is decoded to a dotted string and re-emitted via
 * base-128 sub-identifiers; community is kept as a latin1 string; and each binding's VALUE is kept as
 * its BER tag + verbatim hex content (so any value type — OctetString, TimeTicks, Counter, IpAddress,
 * Null … — round-trips exactly without needing a per-type encoder). Definite lengths are re-derived in
 * minimal form; a long-form length where the short form would do, which RFC 3417 permits, is kept as its
 * length-octet count in the hidden `encoding` (per binding too) and written back. A message these fields
 * cannot hold (cut short, an inconsistent length, a wrong tag, a non-minimal INTEGER, octets past the last
 * element) records a decode error instead, and the codec keeps it as raw. SNMPv3 (RFC 3412) keeps its
 * version and, verbatim, everything after it (`v3Message`).
 */
export class SNMP extends BaseHeader {

    static #schemaCache: ProtocolJSONSchema | undefined

    //Decode: whether a reason the message cannot re-encode as captured has been recorded (see #recordProblem)
    #problemRecorded: boolean = false

    //The PDU tags that share the RFC 3416 body shape {request-id, error-status, error-index, varbinds}:
    //get-request(0xa0), get-next(0xa1), get-response(0xa2), set-request(0xa3), get-bulk(0xa5),
    //inform(0xa6), snmpV2-trap(0xa7), report(0xa8). The SNMPv1 Trap-PDU (0xa4) has a DIFFERENT body
    //(enterprise/agent-addr/generic/specific/timestamp/varbinds), so it — and any unknown tag — is kept
    //verbatim (pduRaw) rather than misparsed, preserving a byte-perfect round-trip.
    static readonly #RFC3416_PDU_TAGS: ReadonlySet<number> = new Set([0xa0, 0xa1, 0xa2, 0xa3, 0xa5, 0xa6, 0xa7, 0xa8])

    public get SCHEMA(): ProtocolJSONSchema {
        return (SNMP.#schemaCache ??= SNMP.#buildSchema())
    }

    // ===== Minimal BER/DER codec (definite length only) =====

    /** Read one TLV at `pos`; defensive against truncation (always advances, clamps to buffer). */
    static #readTLV(buf: Buffer, pos: number): BerTLV {
        if (pos >= buf.length) return {tag: 0, contentStart: pos, contentLen: 0, next: pos + 1, declaredLen: 0}
        const tag: number = buf[pos]
        let p: number = pos + 1
        let len: number = p < buf.length ? buf[p] : 0
        p += 1
        if (len & 0x80) {
            const lengthBytes: number = len & 0x7f
            len = 0
            for (let i: number = 0; i < lengthBytes; i++) {
                len = len * 256 + (p < buf.length ? buf[p] : 0)
                p += 1
            }
        }
        const contentStart: number = p
        //Clamp the content to what is actually present so a lying length cannot read out of bounds.
        const contentLen: number = Math.min(len, Math.max(0, buf.length - contentStart))
        return {tag: tag, contentStart: contentStart, contentLen: contentLen, next: contentStart + contentLen, declaredLen: len}
    }

    /**
     * Why the TLV read at `pos` (`tlv`) cannot re-encode as captured inside a parent ending at `end`, or
     * undefined when it can. Encode writes a one-octet tag, a definite length and the content, so a missing
     * TLV, another tag than `tag`, a multi-octet tag, an indefinite or cut-short length field and content
     * running past the parent all come back different. (A non-minimal length is BER and regularizes.)
     * @param buf
     * @param tlv
     * @param pos
     * @param end
     * @param what the element, as the message names it
     * @param tag the tag the element must have, if any
     */
    static #tlvProblem(buf: Buffer, tlv: BerTLV, pos: number, end: number, what: string, tag?: number): string | undefined {
        if (pos >= end) return `Missing ${what}`
        if (tag !== undefined && tlv.tag !== tag) return `Invalid ${what} tag 0x${SNMP.#hex(tlv.tag)}, expected 0x${SNMP.#hex(tag)}`
        if ((tlv.tag & 0x1f) === 0x1f) return `Unsupported multi-octet ${what} tag 0x${SNMP.#hex(tlv.tag)}`
        if (pos + 1 >= end) return `Truncated ${what}: no length octets`
        if (buf[pos + 1] === 0x80) return `Unsupported indefinite length of ${what}`
        if (tlv.contentStart > end) return `Truncated ${what}: length octets cut short`
        if (tlv.contentStart + tlv.declaredLen > end) return `Truncated ${what}: ${tlv.declaredLen} octets declared, ${end - tlv.contentStart} present`
        return undefined
    }

    /** Why an INTEGER content does not re-encode as captured (#intToBer writes the minimal form), or undefined. */
    static #intProblem(content: Buffer, what: string): string | undefined {
        if (SNMP.#intToBer(SNMP.#berInt(content)).equals(content)) return undefined
        if (!content.length) return `Empty ${what} INTEGER`
        if (content.length > 1 && ((content[0] === 0x00 && !(content[1] & 0x80)) || (content[0] === 0xff && content[1] & 0x80))) return `${what} INTEGER is not in minimal form`
        return `${what} INTEGER exceeds the range of a number`
    }

    /** Why an OBJECT IDENTIFIER content does not re-encode as captured (#strToOid writes it), or undefined. */
    static #oidProblem(content: Buffer): string | undefined {
        if (SNMP.#strToOid(SNMP.#oidToStr(content)).equals(content)) return undefined
        if (!content.length) return 'Empty object identifier'
        if (content[content.length - 1] & 0x80) return 'Object identifier ends inside a sub-identifier'
        for (let i: number = 0; i < content.length; i++) {
            if (content[i] === 0x80 && (i === 0 || !(content[i - 1] & 0x80))) return 'Object identifier sub-identifier is not in minimal form'
        }
        return 'Object identifier sub-identifier exceeds the range of a number'
    }

    /** Octets left in a parent (ending at `end`) after its last element (ending at `next`), which encode drops; or undefined. */
    static #trailingProblem(next: number, end: number, last: string): string | undefined {
        return next < end ? `${end - next} unexpected octet${end - next === 1 ? '' : 's'} after the ${last}` : undefined
    }

    /** A tag octet as two hex digits. */
    static #hex(tag: number): string {
        return tag.toString(16).padStart(2, '0')
    }

    /** Decode a BER INTEGER content (big-endian two's-complement, signed). */
    static #berInt(buf: Buffer): number {
        if (buf.length === 0) return 0
        let value: number = 0
        for (const byte of buf) value = value * 256 + byte
        if (buf[0] & 0x80) value -= Math.pow(2, 8 * buf.length)
        return value
    }

    /** Encode a signed integer as minimal BER INTEGER content bytes. */
    static #intToBer(value: number): Buffer {
        const bytes: number[] = []
        let v: number = Math.trunc(value)
        if (v >= 0) {
            do {
                bytes.unshift(v & 0xff)
                v = Math.floor(v / 256)
            } while (v > 0)
            if (bytes[0] & 0x80) bytes.unshift(0)
        } else {
            do {
                bytes.unshift(v & 0xff)
                v = Math.floor(v / 256)
            } while (v < -1)
            if (!(bytes[0] & 0x80)) bytes.unshift(0xff)
        }
        return Buffer.from(bytes)
    }

    /** Decode a BER OBJECT IDENTIFIER content into a dotted string. */
    static #oidToStr(buf: Buffer): string {
        const subs: number[] = []
        let value: number = 0
        for (let i: number = 0; i < buf.length; i++) {
            value = value * 128 + (buf[i] & 0x7f)
            if (!(buf[i] & 0x80)) {
                subs.push(value)
                value = 0
            }
        }
        if (subs.length === 0) return ''
        const first: number = subs[0]
        const arc0: number = first < 80 ? Math.floor(first / 40) : 2
        const arc1: number = first - arc0 * 40
        return [arc0, arc1, ...subs.slice(1)].join('.')
    }

    /** Encode a dotted OID string into BER OBJECT IDENTIFIER content bytes (base-128 sub-identifiers). */
    static #strToOid(oid: string): Buffer {
        const arcs: number[] = oid.split('.').map((arc: string): number => Number(arc) || 0)
        const subs: number[] = []
        if (arcs.length >= 2) subs.push(arcs[0] * 40 + arcs[1])
        else if (arcs.length === 1) subs.push(arcs[0] * 40)
        for (let i: number = 2; i < arcs.length; i++) subs.push(arcs[i])
        const bytes: number[] = []
        for (const sub of subs) {
            const group: number[] = []
            let v: number = sub
            do {
                group.unshift(v & 0x7f)
                v = Math.floor(v / 128)
            } while (v > 0)
            for (let i: number = 0; i < group.length - 1; i++) group[i] |= 0x80
            bytes.push(...group)
        }
        return Buffer.from(bytes)
    }


    /**
     * Record why the message cannot re-encode as captured, at `path`. Only the first reason is recorded:
     * the codec then keeps the whole message as raw, and what follows a broken TLV is not worth reporting.
     * @param path
     * @param problem undefined when there is none
     */
    #recordProblem(path: string, problem: string | undefined): void {
        if (!problem || this.#problemRecorded) return
        this.#problemRecorded = true
        this.recordError(path, problem)
    }

    /**
     * Read the INTEGER TLV at `pos` of `buf` inside a parent ending at `end`, recording why it cannot
     * re-encode as captured
     * @param buf
     * @param pos
     * @param end
     * @param path the field it decodes into
     * @param what the element, as the message names it
     */
    #readInteger(buf: Buffer, pos: number, end: number, path: string, what: string, forms: LengthForms, element: string): {value: number, next: number} {
        const tlv: BerTLV = SNMP.#readTLV(buf, pos)
        const content: Buffer = buf.subarray(tlv.contentStart, tlv.next)
        this.#recordProblem(path, SNMP.#tlvProblem(buf, tlv, pos, end, what, 0x02))
        this.#recordProblem(path, SNMP.#intProblem(content, what))
        this.#noteLengthForm(forms, element, tlv, pos)
        return {value: SNMP.#berInt(content), next: tlv.next}
    }

    /**
     * Note how many length octets the TLV at `pos` used when that is not the minimal count: a long-form
     * length where the short form would do is legal BER (RFC 3417), and encode writes it back, up to 5
     * octets (a longer length field is recorded: it cannot come back)
     */
    #noteLengthForm(forms: LengthForms, element: string, tlv: BerTLV, pos: number): void {
        const octets: number = tlv.contentStart - pos - 1
        if (octets > 5) return this.#recordProblem('', `The ${element} length takes ${octets} octets, more than encode writes (5)`)
        if (octets > 0 && octets !== MinimalBERLengthOctets(tlv.contentLen)) forms[element] = octets
    }

    /** The hidden length-octet counts of `elements`, by element (see #noteLengthForm). */
    static #lengthFormsSchema(elements: string[]): ProtocolFieldJSONSchema {
        const properties: Record<string, ProtocolFieldJSONSchema> = {}
        for (const element of elements) properties[element] = {type: 'integer', minimum: 1, maximum: 5, label: `${element} Length Octets`, hidden: true}
        return {type: 'object', label: 'Encoding', hidden: true, properties: properties}
    }

    static #buildSchema(): ProtocolJSONSchema {
        return {
            type: 'object',
            summary: 'SNMP ${community} req=${requestId}',
            properties: {
                //SNMP is one nested BER blob, so the whole message is parsed here (and emitted in the
                //matching encode) rather than field-by-field at fixed offsets. The remaining properties
                //below carry only schema/label/validation metadata; they have no closures of their own.
                version: {
                    type: 'integer',
                    label: 'Version',
                    //A BER INTEGER (0 v1, 1 v2c, 3 v3): any decoded value must re-encode, so the bounds
                    //are left open (a long INTEGER decodes to a large number), not the defined versions.
                    decode: function (this: SNMP): void {
                        const available: number = this.packet.length - this.startPos
                        if (available <= 0) return this.recordError('', 'Truncated SNMP message: no octets present')
                        //Read the outer SEQUENCE header off the octets present to learn the whole-message
                        //length (unclamped), then read the whole message (non-dry-run) so headerLength/endPos
                        //cover exactly the BER message. Encode rebuilds every TLV from the fields, so what
                        //they cannot hold (a cut-short or inconsistent TLV, a wrong tag, octets past the
                        //last element) is recorded: the codec then keeps the message as raw.
                        const whole: Buffer = this.readBytes(0, available, true)
                        const outer: BerTLV = SNMP.#readTLV(whole, 0)
                        this.#recordProblem('', SNMP.#tlvProblem(whole, outer, 0, available, 'SNMP message', 0x30))
                        const total: number = Math.min(outer.contentStart + outer.declaredLen, available)
                        const buf: Buffer = this.readBytes(0, total)
                        const message: BerTLV = SNMP.#readTLV(buf, 0)
                        const forms: LengthForms = {}
                        this.#noteLengthForm(forms, 'message', message, 0)
                        const keepForms: () => void = (): void => {
                            if (Object.keys(forms).length) this.instance.encoding.setValue(forms)
                        }
                        let p: number = message.contentStart
                        const version: {value: number, next: number} = this.#readInteger(buf, p, message.next, this.instance.version.getPath(), 'version', forms, 'version')
                        this.instance.version.setValue(version.value)
                        p = version.next
                        //SNMPv3 (RFC 3412): msgGlobalData, msgSecurityParameters and msgData follow the version,
                        //not a community and a PDU. They are kept verbatim, so the message round-trips.
                        if (version.value === 3) {
                            this.instance.v3Message.setValue(buf.subarray(p, message.next).toString('hex'))
                            return keepForms()
                        }
                        const communityTLV: BerTLV = SNMP.#readTLV(buf, p)
                        this.#recordProblem(this.instance.community.getPath(), SNMP.#tlvProblem(buf, communityTLV, p, message.next, 'community', 0x04))
                        this.#noteLengthForm(forms, 'community', communityTLV, p)
                        this.instance.community.setValue(buf.subarray(communityTLV.contentStart, communityTLV.next).toString('latin1'))
                        p = communityTLV.next
                        const pduTLV: BerTLV = SNMP.#readTLV(buf, p)
                        this.#recordProblem(this.instance.pduType.getPath(), SNMP.#tlvProblem(buf, pduTLV, p, message.next, 'PDU'))
                        this.#noteLengthForm(forms, 'pdu', pduTLV, p)
                        this.instance.pduType.setValue(pduTLV.tag)
                        if (!SNMP.#RFC3416_PDU_TAGS.has(pduTLV.tag)) {
                            //Non-RFC-3416 PDU (SNMPv1 Trap 0xa4, or an unknown tag): keep the body bytes
                            //verbatim so it round-trips exactly. Structured fields are left unset;
                            //semantic decoding of the v1 trap body is a later enrichment. An empty body
                            //would encode as the request/response shape, so it cannot come back.
                            if (!pduTLV.contentLen) this.#recordProblem(this.instance.pduRaw.getPath(), `Empty body of PDU 0x${SNMP.#hex(pduTLV.tag)}`)
                            this.instance.pduRaw.setValue(buf.subarray(pduTLV.contentStart, pduTLV.next).toString('hex'))
                            keepForms()
                            return this.#recordProblem('', SNMP.#trailingProblem(pduTLV.next, message.next, 'PDU'))
                        }
                        let pp: number = pduTLV.contentStart
                        const requestId: {value: number, next: number} = this.#readInteger(buf, pp, pduTLV.next, this.instance.requestId.getPath(), 'request-id', forms, 'requestId')
                        this.instance.requestId.setValue(requestId.value)
                        pp = requestId.next
                        const errorStatus: {value: number, next: number} = this.#readInteger(buf, pp, pduTLV.next, this.instance.errorStatus.getPath(), 'error-status', forms, 'errorStatus')
                        this.instance.errorStatus.setValue(errorStatus.value)
                        pp = errorStatus.next
                        const errorIndex: {value: number, next: number} = this.#readInteger(buf, pp, pduTLV.next, this.instance.errorIndex.getPath(), 'error-index', forms, 'errorIndex')
                        this.instance.errorIndex.setValue(errorIndex.value)
                        pp = errorIndex.next
                        const bindingsTLV: BerTLV = SNMP.#readTLV(buf, pp)
                        this.#recordProblem(this.instance.variableBindings.getPath(), SNMP.#tlvProblem(buf, bindingsTLV, pp, pduTLV.next, 'variable-bindings', 0x30))
                        this.#noteLengthForm(forms, 'variableBindings', bindingsTLV, pp)
                        const varbinds: SnmpVarBind[] = []
                        let vp: number = bindingsTLV.contentStart
                        while (vp < bindingsTLV.next && vp < buf.length) {
                            const bindPath: string = this.instance.variableBindings.getPath(varbinds.length)
                            const bindTLV: BerTLV = SNMP.#readTLV(buf, vp)
                            this.#recordProblem(bindPath, SNMP.#tlvProblem(buf, bindTLV, vp, bindingsTLV.next, 'variable binding', 0x30))
                            let ip: number = bindTLV.contentStart
                            const oidTLV: BerTLV = SNMP.#readTLV(buf, ip)
                            this.#recordProblem(`${bindPath}.oid`, SNMP.#tlvProblem(buf, oidTLV, ip, bindTLV.next, 'object identifier', 0x06))
                            const oidContent: Buffer = buf.subarray(oidTLV.contentStart, oidTLV.next)
                            this.#recordProblem(`${bindPath}.oid`, SNMP.#oidProblem(oidContent))
                            const oid: string = SNMP.#oidToStr(oidContent)
                            ip = oidTLV.next
                            const valueTLV: BerTLV = SNMP.#readTLV(buf, ip)
                            this.#recordProblem(`${bindPath}.value`, SNMP.#tlvProblem(buf, valueTLV, ip, bindTLV.next, 'value'))
                            //Encode writes a value tag of 0 as 0x05 (NULL)
                            if (!valueTLV.tag) this.#recordProblem(`${bindPath}.valueType`, 'Invalid value tag 0x00')
                            this.#recordProblem(bindPath, SNMP.#trailingProblem(valueTLV.next, bindTLV.next, 'value'))
                            const bindForms: LengthForms = {}
                            this.#noteLengthForm(bindForms, 'binding', bindTLV, vp)
                            this.#noteLengthForm(bindForms, 'oid', oidTLV, bindTLV.contentStart)
                            this.#noteLengthForm(bindForms, 'value', valueTLV, oidTLV.next)
                            varbinds.push({
                                oid: oid,
                                valueType: valueTLV.tag,
                                value: buf.subarray(valueTLV.contentStart, valueTLV.next).toString('hex'),
                                ...(Object.keys(bindForms).length ? {encoding: bindForms} : {})
                            })
                            vp = bindTLV.next
                        }
                        this.instance.variableBindings.setValue(varbinds)
                        keepForms()
                        this.#recordProblem(this.instance.pduType.getPath(), SNMP.#trailingProblem(bindingsTLV.next, pduTLV.next, 'variable-bindings'))
                        this.#recordProblem('', SNMP.#trailingProblem(pduTLV.next, message.next, 'PDU'))
                    },
                    encode: function (this: SNMP): void {
                        const forms: LengthForms = this.instance.encoding.getValue({})
                        const tlv: (tag: number, content: Buffer, element: string, own?: LengthForms) => Buffer = (tag: number, content: Buffer, element: string, own: LengthForms = forms): Buffer => EncodeBERElement(tag, content, own ? own[element] : undefined)
                        const version: number = this.instance.version.getValue(0)
                        const v3Message: string | undefined = this.instance.v3Message.getValue()
                        if (version === 3 && v3Message !== undefined) {
                            this.writeBytes(0, tlv(0x30, Buffer.concat([tlv(0x02, SNMP.#intToBer(version), 'version'), Buffer.from(v3Message, 'hex')]), 'message'))
                            return
                        }
                        const community: string = this.instance.community.getValue('')
                        const pduType: number = this.instance.pduType.getValue(0xa0)
                        const requestId: number = this.instance.requestId.getValue(0)
                        const errorStatus: number = this.instance.errorStatus.getValue(0)
                        const errorIndex: number = this.instance.errorIndex.getValue(0)
                        const pduRaw: string = this.instance.pduRaw.getValue('')
                        let pduContent: Buffer
                        if (pduRaw) {
                            //A non-RFC-3416 PDU kept verbatim (e.g. SNMPv1 trap): re-emit its body as-is.
                            pduContent = Buffer.from(pduRaw, 'hex')
                            //Decode keeps a body for the other PDU types only; one of these it reads field by field
                            if (SNMP.#RFC3416_PDU_TAGS.has(pduType)) this.recordError(this.instance.pduRaw.getPath(), `PDU Body is written as given for PDU Type 0x${SNMP.#hex(pduType)}, an RFC 3416 PDU that decode reads as request-id, error-status, error-index and variable-bindings, not as a PDU Body`, 'warning')
                        } else {
                            const varbinds: SnmpVarBind[] = this.instance.variableBindings.getValue([])
                            const bindBuffers: Buffer[] = (varbinds ? varbinds : []).map((varbind: SnmpVarBind): Buffer => {
                                const own: LengthForms = varbind.encoding ? varbind.encoding : {}
                                const oidBuffer: Buffer = tlv(0x06, SNMP.#strToOid(varbind.oid ? varbind.oid : ''), 'oid', own)
                                const valueBuffer: Buffer = tlv(varbind.valueType ? varbind.valueType : 0x05, Buffer.from(varbind.value ? varbind.value : '', 'hex'), 'value', own)
                                return tlv(0x30, Buffer.concat([oidBuffer, valueBuffer]), 'binding', own)
                            })
                            pduContent = Buffer.concat([
                                tlv(0x02, SNMP.#intToBer(requestId), 'requestId'),
                                tlv(0x02, SNMP.#intToBer(errorStatus), 'errorStatus'),
                                tlv(0x02, SNMP.#intToBer(errorIndex), 'errorIndex'),
                                tlv(0x30, Buffer.concat(bindBuffers), 'variableBindings')
                            ])
                        }
                        const message: Buffer = tlv(0x30, Buffer.concat([
                            tlv(0x02, SNMP.#intToBer(version), 'version'),
                            tlv(0x04, Buffer.from(community, 'latin1'), 'community'),
                            tlv(pduType, pduContent, 'pdu')
                        ]), 'message')
                        this.writeBytes(0, message)
                    }
                },
                community: {type: 'string', label: 'Community'},
                //SNMPv3 (version 3): everything after msgVersion — msgGlobalData, msgSecurityParameters and
                //msgData (a ScopedPDU or an encrypted one) — kept verbatim. Unset for v1/v2c.
                v3Message: {type: 'string', label: 'SNMPv3 Message', contentEncoding: StringContentEncodingEnum.HEX},
                //Length-octet counts of the message's TLVs (message, version, community, pdu, requestId,
                //errorStatus, errorIndex, variableBindings) not in minimal form; encode writes them back.
                encoding: SNMP.#lengthFormsSchema(['message', 'version', 'community', 'pdu', 'requestId', 'errorStatus', 'errorIndex', 'variableBindings']),
                //The PDU context tag: 0xa0 get-request, 0xa1 get-next-request, 0xa2 get-response,
                //0xa3 set-request, 0xa5 get-bulk-request, 0xa6 inform-request, 0xa7 snmpV2-trap, 0xa8 report.
                pduType: {type: 'integer', label: 'PDU Type', minimum: 0, maximum: 255, default: 0xa0},
                //Verbatim PDU body for non-RFC-3416 PDUs (SNMPv1 Trap 0xa4 / unknown tags). Hidden and
                //empty for the common request/response PDUs, which use the structured fields below.
                pduRaw: {type: 'string', label: 'PDU Body', contentEncoding: StringContentEncodingEnum.HEX, hidden: true},
                requestId: {type: 'integer', label: 'Request ID'},
                errorStatus: {type: 'integer', label: 'Error Status'},
                errorIndex: {type: 'integer', label: 'Error Index'},
                variableBindings: {
                    type: 'array',
                    label: 'Variable Bindings',
                    items: {
                        type: 'object',
                        label: 'Variable Binding',
                        properties: {
                            oid: {type: 'string', label: 'Object Identifier'},
                            valueType: {type: 'integer', label: 'Value Type', minimum: 0, maximum: 255, default: 0x05},
                            value: {type: 'string', label: 'Value', contentEncoding: StringContentEncodingEnum.HEX},
                            //Length-octet counts of this binding's TLVs (binding, oid, value) not in minimal form
                            encoding: SNMP.#lengthFormsSchema(['binding', 'oid', 'value'])
                        }
                    }
                }
            }
        }
    }

    public readonly id: string = 'snmp'

    public readonly name: string = 'Simple Network Management Protocol'

    public readonly nickname: string = 'SNMP'

    //Agent port 161, trap/notification port 162 (both UDP). BER SEQUENCE has no reliable content
    //signature, so this is port-defined (no heuristicFallback).
    public readonly matchKeys: string[] = ['udpport:161', 'udpport:162']

    public match(): boolean {
        return !!this.prevCodecModule && this.prevCodecModule.id === 'udp'
    }

    //A leaf header — nothing demuxes above SNMP.
    public readonly demuxProducers: DemuxProducer[] = []

}
