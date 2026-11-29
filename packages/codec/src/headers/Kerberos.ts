import {BaseHeader} from '../abstracts/BaseHeader'
import {ProtocolJSONSchema} from '../schema/ProtocolJSONSchema'
import {DemuxProducer} from '../types/DemuxProducer'
import {BufferToHex} from '../helper/BufferToHex'
import {HexToBuffer} from '../helper/HexToBuffer'
import {BufferToUInt32} from '../helper/BufferToNumber'
import {UInt32ToBuffer} from '../helper/NumberToBuffer'
import {StringContentEncodingEnum} from '../lib/StringContentEncodingEnum'

/**
 * One parsed BER TLV: its tag byte, where its content starts, its length (clamped to the buffer), the
 * offset just past it, the length it declared, and the octets its length field takes.
 */
type BerTLV = {tag: number, contentStart: number, contentLen: number, next: number, declaredLen: number, lengthOctets: number}

/**
 * The set of Kerberos v5 application tags (RFC 4120 §5.4/5.5/5.9): AS-REQ [APPLICATION 10] = 0x6a,
 * AS-REP 0x6b, TGS-REQ 0x6c, TGS-REP 0x6d, AP-REQ 0x6e, AP-REP 0x6f, KRB-ERROR [APPLICATION 30] = 0x7e.
 * (0x6a = 0x60 | 10, 0x7e = 0x60 | 30 — application-class, constructed BER tags.)
 */
const KERBEROS_APP_TAGS: ReadonlySet<number> = new Set([0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x7e])

/**
 * Kerberos v5 (RFC 4120), UDP + TCP port 88. A Kerberos message is a single BER-encoded ASN.1
 * APPLICATION-tagged element: `<appTag> <BER length> <body>`, where the application tag names the
 * message type — 0x6a AS-REQ(10), 0x6b AS-REP(11), 0x6c TGS-REQ(12), 0x6d TGS-REP(13), 0x6e AP-REQ(14),
 * 0x6f AP-REP(15), 0x7e KRB-ERROR(30).
 *
 * Transport framing differs by L4: over UDP the message is the whole datagram (no prefix); over TCP a
 * 4-byte big-endian length prefix (the number of message bytes that follow) precedes it (RFC 4120 §7.2.2).
 * This header detects the transport via prevCodecModule.id and structures accordingly: TCP → recordLength
 * (uint32 BE) then the app-tagged message; UDP → the message directly (recordLength absent).
 *
 * Byte-perfect strategy (minimal slice): structure the application tag (msgType) + the message's BER
 * length, and keep the body verbatim as `body` hex, bounded by the decoded BER length. The BER length is
 * re-derived in minimal definite form on encode (matching what KDCs emit, DER), and the TCP recordLength
 * is honored when supplied else derived as the encoded message length. A message cut short, or with a
 * length encode would not write, records a decode error, and the codec keeps it as raw. Parsing the
 * KDC-REQ / KDC-REP / KRB-ERROR body (pvno, padata, req-body, etc.) is a later enrichment.
 */
export class Kerberos extends BaseHeader {

    static #schemaCache: ProtocolJSONSchema | undefined

    //The KDC-REQ body (RFC 4120 §5.4.1) an AS-REQ encodes when its body is left out, in DER: pvno 5,
    //msg-type 10, req-body {kdc-options 0, cname user, realm EXAMPLE.COM, sname krbtgt/EXAMPLE.COM, till
    //20370913024805Z, nonce 0, etype aes256-cts-hmac-sha1-96}
    static readonly #DEFAULT_AS_REQ_BODY: string = '307aa103020105a20302010aa46e306ca00703050000000000a111300fa003020101a10830061b0475736572a20d1b0b4558414d504c452e434f4da320301ea003020102a11730151b066b72627467741b0b4558414d504c452e434f4da511180f32303337303931333032343830355aa703020100a8053003020112'

    public get SCHEMA(): ProtocolJSONSchema {
        return (Kerberos.#schemaCache ??= Kerberos.#buildSchema())
    }

    // ===== Minimal BER length codec (definite length only) =====

    /** Read one TLV at `pos`; defensive against truncation (always advances, clamps to buffer). */
    static #readTLV(buf: Buffer, pos: number): BerTLV {
        if (pos >= buf.length) return {tag: 0, contentStart: pos, contentLen: 0, next: pos + 1, declaredLen: 0, lengthOctets: 0}
        const tag: number = buf[pos]
        let p: number = pos + 1
        let len: number = p < buf.length ? buf[p] : 0
        let lengthOctets: number = 1
        p += 1
        if (len & 0x80) {
            const lengthBytes: number = len & 0x7f
            lengthOctets += lengthBytes
            len = 0
            for (let i: number = 0; i < lengthBytes; i++) {
                len = len * 256 + (p < buf.length ? buf[p] : 0)
                p += 1
            }
        }
        const contentStart: number = p
        //Clamp the content to what is actually present so a lying length cannot read out of bounds.
        const contentLen: number = Math.min(len, Math.max(0, buf.length - contentStart))
        return {tag: tag, contentStart: contentStart, contentLen: contentLen, next: contentStart + contentLen, declaredLen: len, lengthOctets: lengthOctets}
    }

    /**
     * Why the message `tlv` read off the octets present (`buf`) cannot re-encode as captured, or undefined
     * when it can. Encode writes the minimal definite length (DER, RFC 4120 §5.1.1) and the body, so an
     * indefinite, cut-short or non-minimal length and a body shorter than declared all come back different.
     * @param buf
     * @param tlv
     */
    static #lengthProblem(buf: Buffer, tlv: BerTLV): string | undefined {
        if (buf.length < 2) return 'Truncated Kerberos message: no length octets'
        if (buf[1] === 0x80) return 'Unsupported indefinite length of the Kerberos message'
        if (tlv.contentStart > buf.length) return 'Truncated Kerberos message: length octets cut short'
        if (tlv.contentStart + tlv.declaredLen > buf.length) return `Truncated Kerberos message: ${tlv.declaredLen} octets declared, ${buf.length - tlv.contentStart} present`
        const minimal: number = Kerberos.#encodeLength(tlv.declaredLen).length
        if (tlv.lengthOctets !== minimal) return `Non-minimal length of the Kerberos message: ${tlv.lengthOctets} length octets where ${minimal} do`
        return undefined
    }

    /** Encode a definite length in minimal form (short form < 128, else long form). */
    static #encodeLength(length: number): Buffer {
        if (length < 0x80) return Buffer.from([length])
        const bytes: number[] = []
        let v: number = length
        while (v > 0) {
            bytes.unshift(v & 0xff)
            v = Math.floor(v / 256)
        }
        return Buffer.from([0x80 | bytes.length, ...bytes])
    }

    /** Offset of the app-tagged message within this header: 4 bytes past startPos for TCP, 0 for UDP. */
    #messageOffset(): number {
        return this.prevCodecModule && this.prevCodecModule.id === 'tcp' ? 4 : 0
    }

    static #buildSchema(): ProtocolJSONSchema {
        return {
            type: 'object',
            summary: 'Kerberos msgType=${msgType}',
            properties: {
                //TCP-only 4-byte big-endian length prefix (RFC 4120 §7.2.2): the number of message bytes
                //that follow. Over UDP there is no prefix, so this field decodes/encodes nothing (the
                //transport is detected via prevCodecModule.id). Honored when supplied (a crafted frame may
                //lie); else derived at self-post-encode time as the encoded message length.
                recordLength: {
                    type: 'integer',
                    autoCalculated: true,
                    label: 'Record Length',
                    minimum: 0,
                    maximum: 4294967295,
                    decode: function (this: Kerberos): void {
                        if (!(this.prevCodecModule && this.prevCodecModule.id === 'tcp')) return
                        this.instance.recordLength.setValue(BufferToUInt32(this.readBytes(0, 4)))
                    },
                    encode: function (this: Kerberos): void {
                        if (!(this.prevCodecModule && this.prevCodecModule.id === 'tcp')) return
                        const provided: number | undefined = this.instance.recordLength.getValue()
                        const given: boolean = provided !== undefined && provided !== null
                        if (given) {
                            let value: number = provided as number
                            if (value > 4294967295) {
                                this.recordError(this.instance.recordLength.getPath(), 'Maximum value is 4294967295')
                                value = 4294967295
                            }
                            if (value < 0) {
                                this.recordError(this.instance.recordLength.getPath(), 'Minimum value is 0')
                                value = 0
                            }
                            this.instance.recordLength.setValue(value)
                            this.writeBytes(0, UInt32ToBuffer(value))
                        } else {
                            this.writeBytes(0, UInt32ToBuffer(0))
                        }
                        //Derive after the message bytes have been written: the record length counts
                        //exactly the app-tagged message (everything after this 4-byte prefix).
                        this.addPostSelfEncodeHandler((): void => {
                            const messageLength: number = this.headerLength - 4
                            const value: number = messageLength > 0 ? messageLength : 0
                            if (given) return this.warnIfGivenDiffers(this.instance.recordLength, value)
                            this.instance.recordLength.setValue(value)
                            this.writeBytes(0, UInt32ToBuffer(value))
                        }, 0)
                    }
                },
                //The message-type application tag (0x6a AS-REQ … 0x7e KRB-ERROR). It is the outer BER tag
                //of the message, so it is decoded/re-emitted together with the BER length and body below.
                msgType: {
                    default: 0x6a,
                    type: 'integer',
                    label: 'Message Type',
                    minimum: 0,
                    maximum: 255,
                    decode: function (this: Kerberos): void {
                        const messageOffset: number = this.#messageOffset()
                        const available: number = this.packet.length - this.startPos - messageOffset
                        if (available <= 0) return
                        //Read the tag + BER length header off the octets present (the length unclamped),
                        //then the whole message so headerLength/endPos span exactly this Kerberos message
                        //(the TCP prefix included).
                        const present: Buffer = this.readBytes(messageOffset, available, true)
                        this.instance.msgType.setValue(present[0])
                        const header: BerTLV = Kerberos.#readTLV(present, 0)
                        const total: number = Math.min(header.contentStart + header.declaredLen, available)
                        //Read the full message (non-dry-run) to set headerLength; then split off the body.
                        const message: Buffer = this.readBytes(messageOffset, total > 0 ? total : 0)
                        const tlv: BerTLV = Kerberos.#readTLV(message, 0)
                        this.instance.body.setValue(BufferToHex(message.subarray(tlv.contentStart, tlv.next)))
                        //A message the length and body cannot re-encode as captured is kept as raw by the codec
                        const problem: string | undefined = Kerberos.#lengthProblem(present, header)
                        if (problem) this.recordError(this.instance.body.getPath(), problem)
                    },
                    encode: function (this: Kerberos): void {
                        const messageOffset: number = this.#messageOffset()
                        let msgType: number = this.instance.msgType.getValue(0x6a)
                        if (msgType > 255) {
                            this.recordError(this.instance.msgType.getPath(), 'Maximum value is 255')
                            msgType = 255
                        }
                        if (msgType < 0) {
                            this.recordError(this.instance.msgType.getPath(), 'Minimum value is 0')
                            msgType = 0
                        }
                        this.instance.msgType.setValue(msgType)
                        //Left out, an AS-REQ body is a well-formed KDC-REQ, so a layer built from defaults is a
                        //message a dissector reads. An encode-time default rather than a schema one: it would
                        //otherwise come with every other message type too. Decode always sets the body.
                        const bodyHex: string = this.instance.body.isUndefined() && msgType === 0x6a ? Kerberos.#DEFAULT_AS_REQ_BODY : this.instance.body.getValue('')
                        const body: Buffer = HexToBuffer(bodyHex)
                        const message: Buffer = Buffer.concat([
                            Buffer.from([msgType]),
                            Kerberos.#encodeLength(body.length),
                            body
                        ])
                        this.writeBytes(messageOffset, message)
                    }
                },
                //The message body: everything inside the application tag's BER length, kept verbatim.
                //Emitted by the msgType closure (colocated so the tag + length + body stay symmetric).
                body: {type: 'string', label: 'Body', contentEncoding: StringContentEncodingEnum.HEX}
            }
        }
    }

    public readonly id: string = 'kerberos'

    public readonly name: string = 'Kerberos'

    public readonly nickname: string = 'Kerberos'

    //KDC ports 88 on both UDP and TCP.
    public readonly matchKeys: string[] = ['tcpport:88', 'udpport:88']

    public match(): boolean {
        //Kerberos rides UDP/TCP port 88 (selected via the udpport:88 / tcpport:88 buckets). The signature
        //is port + a Kerberos application tag at the message start, so this stays a port-bucket protocol:
        //matchKeys only, NO heuristicFallback — an application-class BER tag alone is too weak to claim
        //Kerberos off port 88, and non-Kerberos traffic on 88 must fall through to raw. Over TCP the tag
        //sits after the 4-byte record-length prefix; over UDP it is the first byte.
        if (!this.prevCodecModule) return false
        const isTcp: boolean = this.prevCodecModule.id === 'tcp'
        const isUdp: boolean = this.prevCodecModule.id === 'udp'
        if (!isTcp && !isUdp) return false
        const messageOffset: number = isTcp ? 4 : 0
        if (this.packet.length - this.startPos < messageOffset + 2) return false
        const tag: number = this.readBytes(messageOffset, 1, true)[0]
        return KERBEROS_APP_TAGS.has(tag)
    }

    //A leaf header — the KDC-REQ / KDC-REP / KRB-ERROR body is kept verbatim for now.
    public readonly demuxProducers: DemuxProducer[] = []

}
