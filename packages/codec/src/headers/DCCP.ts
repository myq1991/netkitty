import {BaseHeader} from '../abstracts/BaseHeader'
import {ProtocolJSONSchema} from '../schema/ProtocolJSONSchema'
import {ProtocolFieldJSONSchema} from '../schema/ProtocolFieldJSONSchema'
import {DemuxProducer} from '../types/DemuxProducer'
import {BufferToHex} from '../helper/BufferToHex'
import {HexToBuffer} from '../helper/HexToBuffer'
import {BufferToUInt16} from '../helper/BufferToNumber'
import {UInt8ToBuffer, UInt16ToBuffer} from '../helper/NumberToBuffer'
import {InternetChecksum} from '../helper/Checksum'
import {StringContentEncodingEnum} from '../lib/StringContentEncodingEnum'

/**
 * DCCP — Datagram Congestion Control Protocol (RFC 4340), carried directly over IP as protocol 33. The
 * generic header begins with Source Port (2), Destination Port (2), Data Offset (1, in 32-bit words —
 * the length of the whole DCCP header including options), a byte split into CCVal (high 4 bits) and
 * CsCov (low 4 bits), a 2-byte Checksum, and a byte split into Res (3 bits), Type (4 bits — 0 Request,
 * 1 Response, 2 Data, 3 Ack, 4 DataAck, 5 CloseReq, 6 Close, 7 Reset) and X (1 bit, Extended Sequence
 * Numbers). After that byte come the (X-dependent-width) Reserved + Sequence Number and any type-specific
 * fields / options — everything up to Data Offset*4.
 *
 * To sidestep the X sequence-width branch and stay byte-perfect, this codec structures only the fixed
 * 9-byte prefix (ports / data offset / ccval+cscov / checksum / res+type+x) and keeps the remainder of
 * the header — Reserved, the Sequence/Ack numbers, per-type fields and options — verbatim as
 * `headerOptions` hex (bytes 9 .. DataOffset*4). Application data after the header is kept as `payload`
 * hex, bounded by the enclosing IP datagram so an inflated Data Offset can't read past the IP payload.
 * The Checksum and Data Offset are computed on encode when left out (the checksum per RFC 4340 §9, Data
 * Offset from the actual bytes) and written as given otherwise. A well-formed datagram round-trips
 * byte-for-byte.
 */
export class DCCP extends BaseHeader {

    static #schemaCache: ProtocolJSONSchema | undefined

    public get SCHEMA(): ProtocolJSONSchema {
        return (DCCP.#schemaCache ??= DCCP.#buildSchema())
    }

    /**
     * Bytes of DCCP the IP layer below says are available. IPv4 carries a total-length field, so the
     * DCCP payload is (total length - IP header length); IPv6 carries the payload length directly
     * (plen). Mirrors the GRE/OSPF #available() pattern so header-option and payload reads are bounded
     * by the real on-wire length rather than trusting Data Offset alone. Returns the captured remainder
     * when neither IP length is present.
     */
    #available(): number {
        let available: number = this.packet.length - this.startPos
        const prev: any = this.prevCodecModule
        if (prev && prev.id === 'ipv4') {
            const ipPayload: number = prev.instance.length.getValue(0) - prev.length
            if (ipPayload >= 0 && ipPayload < available) available = ipPayload
        } else if (prev && prev.id === 'ipv6') {
            const ipPayload: number = prev.instance.plen.getValue(0)
            if (ipPayload >= 0 && ipPayload < available) available = ipPayload
        }
        return available < 0 ? 0 : available
    }

    /**
     * Header-relative end offset of the DCCP header = Data Offset*4, clamped down to the bytes the IP
     * layer actually made available. Both `headerOptions` (which starts at the fixed 9-byte prefix) and
     * the `payload` split are bounded by this.
     */
    #headerEnd(): number {
        let end: number = this.instance.dataOffset.getValue(0) * 4
        const available: number = this.#available()
        if (end > available) end = available
        if (end < 0) end = 0
        return end
    }

    /**
     * The DCCP checksum (RFC 4340 §9): the Internet checksum of the nearest IP layer's pseudo-header
     * (protocol 33, length = the whole DCCP packet), the DCCP header and the application data Checksum
     * Coverage selects — all of it when CsCov is 0, else the first (CsCov - 1) × 4 bytes after the Data
     * Offset × 4 header, capped at the packet. Called once every field is written, checksum zero.
     * @param record whether to record that there is no IP layer to calculate it over
     * @returns undefined when there is no IP layer beneath
     */
    #calculateChecksum(record: boolean = true): number | undefined {
        const packet: Buffer = this.packet.subarray(this.startPos, this.endPos)
        const pseudoHeader: Buffer | undefined = this.ipPseudoHeader(33, packet.length)
        if (!pseudoHeader) {
            if (record) this.recordError(this.instance.checksum.getPath(), 'Cannot compute DCCP checksum: no IP layer beneath DCCP')
            return undefined
        }
        const cscov: number = this.instance.cscov.getValue(0)
        let covered: number = packet.length
        if (cscov) {
            const coverage: number = (this.instance.dataOffset.getValue(0) + cscov - 1) * 4
            if (coverage < covered) covered = coverage
        }
        return InternetChecksum(pseudoHeader, packet.subarray(0, covered))
    }

    /** A big-endian bit-slice within a single octet at `offset`, read/written in place. */
    static #bitField(name: string, offset: number, bitOffset: number, bitLength: number, label: string): ProtocolFieldJSONSchema {
        const maximum: number = (2 ** bitLength) - 1
        return {
            type: 'integer',
            label: label,
            minimum: 0,
            maximum: maximum,
            decode: function (this: DCCP): void {
                (this.instance as any)[name].setValue(this.readBits(offset, 1, bitOffset, bitLength))
            },
            encode: function (this: DCCP): void {
                const node: any = (this.instance as any)[name]
                let value: number = node.getValue(0)
                if (value > maximum) value = maximum
                if (value < 0) value = 0
                node.setValue(value)
                this.writeBits(offset, 1, bitOffset, bitLength, value)
            }
        }
    }

    static #buildSchema(): ProtocolJSONSchema {
        return {
            type: 'object',
            summary: 'DCCP ${srcPort}→${dstPort} type=${type}',
            properties: {
                srcPort: this.fieldUInt('srcPort', 0, 2, 'Source Port'),
                dstPort: this.fieldUInt('dstPort', 2, 2, 'Destination Port'),
                //Data Offset (32-bit words) = the length of the whole DCCP header incl. options. Honored
                //when supplied (a crafted datagram may lie, warned when the header written is not that
                //long); else derived from the fixed 9-byte prefix
                //plus the verbatim headerOptions bytes, rounded up to a word, and the header is
                //zero-filled up to that word so it is as long as the Data Offset says.
                dataOffset: {
                    type: 'integer',
                    autoCalculated: true,
                    label: 'Data Offset',
                    minimum: 0,
                    maximum: 255,
                    decode: function (this: DCCP): void {
                        this.instance.dataOffset.setValue(this.readBytes(4, 1)[0])
                    },
                    encode: function (this: DCCP): void {
                        //A Request with no header remainder at all (absent, not empty — decode always sets
                        //it) carries X=1 (RFC 4340 §5.1: a Request uses 48-bit sequence numbers) when X is
                        //left out too: Reserved 0, Sequence Number 1 and Service Code 0 (no meaningful
                        //service, §8.1.2) — a 20-octet header, Data Offset 5 — so a layer added with defaults
                        //is a Request Wireshark reads as DCCP.
                        if ([undefined, null].includes(this.instance.headerOptions.getValue()) && this.instance.type.getValue() === 0
                            && [undefined, null, 1].includes(this.instance.x.getValue())) {
                            this.instance.x.setValue(1)
                            this.instance.headerOptions.setValue('00' + '000000000001' + '00000000')
                        }
                        const provided: number | undefined = this.instance.dataOffset.getValue()
                        const given: boolean = provided !== undefined && provided !== null
                        const headerBytes: number = 9 + HexToBuffer(this.instance.headerOptions.getValue('')).length
                        const calculated: number = Math.ceil(headerBytes / 4)
                        let value: number
                        if (given) {
                            value = provided as number
                        } else {
                            value = calculated
                            if (value * 4 > headerBytes) this.writeBytes(headerBytes, Buffer.alloc(value * 4 - headerBytes, 0))
                        }
                        if (value > 255) {
                            this.recordError(this.instance.dataOffset.getPath(), 'Maximum value is 255')
                            value = 255
                        }
                        if (value < 0) value = 0
                        //A payload goes where the given Data Offset puts it: past the prefix and options, the
                        //octets in between stay zero, and zero octets are DCCP Padding options (RFC 4340
                        //§5.8), so what is written is a header as long as given.
                        const padded: boolean = !!this.instance.payload.getValue('') && value * 4 >= headerBytes
                        if (given && !padded) this.warnIfGivenDiffers(this.instance.dataOffset, calculated)
                        this.instance.dataOffset.setValue(value)
                        this.writeBytes(4, UInt8ToBuffer(value))
                    }
                },
                //Byte 5: CCVal (high 4 bits) + CsCov (low 4 bits).
                ccval: this.#bitField('ccval', 5, 0, 4, 'CCVal'),
                cscov: this.#bitField('cscov', 5, 4, 4, 'Checksum Coverage'),
                //Left out, computed once every field is written (#calculateChecksum); a given value is
                //written as given, so a captured datagram round-trips byte-for-byte.
                checksum: {
                    type: 'integer',
                    autoCalculated: true,
                    label: 'Checksum',
                    minimum: 0,
                    maximum: 65535,
                    decode: function (this: DCCP): void {
                        this.instance.checksum.setValue(BufferToUInt16(this.readBytes(6, 2)))
                    },
                    encode: function (this: DCCP): void {
                        const given: boolean = !this.isLeftOut(this.instance.checksum)
                        if (given) {
                            const checksum: number = this.instance.checksum.getValue(0)
                            this.instance.checksum.setValue(checksum)
                            this.writeBytes(6, UInt16ToBuffer(checksum))
                        } else {
                            this.instance.checksum.setValue(0)
                            this.writeBytes(6, UInt16ToBuffer(0))
                        }
                        this.addPostSelfEncodeHandler((): void => {
                            if (given) {
                                const calculated: number | undefined = this.withOctetsZeroed(6, 2, (): number | undefined => this.#calculateChecksum(false))
                                if (calculated !== undefined) this.warnIfGivenDiffers(this.instance.checksum, calculated)
                                return
                            }
                            const checksum: number = this.#calculateChecksum() ?? 0
                            this.instance.checksum.setValue(checksum)
                            this.writeBytes(6, UInt16ToBuffer(checksum))
                        })
                    }
                },
                //Byte 8: Res (3 bits) + Type (4 bits) + X (1 bit, Extended Sequence Numbers).
                res: this.#bitField('res', 8, 0, 3, 'Reserved'),
                //Default 0: a Request, whose header remainder `dataOffset` fills in when left out.
                type: {...this.#bitField('type', 8, 3, 4, 'Type'), default: 0},
                x: this.#bitField('x', 8, 7, 1, 'Extended Sequence Numbers'),
                //Everything after the fixed 9-byte prefix up to Data Offset*4 — Reserved, the
                //(X-dependent) Sequence/Ack numbers, per-type fields and options — kept verbatim so the
                //X sequence-width branch never has to be modelled. Bounded by #headerEnd.
                headerOptions: {
                    type: 'string',
                    label: 'Header Options',
                    contentEncoding: StringContentEncodingEnum.HEX,
                    decode: function (this: DCCP): void {
                        const end: number = this.#headerEnd()
                        this.instance.headerOptions.setValue(end > 9 ? BufferToHex(this.readBytes(9, end - 9)) : '')
                    },
                    encode: function (this: DCCP): void {
                        const headerOptions: string = this.instance.headerOptions.getValue('')
                        if (headerOptions) this.writeBytes(9, HexToBuffer(headerOptions))
                    }
                },
                //Application data after the DCCP header, kept verbatim. Runs from Data Offset*4 to the end
                //of the IP payload (a leaf — DCCP consumes the whole IP datagram, nothing recurses after).
                payload: {
                    type: 'string',
                    label: 'Payload',
                    contentEncoding: StringContentEncodingEnum.HEX,
                    decode: function (this: DCCP): void {
                        const available: number = this.#available()
                        let start: number = this.instance.dataOffset.getValue(0) * 4
                        if (start < 9) start = 9
                        if (start > available) start = available
                        this.instance.payload.setValue(available > start ? BufferToHex(this.readBytes(start, available - start)) : '')
                    },
                    encode: function (this: DCCP): void {
                        const payload: string = this.instance.payload.getValue('')
                        if (!payload) return
                        let start: number = this.instance.dataOffset.getValue(0) * 4
                        if (start < 9) start = 9
                        this.writeBytes(start, HexToBuffer(payload))
                    }
                }
            }
        }
    }

    public readonly id: string = 'dccp'

    public readonly name: string = 'Datagram Congestion Control Protocol'

    public readonly nickname: string = 'DCCP'

    public readonly matchKeys: string[] = ['ipproto:33']

    public match(): boolean {
        //DCCP sits directly on IPv4 (protocol field) or IPv6 (next-header field) with protocol 33, and
        //needs at least the smallest generic header (12 bytes, X=0) of IP payload present.
        if (!this.prevCodecModule) return false
        const protocol: number = this.prevCodecModule.instance.protocol.getValue(0)
        const nextHeader: number = this.prevCodecModule.instance.nxt.getValue(0)
        if (protocol !== 33 && nextHeader !== 33) return false
        return this.#available() >= 12
    }

    //A leaf header — application data is kept verbatim as `payload` hex.
    public readonly demuxProducers: DemuxProducer[] = []

}
