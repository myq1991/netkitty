import {ProtocolJSONSchema} from '../schema/ProtocolJSONSchema'
import {ProtocolFieldJSONSchema} from '../schema/ProtocolFieldJSONSchema'
import {BaseHeader} from '../abstracts/BaseHeader'
import {StringContentEncodingEnum} from '../lib/StringContentEncodingEnum'
import {BufferToIPv4} from '../helper/BufferToIP'
import {IPv4ToBuffer} from '../helper/IPToBuffer'
import {BufferToHex} from '../helper/BufferToHex'
import {BufferToUInt16} from '../helper/BufferToNumber'
import {UInt16ToBuffer} from '../helper/NumberToBuffer'
import {InternetChecksum} from '../helper/Checksum'
import {DemuxProducer} from '../types/DemuxProducer'
import {CodecModule} from '../types/CodecModule'

/**
 * OSPFv3 — Open Shortest Path First for IPv6 (RFC 5340), carried on IPv6 as Next Header 89 (the same
 * protocol number as OSPFv2, told apart by the Version octet). This codec decodes the 16-octet common
 * header (RFC 5340 §A.3.1): an 8-bit Version (`version`, offset 0, 3), an 8-bit Message Type (`type`,
 * offset 1; 1 Hello, 2 Database Description, 3 LS Request, 4 LS Update, 5 LS Ack), a 16-bit Packet Length
 * (`packetLength`, offset 2), the Router ID (`routerId`, offset 4) and Area ID (`areaId`, offset 8) in
 * dotted-quad form, a 16-bit Checksum (`checksum`, offset 12), an 8-bit Instance ID (`instanceId`, offset
 * 14) and a Reserved octet (`reserved`, hex, offset 15). Unlike OSPFv2 there is no authentication in the
 * header (RFC 4552 IPsec, or the RFC 7166 trailer after the packet, does that job). Packet Length and
 * Checksum are computed on encode when left out and written as given otherwise; the checksum is the
 * Internet checksum of the whole packet with the IPv6 pseudo-header prepended, its Upper-Layer Packet
 * Length being the Packet Length field (§A.3.1).
 *
 * For a Hello (type 1, §A.3.2) the body is decoded field by field: Interface ID (offset 16), Router
 * Priority (offset 20), the 24-bit Options (offset 21; V6 0x01, E 0x02, MC 0x04, N 0x08, R 0x10, DC 0x20,
 * AF 0x100, L 0x200, AT 0x400), Hello Interval and Router Dead Interval (16 bits each, offsets 24 and 26),
 * Designated and Backup Designated Router IDs (offsets 28 and 32), then the Router IDs of the neighbours
 * (4 octets each from offset 36). Built from defaults, a Hello carries priority 1, Options V6|E|R, hello
 * interval 10 and dead interval 40. For all other types the body is kept verbatim as `rawBody` hex from
 * offset 16. Both are bounded by min(Packet Length, the end of the IPv6 payload) and never below the
 * 16-octet header, so a lying length can't read past the real IP payload. match() fires on Next Header
 * 89 with an IPv6 layer beneath (directly, or behind AH / an extension header), Version 3 and a full
 * common header present.
 */
export class OSPFv3 extends BaseHeader {

    /**
     * Bytes of OSPFv3 the IPv6 layer beneath says are available: up to the end of its payload (Payload
     * Length after its 40-octet header), so AH or an extension header in between is accounted for. The
     * captured remainder when there is no Payload Length to go by.
     * @private
     */
    #available(): number {
        let available: number = this.packet.length - this.startPos
        const ip: CodecModule | undefined = this.nearestIPModule()
        if (ip && ip.id === 'ipv6') {
            const payloadLength: number = ip.instance.plen.getValue(0)
            const ipPayloadEnd: number = ip.startPos + ip.length + payloadLength - this.startPos
            if (payloadLength > 0 && ipPayloadEnd < available) available = ipPayloadEnd
        }
        return available < 0 ? 0 : available
    }

    /**
     * Header-relative end offset of the OSPFv3 packet body: the Packet Length field, clamped down to the
     * bytes the IPv6 layer made available (#available). Never less than the 16-octet common header. Both
     * the Hello neighbour list and the raw-body fallback are bounded by this.
     * @private
     */
    #bodyEnd(): number {
        let end: number = this.instance.packetLength.getValue(0)
        const available: number = this.#available()
        if (available < end) end = available
        if (end < 16) end = 16
        return end
    }

    /** Whether this is a Hello (type 1), whose body is decoded field by field. */
    #isHello(): boolean {
        const type: number = this.instance.type.getValue(0)
        return type === 1
    }

    /**
     * The OSPFv3 checksum (RFC 5340 §A.3.1): the Internet checksum of the whole packet with the IPv6
     * pseudo-header (Next Header 89, Upper-Layer Packet Length = the Packet Length field) prepended.
     * Called once every field is written, with the checksum zero.
     * @param record whether to record that there is no usable IPv6 layer to calculate it over
     * @returns undefined when there is no usable IPv6 layer beneath
     * @private
     */
    #calculateChecksum(record: boolean = true): number | undefined {
        const ip: CodecModule | undefined = this.nearestIPModule()
        if (!ip || ip.id !== 'ipv6') {
            if (record) this.recordError(this.instance.checksum.getPath(), 'Cannot compute OSPFv3 checksum: no IPv6 layer beneath OSPFv3')
            return undefined
        }
        const pseudoHeader: Buffer | undefined = this.ipPseudoHeader(89, this.instance.packetLength.getValue(0))
        if (!pseudoHeader) {
            if (record) this.recordError(this.instance.checksum.getPath(), 'Cannot compute OSPFv3 checksum: the IPv6 addresses beneath are unusable')
            return undefined
        }
        return InternetChecksum(pseudoHeader, this.packet.subarray(this.startPos, this.endPos))
    }

    static #schemaCache: ProtocolJSONSchema | undefined

    //Class-cached SCHEMA (field closures are plain functions taking dynamic `this` via .call(this)).
    public get SCHEMA(): ProtocolJSONSchema {
        return (OSPFv3.#schemaCache ??= OSPFv3.#buildSchema())
    }

    /**
     * An unsigned big-endian Hello field of `byteLength` octets at `offset`, decoded and encoded only for
     * a Hello (type 1). Left out, it is `defaultValue` (also the schema default).
     * @private
     */
    static #helloUInt(name: string, offset: number, byteLength: number, label: string, defaultValue: number): ProtocolFieldJSONSchema {
        return {
            type: 'integer',
            label: label,
            minimum: 0,
            maximum: 2 ** (byteLength * 8) - 1,
            default: defaultValue,
            decode: function (this: OSPFv3): void {
                if (!this.#isHello()) return
                (this.instance.hello as any)[name].setValue(this.readBits(offset, byteLength, 0, byteLength * 8))
            },
            encode: function (this: OSPFv3): void {
                if (!this.#isHello()) return
                const value: number = (this.instance.hello as any)[name].getValue(defaultValue)
                ;(this.instance.hello as any)[name].setValue(value)
                this.writeBits(offset, byteLength, 0, byteLength * 8, value)
            }
        }
    }

    /**
     * A Router ID of the Hello body (dotted quad) at `offset`, decoded and encoded only for a Hello
     * (type 1). Left out, it is 0.0.0.0 (none).
     * @private
     */
    static #helloRouterId(name: string, offset: number, label: string): ProtocolFieldJSONSchema {
        return {
            type: 'string',
            label: label,
            minLength: 7,
            maxLength: 15,
            contentEncoding: StringContentEncodingEnum.IPv4,
            decode: function (this: OSPFv3): void {
                if (!this.#isHello()) return
                (this.instance.hello as any)[name].setValue(BufferToIPv4(this.readBytes(offset, 4)))
            },
            encode: function (this: OSPFv3): void {
                if (!this.#isHello()) return
                const routerId: string = (this.instance.hello as any)[name].getValue('0.0.0.0')
                ;(this.instance.hello as any)[name].setValue(routerId)
                this.writeBytes(offset, IPv4ToBuffer(routerId))
            }
        }
    }

    static #buildSchema(): ProtocolJSONSchema {
        return {
            type: 'object',
            summary: 'OSPFv3 type=${type} rid=${routerId}',
            properties: {
                //==== Common header (16 bytes, RFC 5340 §A.3.1) ====
                //Default 3, what match() requires.
                version: {...this.fieldUInt('version', 0, 1, 'Version'), default: 3},
                type: {...this.fieldUInt('type', 1, 1, 'Message Type'), default: 1},
                //The whole OSPFv3 packet including this header; left out, the bytes actually written, filled
                //once every field is encoded (before the checksum); a given value is written as given.
                packetLength: {
                    type: 'integer',
                    autoCalculated: true,
                    label: 'Packet Length',
                    minimum: 0,
                    maximum: 65535,
                    decode: function (this: OSPFv3): void {
                        this.instance.packetLength.setValue(BufferToUInt16(this.readBytes(2, 2)))
                    },
                    encode: function (this: OSPFv3): void {
                        const given: boolean = !this.isLeftOut(this.instance.packetLength)
                        if (given) {
                            const packetLength: number = this.instance.packetLength.getValue(0)
                            this.instance.packetLength.setValue(packetLength)
                            this.writeBytes(2, UInt16ToBuffer(packetLength))
                        } else {
                            this.instance.packetLength.setValue(0)
                            this.writeBytes(2, UInt16ToBuffer(0))
                        }
                        this.addPostSelfEncodeHandler((): void => {
                            if (given) return this.warnIfGivenDiffers(this.instance.packetLength, this.length)
                            this.instance.packetLength.setValue(this.length)
                            this.writeBytes(2, UInt16ToBuffer(this.length))
                        }, 1)
                    }
                },
                routerId: this.fieldIPv4('routerId', 4, 'Router ID'),
                areaId: this.fieldIPv4('areaId', 8, 'Area ID'),
                //Left out, computed after the Packet Length once every field is written
                //(#calculateChecksum); a given value is written as given.
                checksum: {
                    type: 'integer',
                    autoCalculated: true,
                    label: 'Checksum',
                    minimum: 0,
                    maximum: 65535,
                    decode: function (this: OSPFv3): void {
                        this.instance.checksum.setValue(BufferToUInt16(this.readBytes(12, 2)))
                    },
                    encode: function (this: OSPFv3): void {
                        const given: boolean = !this.isLeftOut(this.instance.checksum)
                        if (given) {
                            const checksum: number = this.instance.checksum.getValue(0)
                            this.instance.checksum.setValue(checksum)
                            this.writeBytes(12, UInt16ToBuffer(checksum))
                        } else {
                            this.instance.checksum.setValue(0)
                            this.writeBytes(12, UInt16ToBuffer(0))
                        }
                        this.addPostSelfEncodeHandler((): void => {
                            if (given) {
                                const calculated: number | undefined = this.withOctetsZeroed(12, 2, (): number | undefined => this.#calculateChecksum(false))
                                if (calculated !== undefined) this.warnIfGivenDiffers(this.instance.checksum, calculated)
                                return
                            }
                            const checksum: number = this.#calculateChecksum() ?? 0
                            this.instance.checksum.setValue(checksum)
                            this.writeBytes(12, UInt16ToBuffer(checksum))
                        }, 2)
                    }
                },
                //Distinguishes OSPFv3 instances on one link; 0 is the base IPv6 unicast instance.
                instanceId: {...this.fieldUInt('instanceId', 14, 1, 'Instance ID'), default: 0},
                //0 on transmit; kept verbatim so a non-canonical packet still round-trips.
                reserved: this.fieldHex('reserved', 15, 1, 'Reserved'),
                //==== Hello body (RFC 5340 §A.3.2), decoded only for type 1 ====
                hello: {
                    type: 'object',
                    label: 'Hello Packet',
                    properties: {
                        interfaceId: this.#helloUInt('interfaceId', 16, 4, 'Interface ID', 0),
                        routerPriority: this.#helloUInt('routerPriority', 20, 1, 'Router Priority', 1),
                        //24 bits, RFC 5340 §A.2: V6 0x01, E 0x02, MC 0x04, N 0x08, R 0x10, DC 0x20, plus
                        //AF 0x100 (RFC 5838), L 0x200 (RFC 5613), AT 0x400 (RFC 7166). Default V6|E|R.
                        options: this.#helloUInt('options', 21, 3, 'Options', 0x13),
                        helloInterval: this.#helloUInt('helloInterval', 24, 2, 'Hello Interval', 10),
                        routerDeadInterval: this.#helloUInt('routerDeadInterval', 26, 2, 'Router Dead Interval', 40),
                        designatedRouter: this.#helloRouterId('designatedRouter', 28, 'Designated Router ID'),
                        backupDesignatedRouter: this.#helloRouterId('backupDesignatedRouter', 32, 'Backup Designated Router ID'),
                        neighbors: {
                            type: 'array',
                            label: 'Neighbor IDs',
                            items: {
                                type: 'string',
                                minLength: 7,
                                maxLength: 15,
                                contentEncoding: StringContentEncodingEnum.IPv4
                            },
                            //Neighbour Router IDs run from the end of the fixed Hello fields (offset 36)
                            //to the Packet Length, 4 bytes each. Bounded by #bodyEnd so a corrupt length
                            //field can't read past the IPv6 payload.
                            decode: function (this: OSPFv3): void {
                                if (!this.#isHello()) return
                                const end: number = this.#bodyEnd()
                                const neighbors: string[] = []
                                for (let offset: number = 36; offset + 4 <= end; offset += 4) neighbors.push(BufferToIPv4(this.readBytes(offset, 4)))
                                this.instance.hello.neighbors.setValue(neighbors)
                            },
                            encode: function (this: OSPFv3): void {
                                if (!this.#isHello()) return
                                const neighbors: string[] = this.instance.hello.neighbors.getValue([])
                                neighbors.forEach((neighbor: string, i: number): void => this.writeBytes(36 + i * 4, IPv4ToBuffer(neighbor)))
                            }
                        }
                    }
                },
                //==== Raw body for types 2-5 (DD / LS Request / LS Update / LS Ack) ====
                //Kept verbatim, byte-perfect. Bounded by #bodyEnd.
                rawBody: {
                    type: 'string',
                    label: 'Body',
                    minLength: 0,
                    contentEncoding: StringContentEncodingEnum.HEX,
                    decode: function (this: OSPFv3): void {
                        if (this.#isHello()) return
                        const end: number = this.#bodyEnd()
                        if (end <= 16) return
                        this.instance.rawBody.setValue(BufferToHex(this.readBytes(16, end - 16)))
                    },
                    encode: function (this: OSPFv3): void {
                        if (this.#isHello()) return
                        if (this.instance.rawBody.isUndefined()) return
                        this.writeBytes(16, Buffer.from(this.instance.rawBody.getValue(''), 'hex'))
                    }
                }
            }
        }
    }

    public readonly id: string = 'ospfv3'

    public readonly matchKeys: string[] = ['ipproto:89']

    //RFC 5340 runs over IPv6; OSPFv3 over IPv4 (RFC 7949) is not supported.
    public readonly ipVersions: number[] = [6]

    public readonly name: string = 'Open Shortest Path First version 3'

    public readonly nickname: string = 'OSPFv3'

    //A leaf header (LSA bodies are kept as rawBody).
    public readonly demuxProducers: DemuxProducer[] = []

    public match(): boolean {
        if (!this.prevCodecModule) return false
        //OSPFv3 runs over IPv6 (RFC 5340): Next Header 89 from the IPv6 header itself or from AH / an
        //extension header after it, with an IPv6 layer beneath. Version 3 tells it from OSPFv2, which
        //shares the protocol number; a full 16-octet common header must be present.
        const nextHeader: number = this.prevCodecModule.instance.nxt.getValue(0)
        if (nextHeader !== 89) return false
        const ip: CodecModule | undefined = this.nearestIPModule()
        if (!ip || ip.id !== 'ipv6') return false
        if (this.#available() < 16) return false
        return this.readBytes(0, 1, true)[0] === 3
    }

}
