import {ProtocolJSONSchema} from '../schema/ProtocolJSONSchema'
import {BaseHeader} from '../abstracts/BaseHeader'
import {StringContentEncodingEnum} from '../lib/StringContentEncodingEnum'
import {BufferToIPv4} from '../helper/BufferToIP'
import {IPv4ToBuffer} from '../helper/IPToBuffer'
import {BufferToHex} from '../helper/BufferToHex'
import {BufferToUInt8, BufferToUInt16} from '../helper/BufferToNumber'
import {UInt8ToBuffer, UInt16ToBuffer} from '../helper/NumberToBuffer'
import {InternetChecksum} from '../helper/Checksum'
import {DemuxProducer} from '../types/DemuxProducer'

/**
 * OSPF — Open Shortest Path First (OSPFv2, RFC 2328), carried directly on IP as protocol 89. This codec
 * decodes the 24-octet common header: an 8-bit Version (`version`, offset 0), an 8-bit Message Type
 * (`type`, offset 1; 1 Hello, 2 Database Description, 3 LS Request, 4 LS Update, 5 LS Ack), a 16-bit
 * Packet Length (`packetLength`, offset 2), the Source Router ID (`routerId`, IPv4, offset 4), the Area
 * ID (`areaId`, IPv4, offset 8), a 16-bit Checksum (`checksum`, offset 12), a 16-bit Auth Type (`auType`,
 * offset 14) and the 8-octet Authentication field (`auth`, hex, offset 16). Packet Length and Checksum
 * are computed on encode when left out and written as given otherwise.
 *
 * For a Hello (type 1) the body is decoded field-by-field: Network Mask (offset 24), 16-bit Hello Interval
 * (offset 28), 8-bit Options (offset 30), 8-bit Router Priority (offset 31), 32-bit Router Dead Interval
 * (offset 32), Designated and Backup Designated Routers (IPv4, offsets 36 and 40), then the Active
 * Neighbors list (4-octet Router IDs from offset 44 onward). For all other types the payload is kept
 * verbatim as `rawBody` hex from offset 24. Both are bounded by min(Packet Length, the bytes the IP layer
 * below actually made available) and never below the 24-octet header, so a lying length field can't read
 * past the real IP payload. match() fires on IPv4 protocol 89 or IPv6 Next Header 89 with Version 2 and a
 * full common header present; Version 3 on the same protocol number is OSPFv3, a separate header.
 */
export class OSPF extends BaseHeader {

    /**
     * Bytes of OSPF the IP layer below carries. Decode cuts the packet view at the end the nearest IP
     * layer's own length gives (BaseHeader.payloadEnd), so this is what remains of it — also behind AH
     * or an IPv6 extension header, where the layer right below has no length of its own. The body decode
     * is bounded by it rather than by the OSPF length field alone (which a malformed packet may overstate).
     * @private
     */
    #available(): number {
        const available: number = this.packet.length - this.startPos
        return available < 0 ? 0 : available
    }

    /**
     * Header-relative end offset of the OSPF packet body: the OSPF length field, clamped down to the
     * bytes the IP layer actually made available (#available). Never less than the 24-byte common
     * header. Both the Hello neighbour list and the raw-body fallback are bounded by this.
     * @private
     */
    #bodyEnd(): number {
        let end: number = this.instance.packetLength.getValue(0)
        const available: number = this.#available()
        if (available && available < end) end = available
        if (end < 24) end = 24
        return end
    }

    /**
     * The OSPFv2 checksum (RFC 2328 §A.3.1): the Internet checksum of the whole packet except the 64-bit
     * Authentication field (bytes 16-23). With cryptographic authentication (AuType 2) the checksum is
     * not calculated and is 0 (§D.4.3). Called once every field is written, with the checksum still zero.
     * @private
     */
    #calculateChecksum(): number {
        const auType: number = this.instance.auType.getValue(0)
        if (auType === 2) return 0
        const packet: Buffer = this.packet.subarray(this.startPos, this.endPos)
        return InternetChecksum(packet.subarray(0, 16), packet.subarray(24))
    }

    static #schemaCache: ProtocolJSONSchema | undefined

    //Class-cached SCHEMA (field closures are plain functions taking dynamic `this` via .call(this)).
    public get SCHEMA(): ProtocolJSONSchema {
        return (OSPF.#schemaCache ??= OSPF.#buildSchema())
    }

    static #buildSchema(): ProtocolJSONSchema {
        return {
            type: 'object',
            summary: 'OSPF type=${type} rid=${routerId}',
            properties: {
                //==== Common header (24 bytes, RFC 2328 §A.3.1) ====
                //Default 2, what match() requires. Version 3 is still written in the OSPFv2 layout given
                //here, with a warning: OSPFv3 (RFC 5340) has its own header and checksum, see OSPFv3.
                version: {
                    type: 'integer',
                    label: 'Version',
                    minimum: 0,
                    maximum: 255,
                    default: 2,
                    decode: function (this: OSPF): void {
                        this.instance.version.setValue(BufferToUInt8(this.readBytes(0, 1)))
                    },
                    encode: function (this: OSPF): void {
                        const version: number = this.instance.version.getValue(2)
                        this.instance.version.setValue(version)
                        this.writeBytes(0, UInt8ToBuffer(version))
                        if (version === 3) this.recordError(this.instance.version.getPath(), 'Version 3 is OSPFv3, whose header and checksum differ from OSPFv2: encode it as \'ospfv3\'. This layer writes the OSPFv2 layout')
                    }
                },
                type: this.fieldUInt('type', 1, 1, 'Message Type'),
                //The whole OSPF packet including this header; left out, the bytes actually written, filled
                //once every field is encoded (before the checksum); a given value is written as given.
                packetLength: {
                    type: 'integer',
                    autoCalculated: true,
                    label: 'Packet Length',
                    minimum: 0,
                    maximum: 65535,
                    decode: function (this: OSPF): void {
                        this.instance.packetLength.setValue(BufferToUInt16(this.readBytes(2, 2)))
                    },
                    encode: function (this: OSPF): void {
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
                routerId: {
                    type: 'string',
                    label: 'Source Router ID',
                    minLength: 7,
                    maxLength: 15,
                    contentEncoding: StringContentEncodingEnum.IPv4,
                    decode: function (this: OSPF): void {
                        this.instance.routerId.setValue(BufferToIPv4(this.readBytes(4, 4)))
                    },
                    encode: function (this: OSPF): void {
                        const routerId: string = this.instance.routerId.getValue('0.0.0.0', (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                        this.instance.routerId.setValue(routerId)
                        this.writeBytes(4, IPv4ToBuffer(routerId))
                    }
                },
                areaId: {
                    type: 'string',
                    label: 'Area ID',
                    minLength: 7,
                    maxLength: 15,
                    contentEncoding: StringContentEncodingEnum.IPv4,
                    decode: function (this: OSPF): void {
                        this.instance.areaId.setValue(BufferToIPv4(this.readBytes(8, 4)))
                    },
                    encode: function (this: OSPF): void {
                        const areaId: string = this.instance.areaId.getValue('0.0.0.0', (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                        this.instance.areaId.setValue(areaId)
                        this.writeBytes(8, IPv4ToBuffer(areaId))
                    }
                },
                //Left out, computed after the Packet Length once every field is written
                //(#calculateChecksum); a given value is written as given.
                checksum: {
                    type: 'integer',
                    autoCalculated: true,
                    label: 'Checksum',
                    minimum: 0,
                    maximum: 65535,
                    decode: function (this: OSPF): void {
                        this.instance.checksum.setValue(BufferToUInt16(this.readBytes(12, 2)))
                    },
                    encode: function (this: OSPF): void {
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
                            if (given) return this.warnIfGivenDiffers(this.instance.checksum, this.withOctetsZeroed(12, 2, (): number => this.#calculateChecksum()))
                            const checksum: number = this.#calculateChecksum()
                            this.instance.checksum.setValue(checksum)
                            this.writeBytes(12, UInt16ToBuffer(checksum))
                        }, 2)
                    }
                },
                auType: this.fieldUInt('auType', 14, 2, 'Auth Type'),
                auth: {
                    type: 'string',
                    label: 'Authentication',
                    minLength: 0,
                    maxLength: 16,
                    contentEncoding: StringContentEncodingEnum.HEX,
                    decode: function (this: OSPF): void {
                        this.instance.auth.setValue(BufferToHex(this.readBytes(16, 8)))
                    },
                    encode: function (this: OSPF): void {
                        const auth: string = this.instance.auth.getValue('0000000000000000')
                        this.instance.auth.setValue(auth)
                        this.writeBytes(16, Buffer.from(auth, 'hex'))
                    }
                },
                //==== Hello body (RFC 2328 §A.3.2), decoded only for type 1 ====
                hello: {
                    type: 'object',
                    label: 'Hello Packet',
                    properties: {
                        networkMask: {
                            type: 'string',
                            label: 'Network Mask',
                            minLength: 7,
                            maxLength: 15,
                            contentEncoding: StringContentEncodingEnum.IPv4,
                            decode: function (this: OSPF): void {
                                const type: number = this.instance.type.getValue(0)
                                if (type !== 1) return
                                this.instance.hello.networkMask.setValue(BufferToIPv4(this.readBytes(24, 4)))
                            },
                            encode: function (this: OSPF): void {
                                const type: number = this.instance.type.getValue(0)
                                if (type !== 1) return
                                const networkMask: string = this.instance.hello.networkMask.getValue('0.0.0.0')
                                this.instance.hello.networkMask.setValue(networkMask)
                                this.writeBytes(24, IPv4ToBuffer(networkMask))
                            }
                        },
                        helloInterval: {
                            type: 'integer',
                            label: 'Hello Interval',
                            minimum: 0,
                            maximum: 65535,
                            decode: function (this: OSPF): void {
                                const type: number = this.instance.type.getValue(0)
                                if (type !== 1) return
                                this.instance.hello.helloInterval.setValue(this.readBits(28, 2, 0, 16))
                            },
                            encode: function (this: OSPF): void {
                                const type: number = this.instance.type.getValue(0)
                                if (type !== 1) return
                                const helloInterval: number = this.instance.hello.helloInterval.getValue(0)
                                this.instance.hello.helloInterval.setValue(helloInterval)
                                this.writeBits(28, 2, 0, 16, helloInterval)
                            }
                        },
                        options: {
                            type: 'integer',
                            label: 'Options',
                            minimum: 0,
                            maximum: 255,
                            decode: function (this: OSPF): void {
                                const type: number = this.instance.type.getValue(0)
                                if (type !== 1) return
                                this.instance.hello.options.setValue(this.readBits(30, 1, 0, 8))
                            },
                            encode: function (this: OSPF): void {
                                const type: number = this.instance.type.getValue(0)
                                if (type !== 1) return
                                const options: number = this.instance.hello.options.getValue(0)
                                this.instance.hello.options.setValue(options)
                                this.writeBits(30, 1, 0, 8, options)
                            }
                        },
                        routerPriority: {
                            type: 'integer',
                            label: 'Router Priority',
                            minimum: 0,
                            maximum: 255,
                            decode: function (this: OSPF): void {
                                const type: number = this.instance.type.getValue(0)
                                if (type !== 1) return
                                this.instance.hello.routerPriority.setValue(this.readBits(31, 1, 0, 8))
                            },
                            encode: function (this: OSPF): void {
                                const type: number = this.instance.type.getValue(0)
                                if (type !== 1) return
                                const routerPriority: number = this.instance.hello.routerPriority.getValue(0)
                                this.instance.hello.routerPriority.setValue(routerPriority)
                                this.writeBits(31, 1, 0, 8, routerPriority)
                            }
                        },
                        routerDeadInterval: {
                            type: 'integer',
                            label: 'Router Dead Interval',
                            minimum: 0,
                            maximum: 4294967295,
                            decode: function (this: OSPF): void {
                                const type: number = this.instance.type.getValue(0)
                                if (type !== 1) return
                                this.instance.hello.routerDeadInterval.setValue(this.readBits(32, 4, 0, 32))
                            },
                            encode: function (this: OSPF): void {
                                const type: number = this.instance.type.getValue(0)
                                if (type !== 1) return
                                const routerDeadInterval: number = this.instance.hello.routerDeadInterval.getValue(0)
                                this.instance.hello.routerDeadInterval.setValue(routerDeadInterval)
                                this.writeBits(32, 4, 0, 32, routerDeadInterval)
                            }
                        },
                        designatedRouter: {
                            type: 'string',
                            label: 'Designated Router',
                            minLength: 7,
                            maxLength: 15,
                            contentEncoding: StringContentEncodingEnum.IPv4,
                            decode: function (this: OSPF): void {
                                const type: number = this.instance.type.getValue(0)
                                if (type !== 1) return
                                this.instance.hello.designatedRouter.setValue(BufferToIPv4(this.readBytes(36, 4)))
                            },
                            encode: function (this: OSPF): void {
                                const type: number = this.instance.type.getValue(0)
                                if (type !== 1) return
                                const designatedRouter: string = this.instance.hello.designatedRouter.getValue('0.0.0.0')
                                this.instance.hello.designatedRouter.setValue(designatedRouter)
                                this.writeBytes(36, IPv4ToBuffer(designatedRouter))
                            }
                        },
                        backupDesignatedRouter: {
                            type: 'string',
                            label: 'Backup Designated Router',
                            minLength: 7,
                            maxLength: 15,
                            contentEncoding: StringContentEncodingEnum.IPv4,
                            decode: function (this: OSPF): void {
                                const type: number = this.instance.type.getValue(0)
                                if (type !== 1) return
                                this.instance.hello.backupDesignatedRouter.setValue(BufferToIPv4(this.readBytes(40, 4)))
                            },
                            encode: function (this: OSPF): void {
                                const type: number = this.instance.type.getValue(0)
                                if (type !== 1) return
                                const backupDesignatedRouter: string = this.instance.hello.backupDesignatedRouter.getValue('0.0.0.0')
                                this.instance.hello.backupDesignatedRouter.setValue(backupDesignatedRouter)
                                this.writeBytes(40, IPv4ToBuffer(backupDesignatedRouter))
                            }
                        },
                        neighbors: {
                            type: 'array',
                            label: 'Active Neighbors',
                            items: {
                                type: 'string',
                                minLength: 7,
                                maxLength: 15,
                                contentEncoding: StringContentEncodingEnum.IPv4
                            },
                            //Neighbour Router IDs run from the end of the fixed Hello fields (offset 44)
                            //to the OSPF packet length, 4 bytes each. Bounded by #bodyEnd so a corrupt
                            //length field can't read past the IP payload.
                            decode: function (this: OSPF): void {
                                const type: number = this.instance.type.getValue(0)
                                if (type !== 1) return
                                const end: number = this.#bodyEnd()
                                const neighbors: string[] = []
                                let offset: number = 44
                                while (offset + 4 <= end) {
                                    neighbors.push(BufferToIPv4(this.readBytes(offset, 4)))
                                    offset += 4
                                }
                                this.instance.hello.neighbors.setValue(neighbors)
                            },
                            encode: function (this: OSPF): void {
                                const type: number = this.instance.type.getValue(0)
                                if (type !== 1) return
                                const neighbors: string[] | undefined = this.instance.hello.neighbors.getValue()
                                if (!neighbors) return
                                let offset: number = 44
                                neighbors.forEach((neighbor: string): void => {
                                    this.writeBytes(offset, IPv4ToBuffer(neighbor))
                                    offset += 4
                                })
                            }
                        }
                    }
                },
                //==== Raw body fallback for types 2-5 (DD / LS Request / LS Update / LS Ack) ====
                //Kept verbatim (like SNMP pduRaw), byte-perfect. Bounded by #bodyEnd.
                rawBody: {
                    type: 'string',
                    label: 'Body',
                    minLength: 0,
                    contentEncoding: StringContentEncodingEnum.HEX,
                    decode: function (this: OSPF): void {
                        const type: number = this.instance.type.getValue(0)
                        if (type === 1) return
                        const end: number = this.#bodyEnd()
                        if (end <= 24) return
                        this.instance.rawBody.setValue(BufferToHex(this.readBytes(24, end - 24)))
                    },
                    encode: function (this: OSPF): void {
                        const type: number = this.instance.type.getValue(0)
                        if (type === 1) return
                        if (this.instance.rawBody.isUndefined()) return
                        this.writeBytes(24, Buffer.from(this.instance.rawBody.getValue(''), 'hex'))
                    }
                }
            }
        }
    }

    public readonly id: string = 'ospf'

    public readonly matchKeys: string[] = ['ipproto:89']

    public readonly name: string = 'Open Shortest Path First'

    public readonly nickname: string = 'OSPF'

    //A leaf header (OSPF LSA bodies are decoded inline / kept as rawBody).
    public readonly demuxProducers: DemuxProducer[] = []

    public match(): boolean {
        if (!this.prevCodecModule) return false
        //OSPF sits directly on IP (protocol 89). Accept the demux value from either the IPv4
        //protocol field or the IPv6 next-header field, and require at least a full 24-byte common
        //header of IP payload to be present. Version 2 only: version 3 on protocol 89 is the separate
        //OSPFv3 header.
        const protocol: number = this.prevCodecModule.instance.protocol.getValue(0)
        const nextHeader: number = this.prevCodecModule.instance.nxt.getValue(0)
        if (protocol !== 89 && nextHeader !== 89) return false
        if (this.#available() < 24) return false
        return this.readBytes(0, 1, true)[0] === 2
    }

}
