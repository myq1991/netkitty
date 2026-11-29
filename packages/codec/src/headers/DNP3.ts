import {BaseHeader} from '../abstracts/BaseHeader'
import {ProtocolJSONSchema} from '../schema/ProtocolJSONSchema'
import {ProtocolFieldJSONSchema} from '../schema/ProtocolFieldJSONSchema'
import {DemuxProducer} from '../types/DemuxProducer'
import {BufferToHex} from '../helper/BufferToHex'
import {HexToBuffer} from '../helper/HexToBuffer'
import {StringContentEncodingEnum} from '../lib/StringContentEncodingEnum'
import {BufferToUInt8} from '../helper/BufferToNumber'
import {UInt8ToBuffer} from '../helper/NumberToBuffer'
import {Crc16Dnp} from '../helper/Crc'

/** The data-block region of one frame, de-blocked: the data octets and every fault found doing so. */
type DataBlocks = {region: Buffer, userData: Buffer, faults: string[]}

/**
 * DNP3 — Distributed Network Protocol 3 (IEEE 1815), a SCADA protocol common in electric/water
 * utilities, on TCP/UDP port 20000. Each frame begins with a 10-byte Data Link Layer header: the start
 * bytes 0x0564, a Length (count of the octets from Control through the user data, excluding CRCs), a
 * Control octet (DIR / PRM / FCB / FCV(or DFC) / 4-bit Function Code), a little-endian Destination and
 * Source address, and a header CRC. The user data that follows is carried in blocks of up to 16 octets
 * each with its own trailing 2-byte CRC.
 *
 * This codec decodes the link header structurally and carries the data-block region in one of two hex
 * fields. `userData` is the user data with the block CRCs removed (transport header + application data,
 * not decoded further: reassembling the transport/application layer is a cross-frame concern); `payload`
 * is the region verbatim, block CRCs included. Decode emits exactly one of them: `userData` when the
 * region is complete and every block CRC verifies, otherwise `payload` plus a warning naming each bad or
 * truncated block. On encode a given `payload` wins and is written as given (how a frame with a wrong
 * block CRC is crafted; a `userData` given alongside it is ignored with a warning); otherwise `userData`
 * is split into 16-octet blocks, each followed by its CRC-16/DNP, low octet first. Length and the header
 * CRC are written as given, with a warning when they differ from what encode computes; left out, Length
 * counts the user data octets (the block CRCs excluded) and the header CRC is computed (CRC-16/DNP over
 * the first 8 octets). A frame round-trips byte-for-byte either way; the frame's extent is derived from
 * the Length field so a pipelined/trailing frame is left to RawData.
 */
export class DNP3 extends BaseHeader {

    static #schemaCache: ProtocolJSONSchema | undefined

    public get SCHEMA(): ProtocolJSONSchema {
        return (DNP3.#schemaCache ??= DNP3.#buildSchema())
    }

    /** A single bit of the Control octet (byte 3, bit 0 = MSB). */
    static #flagBit(name: string, bitOffset: number, label: string): ProtocolFieldJSONSchema {
        return {
            type: 'boolean',
            label: label,
            decode: function (this: DNP3): void {
                (this.instance.control as any)[name].setValue(!!this.readBits(3, 1, bitOffset, 1))
            },
            encode: function (this: DNP3): void {
                const value: boolean = !!(this.instance.control as any)[name].getValue()
                ;(this.instance.control as any)[name].setValue(value)
                this.writeBits(3, 1, bitOffset, 1, value ? 1 : 0)
            }
        }
    }

    /** The total on-wire frame length derived from the Length field: 10-byte header + data blocks (each
     * up to 16 data octets plus a 2-byte CRC). */
    #frameLength(): number {
        const length: number = this.instance.length.getValue(0)
        const userData: number = length > 5 ? length - 5 : 0
        const blocks: number = Math.ceil(userData / 16)
        return 10 + userData + blocks * 2
    }

    /** The user data octets a data-block region of `payloadOctets` carries: every block is up to 16 data
     * octets followed by their 2-octet CRC. A trailing block too short to hold a data octet and its CRC
     * (malformed) contributes none. */
    static #userDataOctets(payloadOctets: number): number {
        const rest: number = payloadOctets % 18
        return Math.floor(payloadOctets / 18) * 16 + (rest > 2 ? rest - 2 : 0)
    }

    /** A block CRC-16/DNP as it goes on the wire, low octet first. */
    static #blockCrc(data: Buffer): Buffer {
        const crc: number = Crc16Dnp(data)
        return Buffer.from([crc & 0xff, (crc >> 8) & 0xff])
    }

    /** `userData` split into 16-octet blocks, each followed by its CRC. */
    static #toDataBlocks(userData: Buffer): Buffer {
        const blocks: Buffer[] = []
        for (let offset: number = 0; offset < userData.length; offset += 16) {
            const data: Buffer = userData.subarray(offset, offset + 16)
            blocks.push(data, DNP3.#blockCrc(data))
        }
        return Buffer.concat(blocks)
    }

    /**
     * Read the data-block region (bounded by the Length-derived frame extent and the captured bytes) and
     * de-block it along the block sizes the Length field implies. `faults` names every block whose CRC
     * does not verify and a block the capture cuts short; `userData` (the data octets, CRCs removed) is
     * only meaningful when there are none.
     */
    #dataBlocks(): DataBlocks {
        const frameLength: number = this.#frameLength()
        const remaining: number = this.packet.length - this.startPos
        const end: number = frameLength > remaining ? remaining : frameLength
        const region: Buffer = end > 10 ? this.readBytes(10, end - 10) : Buffer.alloc(0)
        const data: Buffer[] = []
        const faults: string[] = []
        let offset: number = 0
        for (let block: number = 1; offset < frameLength - 10; block++) {
            const size: number = Math.min(18, frameLength - 10 - offset)
            if (offset + size > region.length) {
                faults.push(`Data block ${block} is truncated: ${region.length - offset} of ${size} octets`)
                break
            }
            const blockData: Buffer = region.subarray(offset, offset + size - 2)
            const crc: string = BufferToHex(region.subarray(offset + size - 2, offset + size))
            const expected: string = BufferToHex(DNP3.#blockCrc(blockData))
            if (crc !== expected) faults.push(`Data block ${block} CRC ${crc} does not match the computed ${expected}`)
            data.push(blockData)
            offset += size
        }
        return {region: region, userData: Buffer.concat(data), faults: faults}
    }

    static #buildSchema(): ProtocolJSONSchema {
        return {
            type: 'object',
            summary: 'DNP3 func=${control.functionCode} ${source}->${destination}',
            properties: {
                //Default 0x0564: the start octets every DNP3 frame begins with, and what match() requires.
                start: {...this.fieldHex('start', 0, 2, 'Start'), default: '0564'},
                //Octets from Control through the user data, the block CRCs excluded: 5 + user data octets,
                //counted from whichever of payload / userData is written.
                length: {
                    type: 'integer',
                    autoCalculated: true,
                    label: 'Length',
                    minimum: 0,
                    maximum: 255,
                    decode: function (this: DNP3): void {
                        this.instance.length.setValue(BufferToUInt8(this.readBytes(2, 1)))
                    },
                    encode: function (this: DNP3): void {
                        const userDataOctets: number = this.isLeftOut(this.instance.payload)
                            ? HexToBuffer(this.instance.userData.getValue('')).length
                            : DNP3.#userDataOctets(HexToBuffer(this.instance.payload.getValue('')).length)
                        let length: number = 5 + userDataOctets
                        if (!this.isLeftOut(this.instance.length)) {
                            this.writeBytes(2, UInt8ToBuffer(this.instance.length.getValue(0)))
                            return this.warnIfGivenDiffers(this.instance.length, length > 255 ? 255 : length)
                        }
                        if (length > 255) {
                            this.recordError(this.instance.length.getPath(), 'Maximum value is 255')
                            length = 255
                        }
                        this.instance.length.setValue(length)
                        this.writeBytes(2, UInt8ToBuffer(length))
                    }
                },
                //Control octet (byte 3, MSB first): DIR / PRM / FCB / FCV(or DFC) / Function Code(4 bits).
                control: {
                    type: 'object',
                    label: 'Control',
                    properties: {
                        dir: this.#flagBit('dir', 0, 'Direction'),
                        prm: this.#flagBit('prm', 1, 'Primary'),
                        fcb: this.#flagBit('fcb', 2, 'Frame Count Bit'),
                        fcv: this.#flagBit('fcv', 3, 'Frame Count Valid'),
                        functionCode: {
                            type: 'integer',
                            label: 'Function Code',
                            minimum: 0,
                            maximum: 15,
                            decode: function (this: DNP3): void { this.instance.control.functionCode.setValue(this.readBits(3, 1, 4, 4)) },
                            encode: function (this: DNP3): void { this.writeBits(3, 1, 4, 4, this.instance.control.functionCode.getValue(0)) }
                        }
                    }
                },
                //Destination and Source are 16-bit little-endian link addresses.
                destination: {
                    type: 'integer',
                    label: 'Destination',
                    minimum: 0,
                    maximum: 65535,
                    decode: function (this: DNP3): void {
                        const bytes: Buffer = this.readBytes(4, 2)
                        this.instance.destination.setValue(bytes[0] | (bytes[1] << 8))
                    },
                    encode: function (this: DNP3): void {
                        const value: number = this.instance.destination.getValue(0)
                        this.writeBytes(4, Buffer.from([value & 0xff, (value >> 8) & 0xff]))
                    }
                },
                source: {
                    type: 'integer',
                    label: 'Source',
                    minimum: 0,
                    maximum: 65535,
                    decode: function (this: DNP3): void {
                        const bytes: Buffer = this.readBytes(6, 2)
                        this.instance.source.setValue(bytes[0] | (bytes[1] << 8))
                    },
                    encode: function (this: DNP3): void {
                        const value: number = this.instance.source.getValue(0)
                        this.writeBytes(6, Buffer.from([value & 0xff, (value >> 8) & 0xff]))
                    }
                },
                //Header CRC: CRC-16/DNP over the preceding 8 octets (start through source), low octet first.
                //Those octets are all written when this runs, so a left-out CRC is computed right here, and
                //a given one is checked against it (the CRC does not cover its own octets, so there is
                //nothing to zero first).
                headerCrc: {
                    type: 'string',
                    autoCalculated: true,
                    label: 'Header CRC',
                    contentEncoding: StringContentEncodingEnum.HEX,
                    decode: function (this: DNP3): void {
                        this.instance.headerCrc.setValue(BufferToHex(this.readBytes(8, 2)))
                    },
                    encode: function (this: DNP3): void {
                        const crc: number = Crc16Dnp(this.readBytes(0, 8))
                        const crcBuffer: Buffer = Buffer.from([crc & 0xff, (crc >> 8) & 0xff])
                        if (!this.isLeftOut(this.instance.headerCrc)) {
                            this.writeBytes(8, HexToBuffer(this.instance.headerCrc.getValue()))
                            return this.warnIfGivenDiffers(this.instance.headerCrc, BufferToHex(crcBuffer))
                        }
                        this.instance.headerCrc.setValue(BufferToHex(crcBuffer))
                        this.writeBytes(8, crcBuffer)
                    }
                },
                //The user data (transport header + application data) with the block CRCs removed. Decoded
                //when the data-block region is complete and every block CRC verifies; encoded into 16-octet
                //blocks, each followed by its CRC, unless a payload is given.
                userData: {
                    type: 'string',
                    label: 'User Data',
                    contentEncoding: StringContentEncodingEnum.HEX,
                    decode: function (this: DNP3): void {
                        const blocks: DataBlocks = this.#dataBlocks()
                        if (!blocks.faults.length) this.instance.userData.setValue(BufferToHex(blocks.userData))
                    },
                    encode: function (this: DNP3): void {
                        if (this.isLeftOut(this.instance.userData)) return
                        if (!this.isLeftOut(this.instance.payload)) {
                            this.recordError(this.instance.userData.getPath(), 'Ignored: payload is given and is written verbatim instead')
                            return
                        }
                        this.writeBytes(10, DNP3.#toDataBlocks(HexToBuffer(this.instance.userData.getValue(''))))
                    }
                },
                //The data-block region verbatim: transport header + application data + per-block CRCs.
                //Decoded instead of userData when a block CRC is wrong or the capture cuts a block short;
                //given on encode, it is written as given. Bounded by the Length-derived frame extent so a
                //pipelined/trailing frame is left to raw.
                payload: {
                    type: 'string',
                    label: 'Payload',
                    contentEncoding: StringContentEncodingEnum.HEX,
                    decode: function (this: DNP3): void {
                        if (!this.instance.userData.isUndefined()) return
                        const blocks: DataBlocks = this.#dataBlocks()
                        this.instance.payload.setValue(BufferToHex(blocks.region))
                        for (const fault of blocks.faults) this.recordError(this.instance.payload.getPath(), `${fault}; the data blocks are kept verbatim as payload`, 'warning')
                    },
                    encode: function (this: DNP3): void {
                        const payload: string = this.instance.payload.getValue('')
                        if (payload) this.writeBytes(10, HexToBuffer(payload))
                    }
                }
            }
        }
    }

    public readonly id: string = 'dnp3'

    public readonly name: string = 'Distributed Network Protocol 3'

    public readonly nickname: string = 'DNP3'

    public readonly matchKeys: string[] = ['tcpport:20000', 'udpport:20000']

    public match(): boolean {
        //DNP3 rides on TCP/UDP port 20000. Require the 10-byte link header and the 0x0564 start signature.
        if (!this.prevCodecModule) return false
        if (this.prevCodecModule.id !== 'tcp' && this.prevCodecModule.id !== 'udp') return false
        if (this.packet.length - this.startPos < 10) return false
        const start: Buffer = this.readBytes(0, 2, true)
        return start[0] === 0x05 && start[1] === 0x64
    }

    //A leaf header — the transport/application layers require reassembly across frames.
    public readonly demuxProducers: DemuxProducer[] = []

}
