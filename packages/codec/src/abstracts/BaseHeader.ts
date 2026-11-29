import {ProtocolJSONSchema} from '../schema/ProtocolJSONSchema'
import {CodecModule} from '../types/CodecModule'
import {ProtocolFieldJSONSchema} from '../schema/ProtocolFieldJSONSchema'
import {CodecErrorInfo, CodecErrorSeverity, CodecErrorCode} from '../types/CodecErrorInfo'
import {PostHandlerItem} from '../types/PostHandlerItem'
import {SortPostHandlers} from '../lib/SortPostHandlers'
import {CodecData} from '../types/CodecData'
import {DemuxProducer} from '../types/DemuxProducer'
import {HeuristicParent} from '../types/LayerGraph'
import {FlexibleObject} from '../lib/FlexibleObject'
import {ValidateFunction} from 'ajv'
import {HeaderTreeNode} from '../types/HeaderTreeNode'
import {SchemaValidatorOf, SchemaValidateErrorOf, DeriveContentConstraints} from '../lib/SchemaValidator'
import {CodecSchemaValidateError, CodecSchemaValidationIssue} from '../errors/CodecSchemaValidateError'
import {CodecInputIssue} from '../types/CodecInputIssue'
import {BufferToUInt8, BufferToUInt16, BufferToUInt32, BufferToInt8} from '../helper/BufferToNumber'
import {UInt8ToBuffer, UInt16ToBuffer, UInt32ToBuffer, Int8ToBuffer} from '../helper/NumberToBuffer'
import {BufferToHex} from '../helper/BufferToHex'
import {HexToBuffer} from '../helper/HexToBuffer'
import {BufferToIPv4} from '../helper/BufferToIP'
import {IPv4ToBuffer, IPv6ToBuffer} from '../helper/IPToBuffer'
import {StringContentEncodingEnum} from '../lib/StringContentEncodingEnum'
import {UInt16ToHex} from '../helper/NumberToHex'

//Per-codec-class cached MATCH probe. Content-heuristic selection calls MATCH() on many candidates
//per layer; each used to build a whole fresh instance (rebuilding the SCHEMA) just to run match().
//Since match() only inspects the previous layer and the raw buffer, one reusable probe per class
//suffices — see BaseHeader.MATCH / bindContext.
const MATCH_PROBE_KEY: string = '__matchProbe'

/** Absolute byte span a field occupies in the packet, collected during a dissect pass. */
export type FieldByteRange = {offset: number, length: number}

/**
 * The base class every protocol header extends, and the surface a custom-codec author works against.
 *
 * A subclass declares a `SCHEMA` (an executable JSON Schema whose fields carry per-field
 * `decode`/`encode` closures), a stable `id`/`name`/`nickname`, and a `match()` that decides —
 * by inspecting the previously decoded layers (`prevCodecModule`/`prevCodecModules`) — whether
 * this header applies at the current offset. Optional `matchKeys`/`demuxProducers` wire the
 * header into the codec's O(1) dispatch table instead of the content-heuristic chain.
 *
 * Field closures read and write the shared packet buffer through the header-relative helpers
 * `readBytes`/`writeBytes` (whole octets) and `readBits`/`writeBits` (bit fields), which
 * auto-expand the buffer on write, and store values on the path-tracking `instance`. Malformed
 * input is reported via `recordError()` rather than thrown, so decode/encode never crash. Headers
 * register cross-field/cross-layer fixups (lengths, checksums) with the post-handler methods
 * (`addPostSelfEncodeHandler`/`addPostSelfDecodeHandler` for layer-internal, `addPostPacketEncodeHandler`/
 * `addPostPacketDecodeHandler` for packet-level).
 */
export abstract class BaseHeader {

    protected static get CODEC_INSTANCE(): CodecModule {
        return new (this as any)()
    }

    protected static CREATE_CODEC_INSTANCE_WITCH_CODEC_MODULES(codecData: CodecData, codecModules: CodecModule[]): CodecModule {
        return this.CREATE_INSTANCE(codecData, codecModules)
    }

    public static get PROTOCOL_ID(): string {
        return this.CODEC_INSTANCE.id
    }

    public static get PROTOCOL_NAME(): string {
        return this.CODEC_INSTANCE.name
    }

    /**
     * Demux keys this header registers in the codec dispatch table.
     * Empty (the default) means the header is matched by its content-heuristic
     * match() instead of by an upper-layer demultiplexing value.
     */
    public static get MATCH_KEYS(): string[] {
        return this.CODEC_INSTANCE.matchKeys
    }

    /**
     * Demux keys this header produces for its child layer (from its own field values). Reversed by the
     * codec to route the next layer, and read by the editor projection. Empty (the default) means this
     * header is a leaf — nothing demuxes off it.
     */
    public static get DEMUX_PRODUCERS(): DemuxProducer[] {
        return this.CODEC_INSTANCE.demuxProducers
    }

    /**
     * When true, this header is also placed in the content-heuristic fallback list even though it has
     * demux matchKeys. Lets a protocol with a reliable content signature (TLS, IEC104) take the O(1)
     * bucket on its well-known port yet still be recognized on any other port via its match(). Default
     * false: matchKeys → bucket only; no matchKeys → heuristic only.
     */
    public static get HEURISTIC_FALLBACK(): boolean {
        return this.CODEC_INSTANCE.heuristicFallback
    }

    /** Parent layer ids a content-heuristic header can follow (see the instance field heuristicParents). */
    public static get HEURISTIC_PARENTS(): HeuristicParent[] {
        return this.CODEC_INSTANCE.heuristicParents
    }

    /** The IP versions this header runs over (see the instance field ipVersions). */
    public static get IP_VERSIONS(): number[] {
        return this.CODEC_INSTANCE.ipVersions
    }

    /** Whether this header must directly follow an IP header (see the instance field directlyAfterIP). */
    public static get DIRECTLY_AFTER_IP(): boolean {
        return this.CODEC_INSTANCE.directlyAfterIP
    }

    /** Whether this header must sit in an Ethernet frame of its own (see the instance field ethernetFrame). */
    public static get ETHERNET_FRAME(): boolean {
        return this.CODEC_INSTANCE.ethernetFrame
    }

    /**
     * The layers that can sit between an Ethernet header and the payload of the same frame: the 802.1Q
     * and HSR tags and LLC/SNAP. A tunnel (GRE, GENEVE) starts a payload with no Ethernet header.
     */
    public static readonly ETHERNET_TAG_IDS: readonly string[] = ['vlan', 'hsr', 'llc', 'snap']

    /**
     * Whether a layer placed over `stack` (layer ids, outermost first, the parent last) is in an Ethernet
     * frame: the parent is Ethernet, or tags of the frame (ETHERNET_TAG_IDS) with Ethernet beneath them.
     * True when the stack ends before saying otherwise (a parent given without its ancestors).
     * @param stack
     */
    public static IN_ETHERNET_FRAME(stack: string[]): boolean {
        for (let i: number = stack.length - 1; i >= 0; i--) {
            if (stack[i] === 'eth') return true
            if (!BaseHeader.ETHERNET_TAG_IDS.includes(stack[i])) return false
        }
        return true
    }

    /** Higher is tried first within a demux bucket and within the heuristic chain; ties keep registration order. */
    public static get MATCH_PRIORITY(): number {
        return this.CODEC_INSTANCE.matchPriority
    }

    //The JSON round-trip strips the decode/encode closures, leaving the declarative shell (plus the
    //format/pattern each contentEncoding implies, see DeriveContentConstraints). The Ajv
    //validator is no longer compiled here (it was, for every protocol, at `new Codec()`); validate()
    //compiles it on first encode of that protocol.
    public static get PROTOCOL_SCHEMA(): ProtocolJSONSchema {
        return DeriveContentConstraints(JSON.parse(JSON.stringify(this.CODEC_INSTANCE.SCHEMA)))
    }

    public static MATCH(codecData: CodecData, codecModules: CodecModule[]): boolean {
        //Reuse one cached probe instance per codec class instead of rebuilding a full instance (and its
        //SCHEMA) for every candidate. match() only reads the previous layer and the raw buffer, never
        //this header's SCHEMA/instance, so rebinding context is enough. selectCodec runs synchronously,
        //so the shared probe never overlaps across concurrent decodes.
        let probe: any = Object.hasOwn(this, MATCH_PROBE_KEY) ? (this as any)[MATCH_PROBE_KEY] : undefined
        if (!probe) {
            probe = new (this as any)()
            Object.defineProperty(this, MATCH_PROBE_KEY, {enumerable: false, configurable: false, value: probe})
        }
        probe.bindContext(codecData, codecModules ? codecModules : [])
        return probe.match()
    }

    public static CREATE_INSTANCE(codecData: CodecData, codecModules: CodecModule[]): CodecModule {
        return new (this as any)(codecData, codecModules)
    }

    /**
     * Protocol schema definition
     */
    public readonly abstract SCHEMA: ProtocolJSONSchema

    /**
     * Program used header id
     */
    public readonly abstract id: string

    /**
     * Human-readable header name
     */
    public readonly abstract name: string

    /**
     * Human-readable header nickname
     */
    public readonly abstract nickname: string

    /**
     * Current header is a protocol or not
     */
    public readonly isProtocol: boolean = true

    /**
     * Upper-layer demultiplexing keys that select this header, e.g.
     * ['ethertype:0800'] or ['ipproto:6']. Registered in the codec dispatch
     * table for O(1) selection during decode. Leave empty for headers that
     * must inspect their own bytes to match (TLS, IEC104, tunnels); those fall
     * back to the content-heuristic match() list.
     */
    public readonly matchKeys: string[] = []

    /**
     * Demux keys this header produces for its child (see DemuxProducer). Declared per-schema so a new
     * demux dimension (port, GUID, …) is a per-protocol declaration, not a core change. Default: none
     * (a leaf header). Example: Ethernet declares `[{field:'etherType', namespace:'ethertype',
     * kind:'string'}]`; IPv4 declares `[{field:'protocol', namespace:'ipproto', kind:'uint'}]`.
     */
    public readonly demuxProducers: DemuxProducer[] = []

    /**
     * Also register in the content-heuristic fallback list despite having matchKeys — so a
     * content-signed protocol keeps working off its well-known port. See static HEURISTIC_FALLBACK.
     */
    public readonly heuristicFallback: boolean = false

    /** Selection priority within a bucket / the heuristic chain (higher first; ties keep registration order). */
    public readonly matchPriority: number = 0

    /**
     * Editor graph only (never used to select a codec on decode): the parent layer ids this header can
     * follow when it is matched by content rather than by a demux key (no matchKeys, or reachable off its
     * parent only via heuristicFallback) — e.g. LLC after eth/vlan (802.3 length), COTP after TPKT.
     * allowedNextLayers(parent) lists such a child with a null discriminator — there is no parent field
     * to set, the child's own bytes (or a value encode derives, like the 802.3 length) route it — or,
     * for an entry {parent, discriminator}, with that parent field value the child needs (encode sets
     * it when it is left out and this header is the next input layer). A match() that recognizes the
     * header by its parent reads the same list with followsHeuristicParent(), so the menu and decode agree.
     */
    public readonly heuristicParents: HeuristicParent[] = []

    /**
     * Editor graph and checkConsistency() only (decode still routes by match()): the IP versions this
     * header runs over, i.e. what the nearest IPv4 / IPv6 layer beneath it must be — 4 for ICMP, 6 for
     * ICMPv6, OSPFv3 and the IPv6 Hop-by-Hop header. Several headers share one IP protocol number
     * namespace (ipproto), so without this the menu would offer them under either IP version.
     * Empty (the default): either version, or a header IP does not carry.
     */
    public readonly ipVersions: number[] = []

    /**
     * Editor graph and checkConsistency() only: true for a header that must directly follow its IP
     * header, not AH or an extension header (IPv6 Hop-by-Hop Options, RFC 8200 4.3).
     */
    public readonly directlyAfterIP: boolean = false

    /**
     * Editor graph and checkConsistency() only: true for a header that is part of its own Ethernet frame,
     * so it is listed only under Ethernet or a tag of that frame (see IN_ETHERNET_FRAME), not under a
     * tunnel. Sercos III: its MST CRC covers the frame's MAC addresses.
     */
    public readonly ethernetFrame: boolean = false

    /**
     * Encode/Decode error info objects
     */
    public errors: CodecErrorInfo[] = []

    /**
     * Header schema instance
     */
    public instance: FlexibleObject = new FlexibleObject()

    //Dissect-only instrumentation: when #byteRanges is non-null, each field read records the packet
    //span it covered (keyed by the field being decoded). Off (null) during normal decode/encode, so
    //the hot path is untouched. See enableByteRangeTracking() / getByteRanges().
    #byteRanges: Map<string, FieldByteRange> | null = null

    #currentFieldPath: string = ''

    //Index (in getFieldCodecs walk order) of the field closure currently running, and its phase. A
    //post handler registered from inside that closure captures them, so an exception it throws later
    //is attributed to the field that registered it. -1 outside the field loop.
    #activeFieldIndex: number = -1

    #activeFieldPhase: 'encode' | 'decode' = 'decode'

    //Whether this instance is decoding or encoding; picks the default severity of recorded errors.
    //Stays set after encode()/decode() return, so packet-level post handlers (which run later) inherit it.
    #phase: 'encode' | 'decode' = 'decode'

    /**
     * Turn on byte-range collection for a dissect pass (call before decode()). Additive and
     * read-only: it changes nothing about the decoded values, only records where each field lives.
     */
    public enableByteRangeTracking(): void {
        this.#byteRanges = new Map()
    }

    /** The byte span each field occupied, or null if this header was not dissected. */
    public getByteRanges(): Map<string, FieldByteRange> | null {
        return this.#byteRanges
    }

    /**
     * Entire packet buffer data getter
     */
    public get packet(): Buffer {
        //Expose only the logical bytes. When physical === logical (the decode path never grows the
        //buffer) return it directly with zero allocation; only slice a view when encode left headroom.
        const buffer: Buffer = this.codecData.packet
        const length: number | undefined = this.codecData.packetLength
        return (length === undefined || length === buffer.length) ? buffer : buffer.subarray(0, length)
    }

    /**
     * Entire packet buffer data setter
     * @param packet
     */
    public set packet(packet: Buffer) {
        this.codecData.packet = packet
        this.codecData.packetLength = packet.length
    }

    /**
     * The start position of this header in the entire packet's buffer
     */
    public startPos: number = 0

    /**
     * The end position of this header in the entire packet's buffer
     */
    public get endPos(): number {
        return this.startPos + this.headerLength
    }

    /**
     * Readonly Header length
     */
    public get length(): number {
        return this.headerLength
    }

    /**
     * Decode only: the packet offset where this layer's payload ends by its own length field (IPv4
     * Total Length, IPv6 Payload Length, an 802.3 length), read after decode(). The codec decodes the
     * layers above inside that bound and keeps any bytes past it as a `trailer` layer (Ethernet padding
     * and the like). Undefined, the default, means the payload runs to the end of the bytes available.
     * The codec ignores a bound outside [endPos, the bytes available), so a zero, overstated or
     * truncated length decodes as it would without one.
     */
    public payloadEnd(): number | undefined {
        return undefined
    }

    /**
     * Header length
     * @protected
     */
    protected headerLength: number = 0

    /**
     * Previous Codec module
     * @protected
     */
    protected prevCodecModule!: CodecModule

    /**
     * Codec modules
     * @protected
     */
    protected codecModules!: CodecModule[]

    /**
     * Previous codec modules
     * @protected
     */
    protected prevCodecModules!: CodecModule[]

    /**
     * Current header index in packet headers
     * @protected
     */
    protected headerIndex: number = 0

    #readPastEnd: boolean = false

    /**
     * True when decode read a field past the end of the bytes there are (a header cut short). Such a
     * read returns only the bytes present, but encode writes every field at its full width, so the layer
     * could not re-encode as captured; the codec keeps its bytes as raw instead. Look-ahead reads
     * (match(), dry runs) do not count.
     */
    public get readPastEnd(): boolean {
        return this.#readPastEnd
    }

    /**
     * Post packet handlers
     * @protected
     */
    protected get postPacketHandlers(): PostHandlerItem[] {
        if (this.codecData.postHandlers[this.headerIndex] === undefined) this.codecData.postHandlers[this.headerIndex] = []
        return this.codecData.postHandlers[this.headerIndex]
    }

    /**
     * Registered post encode handlers (CodecModule)
     * @protected
     */
    protected readonly postSelfEncodeHandlers: PostHandlerItem[] = []

    /**
     * Registered post decode handlers (CodecModule)
     * @protected
     */
    protected readonly postSelfDecodeHandlers: PostHandlerItem[] = []

    /**
     * Codec data
     * @protected
     */
    protected codecData!: CodecData

    constructor(codecData: CodecData, codecModules: CodecModule[]) {
        this.bindContext(codecData, codecModules)
    }

    /**
     * (Re)bind this instance's decode/match context. Extracted from the constructor so the static
     * MATCH probe can reuse a single cached instance across heuristic candidates instead of rebuilding
     * the whole SCHEMA for each — match() only reads the previous layer and the raw buffer.
     */
    protected bindContext(codecData: CodecData, codecModules: CodecModule[]): void {
        this.codecData = codecData
        this.startPos = codecData?.startPos ? codecData.startPos : 0
        codecModules = codecModules ? codecModules : []
        this.codecModules = codecModules
        this.prevCodecModules = [...codecModules]
        const prevCodecModuleIndex: number = this.prevCodecModules.length - 1
        this.prevCodecModule = this.prevCodecModules[prevCodecModuleIndex > -1 ? prevCodecModuleIndex : 0]
        this.headerIndex = this.prevCodecModules.length
    }

    /**
     * Get packet data offset
     * @param offset
     * @protected
     */
    protected getPacketOffset(offset: number): number {
        return this.startPos + offset
    }

    /**
     * Is data buffer fits current header codec
     */
    public abstract match(): boolean

    /**
     * Internal read bytes from buffer
     * @param offset
     * @param length
     * @param expandBufferLength
     * @param changeHeaderLength
     * @private
     */
    #readBytes(offset: number, length: number, expandBufferLength: boolean, changeHeaderLength: boolean): Buffer {
        const packetOffset: number = this.getPacketOffset(offset)
        let readEndPos: number = packetOffset + length
        const codecData: CodecData = this.codecData
        const logicalLength: number = codecData.packetLength ?? codecData.packet.length
        if (logicalLength < readEndPos) {
            if (expandBufferLength) {
                if (codecData.packet.length < readEndPos) {
                    //Amortized doubling: a run of small field writes grows the buffer O(log n) times
                    //instead of reallocating + copying the whole packet on every write (O(n^2)). Only the
                    //logical bytes are copied forward; the headroom stays zero-filled from Buffer.alloc.
                    const capacity: number = Math.max(readEndPos, codecData.packet.length * 2)
                    const grown: Buffer = Buffer.alloc(capacity, 0)
                    codecData.packet.copy(grown, 0, 0, logicalLength)
                    codecData.packet = grown
                }
                codecData.packetLength = readEndPos
            } else {
                //A decode read past the bytes there are: this header is cut short (see readPastEnd)
                if (changeHeaderLength) this.#readPastEnd = true
                readEndPos = logicalLength
            }
        }
        const headerLength: number = readEndPos - this.startPos
        if (changeHeaderLength) this.headerLength = this.headerLength < headerLength ? headerLength : this.headerLength
        //Dissect instrumentation: attribute this read's absolute span to the field being decoded,
        //extending the field's range if it reads more than once (e.g. an address + its value).
        if (this.#byteRanges && this.#currentFieldPath) {
            const existing: FieldByteRange | undefined = this.#byteRanges.get(this.#currentFieldPath)
            if (existing) {
                const start: number = Math.min(existing.offset, packetOffset)
                const end: number = Math.max(existing.offset + existing.length, packetOffset + length)
                this.#byteRanges.set(this.#currentFieldPath, {offset: start, length: end - start})
            } else {
                this.#byteRanges.set(this.#currentFieldPath, {offset: packetOffset, length: length})
            }
        }
        //Clamp the returned view to readEndPos (which the branches above already clamped to the logical
        //length on a non-expanding out-of-range read), so encode-time forward reads past the write
        //high-water mark stay truncated exactly as before rather than exposing zero-filled headroom.
        return this.codecData.packet.subarray(packetOffset, readEndPos)
    }

    /**
     * Read bytes from buffer
     * @param offset
     * @param length
     * @param dryRun
     * @protected
     */
    protected readBytes(offset: number, length: number, dryRun: boolean = false): Buffer {
        return this.#readBytes(offset, length, false, !dryRun)
    }

    /**
     * Write bytes to buffer
     * @param offset
     * @param buffer
     * @protected
     */
    protected writeBytes(offset: number, buffer: Buffer): void {
        const packetOffset: number = this.getPacketOffset(offset)
        const writeEndPos: number = packetOffset + buffer.length
        this.#readBytes(offset, buffer.length, true, true)
        this.codecData.packet.fill(buffer, packetOffset, writeEndPos)
    }

    /**
     * Read bits from buffer
     * @param offset
     * @param length
     * @param bitOffset
     * @param bitLength
     * @protected
     */
    protected readBits(offset: number, length: number, bitOffset: number, bitLength: number): number {
        const buffer: Buffer = this.#readBytes(offset, length, false, true)
        //MSB-first bit extraction over a `length`-octet window. Available bytes occupy the low end;
        //missing (truncated) high bits read as 0.
        const shift: number = length * 8 - bitOffset - bitLength
        if (shift < 0) return 0
        if (length <= 4) {
            //A window of ≤4 octets (≤32 bits) fits a JS number exactly — skip BigInt boxing. Use
            //arithmetic (not <</>>, which are 32-bit-signed in JS) so 32-bit widths stay correct.
            let narrow: number = 0
            for (const byte of buffer) narrow = narrow * 256 + byte
            return Math.floor(narrow / 2 ** shift) % (2 ** bitLength)
        }
        //Wider windows (48/64-bit GOOSE/SV fields) keep full precision via BigInt.
        let value: bigint = 0n
        for (const byte of buffer) value = (value << 8n) | BigInt(byte)
        const mask: bigint = (1n << BigInt(bitLength)) - 1n
        return Number((value >> BigInt(shift)) & mask)
    }

    /**
     * Write bits to buffer
     * @param offset
     * @param length
     * @param bitOffset
     * @param bitLength
     * @param value
     * @protected
     */
    protected writeBits(offset: number, length: number, bitOffset: number, bitLength: number, value: number): void {
        const buffer: Buffer = this.#readBytes(offset, length, true, true)
        //Overlay `bitLength` bits of `value` at `bitOffset` (MSB-first) into the octet window. Only
        //the low `bitLength` bits of value are written (out-of-range values wrap, matching a
        //fixed-width field), and encode never crashes.
        const out: Buffer = Buffer.alloc(buffer.length)
        if (length <= 4) {
            //≤32-bit window: plain number arithmetic, no BigInt boxing. Split the window into the
            //untouched high part, the target field, and the low part, then reassemble — all via
            //multiply/divide/modulo to stay correct at 32-bit widths (JS bit-ops are 32-bit-signed).
            let current: number = 0
            for (const byte of buffer) current = current * 256 + byte
            const shift: number = buffer.length * 8 - bitOffset - bitLength
            const modulo: number = 2 ** bitLength
            const divisor: number = 2 ** shift
            const field: number = (((Math.trunc(Number(value)) || 0) % modulo) + modulo) % modulo
            const blockSize: number = modulo * divisor
            let written: number = Math.floor(current / blockSize) * blockSize + field * divisor + current % divisor
            for (let i: number = buffer.length - 1; i >= 0; i--) {
                out[i] = written % 256
                written = Math.floor(written / 256)
            }
            this.writeBytes(offset, out)
            return
        }
        //Wider windows keep exact via BigInt.
        let current: bigint = 0n
        for (const byte of buffer) current = (current << 8n) | BigInt(byte)
        const shift: bigint = BigInt(buffer.length * 8 - bitOffset - bitLength)
        const fieldMask: bigint = (1n << BigInt(bitLength)) - 1n
        const field: bigint = (BigInt(Math.trunc(Number(value)) || 0) & fieldMask) << shift
        const written: bigint = (current & ~(fieldMask << shift)) | field
        let v: bigint = written
        for (let i: number = buffer.length - 1; i >= 0; i--) {
            out[i] = Number(v & 0xFFn)
            v >>= 8n
        }
        this.writeBytes(offset, out)
    }

    // ===== Field building blocks =====
    // Declarative field factories: one call yields the whole {type,label,min,max,decode,encode}
    // schema field, generating the decode/encode twin from a single declaration so the byte offset
    // and width live in one place (not duplicated across two hand-mirrored closures — the source of
    // the historical decode≠encode bugs). Closures re-resolve this.instance[name] at run time because
    // encode swaps in a fresh instance. Irregular fields keep their hand-written closures (escape hatch).

    /**
     * An unsigned big-endian integer field of `byteLength` octets at `offset`. Decode reads it into
     * `name`; encode clamps to the field's range (recording an error, never throwing) and writes it —
     * byte-for-byte identical to the hand-written pattern it replaces. Left out, it is `fallback` (0).
     * @protected
     */
    protected static fieldUInt(name: string, offset: number, byteLength: number, label: string, fallback: number = 0): ProtocolFieldJSONSchema {
        const maximum: number = byteLength === 1 ? 255 : byteLength === 2 ? 65535 : 4294967295
        const read: (buffer: Buffer) => number = byteLength === 1 ? BufferToUInt8 : byteLength === 2 ? BufferToUInt16 : BufferToUInt32
        const write: (value: number) => Buffer = byteLength === 1 ? UInt8ToBuffer : byteLength === 2 ? UInt16ToBuffer : UInt32ToBuffer
        return {
            type: 'integer',
            label: label,
            minimum: 0,
            maximum: maximum,
            decode: function (this: BaseHeader): void {
                (this.instance as any)[name].setValue(read(this.readBytes(offset, byteLength)))
            },
            encode: function (this: BaseHeader): void {
                const node: any = (this.instance as any)[name]
                let value: number = node.getValue(fallback, (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                if (value > maximum) {
                    this.recordError(node.getPath(), `Maximum value is ${maximum}`)
                    value = maximum
                }
                if (value < 0) {
                    this.recordError(node.getPath(), 'Minimum value is 0')
                    value = 0
                }
                node.setValue(value)
                this.writeBytes(offset, write(value))
            }
        }
    }

    /**
     * A signed 8-bit integer field at `offset` (e.g. NTP poll/precision — power-of-two exponents).
     * Decode reads it as int8 into `name`; encode clamps to [-128, 127] (recording an error, never
     * throwing) and writes it — byte-for-byte identical to a hand-written int8 field for in-range values.
     * @protected
     */
    protected static fieldInt8(name: string, offset: number, label: string): ProtocolFieldJSONSchema {
        return {
            type: 'integer',
            label: label,
            minimum: -128,
            maximum: 127,
            decode: function (this: BaseHeader): void {
                (this.instance as any)[name].setValue(BufferToInt8(this.readBytes(offset, 1)))
            },
            encode: function (this: BaseHeader): void {
                const node: any = (this.instance as any)[name]
                let value: number = node.getValue(0, (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                if (value > 127) {
                    this.recordError(node.getPath(), 'Maximum value is 127')
                    value = 127
                }
                if (value < -128) {
                    this.recordError(node.getPath(), 'Minimum value is -128')
                    value = -128
                }
                node.setValue(value)
                this.writeBytes(offset, Int8ToBuffer(value))
            }
        }
    }

    /**
     * A raw byte field of `byteLength` octets at `offset`, kept verbatim as a lower-case hex string
     * (e.g. NTP timestamps / reference id — bytes an editor should see and round-trip untouched).
     * Decode reads the bytes to hex; encode writes the hex back (default: all-zero). Byte-for-byte
     * identical to the hand-written pattern it replaces.
     * @protected
     */
    protected static fieldHex(name: string, offset: number, byteLength: number, label: string): ProtocolFieldJSONSchema {
        const zero: string = '00'.repeat(byteLength)
        return {
            type: 'string',
            label: label,
            contentEncoding: StringContentEncodingEnum.HEX,
            decode: function (this: BaseHeader): void {
                (this.instance as any)[name].setValue(BufferToHex(this.readBytes(offset, byteLength)))
            },
            encode: function (this: BaseHeader): void {
                this.writeBytes(offset, HexToBuffer((this.instance as any)[name].getValue(zero)))
            }
        }
    }

    /**
     * A 4-octet IPv4 address field at `offset`, stored as a dotted-quad string (e.g. DHCP
     * ciaddr/yiaddr/siaddr/giaddr). Decode reads it to `a.b.c.d`; encode writes it back (default
     * '0.0.0.0', recording a Not Found error if the value is missing). Byte-for-byte identical to the
     * hand-written IPv4-address pattern (see IPv4.sip/dip).
     * @protected
     */
    protected static fieldIPv4(name: string, offset: number, label: string): ProtocolFieldJSONSchema {
        return {
            type: 'string',
            label: label,
            //Match IPv4.sip/dip exactly: the same length bounds + ipv4 content encoding, so Ajv
            //validation and the editor's field metadata are identical to the hand-written pattern.
            minLength: 7,
            maxLength: 15,
            contentEncoding: StringContentEncodingEnum.IPv4,
            decode: function (this: BaseHeader): void {
                (this.instance as any)[name].setValue(BufferToIPv4(this.readBytes(offset, 4)))
            },
            encode: function (this: BaseHeader): void {
                const node: any = (this.instance as any)[name]
                const value: string = node.getValue('0.0.0.0', (nodePath: string): void => this.recordError(nodePath, 'Not Found'))
                node.setValue(value)
                this.writeBytes(offset, IPv4ToBuffer(value))
            }
        }
    }

    /**
     * Get field codecs from schema tree
     * @param schema
     * @param codecName
     * @param execBeforeSubCodecs
     * @param codecs
     * @protected
     */
    protected getFieldCodecs(schema: ProtocolFieldJSONSchema, codecName: string, execBeforeSubCodecs: boolean, codecs: (() => void | Promise<void>)[] = [], paths: string[] | null = null, pathPrefix: string = ''): (() => void | Promise<void>)[] {
        if (!schema.properties) return codecs
        for (const propertyName of Object.keys(schema.properties)) {
            const fieldSchema: ProtocolFieldJSONSchema = schema.properties[propertyName]
            const codec: (() => void | Promise<void>) | undefined = fieldSchema[codecName]
            //Push the raw closure (no async double-wrap) and skip fields with no codec entirely, so
            //decode/encode call each synchronously and only await genuine Promises. When `paths` is
            //provided (dissect only) a dotted field path is collected in parallel; otherwise there is
            //zero extra cost on the hot path (no per-field object, no string concat).
            const path: string = paths ? (pathPrefix ? `${pathPrefix}.${propertyName}` : propertyName) : ''
            if (execBeforeSubCodecs && codec) {
                codecs.push(codec)
                if (paths) paths.push(path)
            }
            if (fieldSchema.properties) this.getFieldCodecs(fieldSchema, codecName, execBeforeSubCodecs, codecs, paths, path)
            if (!execBeforeSubCodecs && codec) {
                codecs.push(codec)
                if (paths) paths.push(path)
            }
        }
        return codecs
    }

    /**
     * Encode an EtherType field the input left out (eth/vlan). The codec has already filled it from the
     * next layer when that layer is routed by EtherType, so reaching here means it is not: when the next
     * encoded layer is LLC the field carries the IEEE 802.3 length (byte count of everything after this
     * header), otherwise it stays 0x0000 and is reported as 'Not Found'. Decided once every layer is
     * encoded, since the length is only known then.
     * @param field the EtherType field node
     * @param offset its header-relative byte offset
     * @protected
     */
    protected encodeOmittedEtherType(field: FlexibleObject, offset: number, fallback: string = '0000'): void {
        this.writeBytes(offset, Buffer.alloc(2, 0))
        this.addPostPacketEncodeHandler((): void => {
            const index: number = this.codecModules.indexOf(this)
            const next: CodecModule | undefined = index >= 0 ? this.codecModules[index + 1] : undefined
            if (!next || next.id !== 'llc') {
                this.recordError(field.getPath(), 'Not Found')
                if (fallback !== '0000') {
                    field.setValue(fallback)
                    this.writeBytes(offset, Buffer.from(fallback, 'hex'))
                }
                return
            }
            let length: number = 0
            for (let i: number = index + 1; i < this.codecModules.length; i++) length += this.codecModules[i].length
            if (length > 0x05dc) this.recordError(field.getPath(), `802.3 length ${length} exceeds 1500, the frame will not decode as LLC`)
            field.setValue(UInt16ToHex(Math.min(length, 0xffff)))
            this.writeBytes(offset, UInt16ToBuffer(Math.min(length, 0xffff)))
        })
    }

    /**
     * payloadEnd() for a header whose `etherType` field doubles as an IEEE 802.3 length (Ethernet,
     * 802.1Q): a value of 3–1500 gives the octets of LLC data that follow this header. Anything else
     * (an EtherType, or a length too short for an LLC header) sets no bound.
     * @param field the etherType field
     * @protected
     */
    protected ieee802dot3PayloadEnd(field: FlexibleObject): number | undefined {
        const length: number = parseInt(field.getValue('').toString(), 16)
        return length >= 3 && length <= 0x05dc ? this.endPos + length : undefined
    }

    /**
     * True when `field` was left out of the encode input, which is what asks encode to calculate an
     * autoCalculated length, count or checksum. Any value given, 0 included, is written as given, so a
     * deliberately wrong value can still be crafted. An empty string counts as left out (a hex field
     * has no bytes to write then). Read it at the top of the field's encode closure, before the closure
     * writes a placeholder into the same node.
     * @param field
     * @protected
     */
    protected isLeftOut(field: FlexibleObject): boolean {
        const value: unknown = field.getValue()
        return value === undefined || value === null || value === ''
    }

    /**
     * For an autoCalculated length, count or checksum that was given: warn when the given value differs
     * from `calculated`, the value encode writes when the field is left out, worked out the same way
     * over what is actually written. The given value stays the one written. Call it where the left-out
     * branch calculates, once the bytes it covers are final. No warning is added when one is already
     * recorded at the field's path (the header named the mismatch more precisely), nor in a layer carried
     * by an IPv4 fragment (it holds part of a datagram its lengths and checksums count whole).
     * @param field the given field
     * @param calculated the value encode calculates for it
     * @protected
     */
    protected warnIfGivenDiffers(field: FlexibleObject, calculated: number | string): void {
        this.warnIfGivenItemDiffers(field.getPath(), field.getValue(), calculated)
    }

    /**
     * warnIfGivenDiffers for a field with no node of its own, such as one inside an array item (array
     * items are plain values): the field's path (`tlvs[2].length`) and the value given
     * @param path
     * @param given
     * @param calculated
     * @param compared what to compare and show in the message instead of the two values, when only part of
     *   them matters (a padding's size, not its octets: '3 octets'); the problem still carries the values
     * @protected
     */
    protected warnIfGivenItemDiffers(path: string, given: unknown, calculated: number | string, compared?: {given: string, calculated: string}): void {
        const same: boolean = compared
            ? compared.given === compared.calculated
            : typeof calculated === 'string'
                ? String(given).toLowerCase() === calculated.toLowerCase()
                : String(given) === String(calculated)
        if (same) return
        if (this.errors.some((error: CodecErrorInfo): boolean => error.path === path)) return
        if (this.#inIPv4Fragment()) return
        const calculatedValue: number | string = typeof calculated === 'string' ? calculated.toLowerCase() : calculated
        const shown: string = compared ? compared.calculated : String(calculatedValue)
        const label: string = this.#labelAt(path)
        //A length over TCP larger than what this frame carries is what a PDU continued in the next
        //segment looks like: say so, since a captured frame shows it unedited
        const continued: boolean = typeof calculated !== 'string' && Number(given) > Number(calculated) && !/checksum|crc|check/i.test(label)
            && (this.prevCodecModules || []).some((layer: CodecModule): boolean => layer.id === 'tcp')
        this.recordError(path, `${label} ${compared ? compared.given : String(given)} differs from ${shown}, the value encode calculates for what is written; written as given${continued ? ' (over TCP, the rest may follow in the next segment)' : ''}`, 'warning', {
            code: 'GIVEN_DIFFERS',
            given: BaseHeader.#plainValue(given),
            calculated: calculatedValue,
            tcpContinuation: continued
        })
    }

    /**
     * A value as a number or a string, the two types a problem's `given` takes (a bigint would not pass
     * through JSON): a bigint becomes a number when it is a safe integer, else its decimal string
     * @param value
     * @private
     */
    static #plainValue(value: unknown): number | string {
        if (typeof value === 'number' || typeof value === 'string') return value
        if (typeof value === 'bigint') return Number.isSafeInteger(Number(value)) ? Number(value) : value.toString()
        return String(value)
    }

    /**
     * Whether the layer beneath is one of heuristicParents, holding the field value the entry names when
     * it names one (a hex string compared in either case)
     * @protected
     */
    protected followsHeuristicParent(): boolean {
        const prev: CodecModule | undefined = this.prevCodecModule
        if (!prev) return false
        return this.heuristicParents.some((heuristicParent: HeuristicParent): boolean => {
            if (typeof heuristicParent === 'string') return heuristicParent === prev.id
            if (heuristicParent.parent !== prev.id) return false
            const expected: string | number = heuristicParent.discriminator.value
            const value: unknown = heuristicParent.discriminator.field.split('.').reduce((node: any, key: string): any => node[key], prev.instance as any).getValue()
            return typeof expected === 'string' ? typeof value === 'string' && value.toLowerCase() === expected.toLowerCase() : value === expected
        })
    }

    /**
     * For a field the protocol requires that the input left out and encode does not write (so a decoded
     * message without it re-encodes as captured): a warning, since the message written lacks it
     * @param path
     * @param requiredBy what requires it, e.g. 'the goosePdu (IEC 61850-8-1)'
     * @protected
     */
    protected warnRequiredLeftOut(path: string, requiredBy: string): void {
        this.recordError(path, `${this.#labelAt(path)} left out: not written, though ${requiredBy} requires it`, 'warning', {code: 'REQUIRED_LEFT_OUT'})
    }

    /**
     * Whether an IPv4 layer beneath this one is a fragment (More Fragments set or a fragment offset): this
     * layer then holds part of a datagram, and its lengths and checksums count the whole of it
     * @private
     */
    #inIPv4Fragment(): boolean {
        return (this.prevCodecModules || []).some((layer: CodecModule): boolean => layer.id === 'ipv4'
            && (!!layer.instance.flags.mf.getValue(0) || !!layer.instance.fragOffset.getValue(0)))
    }

    /**
     * Run `calculate` with `length` octets at header-relative `offset` set to zero, then put the octets
     * back: a checksum is calculated over its own field as zeros, and a given checksum already sits there.
     * @param offset
     * @param length
     * @param calculate
     * @protected
     */
    protected withOctetsZeroed<T>(offset: number, length: number, calculate: () => T): T {
        //Only the octets the layer has: zeroing past its end would make it longer
        const kept: Buffer = Buffer.from(this.readBytes(offset, length, true))
        const at: number = this.getPacketOffset(offset)
        this.codecData.packet.fill(0, at, at + kept.length)
        try {
            return calculate()
        } finally {
            kept.copy(this.codecData.packet, at)
        }
    }

    /**
     * The schema label of the field at `path` (dotted, with [index] for array items), or the last path
     * segment when the schema has none there
     * @param path
     * @private
     */
    #labelAt(path: string): string {
        const segments: string[] = path.split('.').flatMap((segment: string): string[] => segment.split(/\[\d+\]/).filter((name: string): boolean => !!name).concat(/\[\d+\]$/.test(segment) ? ['[]'] : []))
        let node: ProtocolFieldJSONSchema | undefined = this.SCHEMA as ProtocolFieldJSONSchema
        for (const segment of segments) {
            if (!node) break
            const candidates: ProtocolFieldJSONSchema[] = [node, ...((node.anyOf || []) as ProtocolFieldJSONSchema[]), ...((node.oneOf || []) as ProtocolFieldJSONSchema[])]
            if (segment === '[]') {
                const items: unknown = candidates.map((candidate: ProtocolFieldJSONSchema): unknown => candidate.items).find((found: unknown): boolean => !!found && !Array.isArray(found))
                node = items as ProtocolFieldJSONSchema | undefined
                continue
            }
            node = candidates.map((candidate: ProtocolFieldJSONSchema): ProtocolFieldJSONSchema | undefined => candidate.properties ? candidate.properties[segment] as ProtocolFieldJSONSchema | undefined : undefined)
                .find((found: ProtocolFieldJSONSchema | undefined): boolean => !!found)
        }
        const label: unknown = node ? node.label : undefined
        return typeof label === 'string' && label ? label : path.replace(/^.*\./, '')
    }

    /**
     * The nearest IPv4 or IPv6 layer beneath this one, skipping whatever sits in between (AH, IPv6
     * extension headers, …); undefined when there is none.
     * @protected
     */
    protected nearestIPModule(): CodecModule | undefined {
        for (let i: number = this.prevCodecModules.length - 1; i >= 0; i--) {
            const id: string = this.prevCodecModules[i].id
            if (id === 'ipv4' || id === 'ipv6') return this.prevCodecModules[i]
        }
        return undefined
    }

    /**
     * The EtherType the previous layer gives for this one (lower-case 4-hex), read from the field it
     * declares for the `ethertype` demux namespace: `etherType` of Ethernet, 802.1Q, HSR and SNAP,
     * `protocolType` of GRE and GENEVE. It is the declaration decode dispatches by, so a header selected
     * by EtherType matches under every parent that can carry it, as the editor's layer graph offers it.
     * undefined when there is no previous layer or it carries no EtherType.
     * @protected
     */
    protected prevEtherType(): string | undefined {
        const prev: CodecModule | undefined = this.prevCodecModule
        if (!prev) return undefined
        const producer: DemuxProducer | undefined = prev.demuxProducers.find((candidate: DemuxProducer): boolean => candidate.namespace === 'ethertype')
        if (!producer) return undefined
        const value: unknown = (prev.instance as any)[producer.field].getValue()
        return typeof value === 'string' ? value.toLowerCase() : undefined
    }

    /**
     * The pseudo-header an upper-layer checksum covers, built from the nearest IP layer beneath: for
     * IPv4 source, destination, zero, protocol and the 16-bit upper-layer length (RFC 768 / 793); for
     * IPv6 source, destination, the 32-bit length, three zero octets and the next header (RFC 8200
     * section 8.1). undefined when no IP layer is beneath or its addresses are unusable.
     * @param protocol the upper-layer protocol number (6 TCP, 17 UDP, …)
     * @param upperLayerLength byte count the checksum covers above the pseudo-header
     * @protected
     */
    protected ipPseudoHeader(protocol: number, upperLayerLength: number): Buffer | undefined {
        const ip: CodecModule | undefined = this.nearestIPModule()
        if (!ip) return undefined
        //The addresses as the IP header carries them (written by now, on encode as on decode): no
        //re-parsing of the address strings for every checksum
        const addresses: Buffer | undefined = ip.endPos - ip.startPos >= (ip.id === 'ipv4' ? 20 : 40)
            ? ip.packet.subarray(ip.startPos + (ip.id === 'ipv4' ? 12 : 8), ip.startPos + (ip.id === 'ipv4' ? 20 : 40))
            : undefined
        if (addresses) {
            if (ip.id === 'ipv4') return Buffer.concat([addresses, UInt8ToBuffer(0), UInt8ToBuffer(protocol), UInt16ToBuffer(upperLayerLength)])
            return Buffer.concat([addresses, UInt32ToBuffer(upperLayerLength), Buffer.alloc(3, 0), UInt8ToBuffer(protocol)])
        }
        const sourceIp: unknown = ip.instance.sip.getValue()
        const destinationIp: unknown = ip.instance.dip.getValue()
        if (typeof sourceIp !== 'string' || typeof destinationIp !== 'string') return undefined
        try {
            if (ip.id === 'ipv4') {
                return Buffer.concat([IPv4ToBuffer(sourceIp), IPv4ToBuffer(destinationIp), UInt8ToBuffer(0), UInt8ToBuffer(protocol), UInt16ToBuffer(upperLayerLength)])
            }
            return Buffer.concat([IPv6ToBuffer(sourceIp), IPv6ToBuffer(destinationIp), UInt32ToBuffer(upperLayerLength), Buffer.alloc(3, 0), UInt8ToBuffer(protocol)])
        } catch (e) {
            return undefined
        }
    }

    /**
     * Dotted path of the index-th field codec in the same walk order getFieldCodecs uses. Cold path only
     * (a field closure threw): rebuilds the path list on demand so the hot loop carries no per-field
     * path bookkeeping, yet the recorded error still names the field that failed instead of ''.
     */
    #fieldPathAt(codecName: string, execBeforeSubCodecs: boolean, index: number): string {
        const paths: string[] = []
        this.getFieldCodecs(this.SCHEMA as ProtocolFieldJSONSchema, codecName, execBeforeSubCodecs, [], paths)
        return paths[index] ?? ''
    }

    /**
     * Record encode/decode error
     * @param path
     * @param message
     * @param severity defaults by phase: every decode error is 'error'; on encode, a missing field that
     *   fell back to its default ('Not Found') is 'info', an internal exception is 'error', and anything
     *   else recorded while still writing the layer (clamped values, odd-but-encodable values) is 'warning'
     * @param details the problem's code and the values that go with it; 'Not Found' is NOT_FOUND without them
     * @protected
     */
    protected recordError(path: string, message: string, severity?: CodecErrorSeverity, details?: {code: CodecErrorCode, given?: number | string, calculated?: number | string, tcpContinuation?: boolean}): void {
        const errorInfo: CodecErrorInfo = {
            id: this.id,
            path: path,
            message: message,
            severity: severity ? severity : this.#defaultSeverity(message)
        }
        if (details) Object.assign(errorInfo, details)
        else if (message === 'Not Found') errorInfo.code = 'NOT_FOUND'
        this.errors.push(errorInfo)
    }

    #defaultSeverity(message: string): CodecErrorSeverity {
        if (this.#phase === 'decode') return 'error'
        if (message === 'Not Found') return 'info'
        if (message.startsWith('Encode error:')) return 'error'
        return 'warning'
    }

    /**
     * Register post encode handler for current codec
     * @param handler
     * @param priority
     * @protected
     */
    protected addPostSelfEncodeHandler(handler: () => void | Promise<void>, priority: number = 0): void {
        this.postSelfEncodeHandlers.push({
            priority: priority,
            handler: this.#guardPostHandler(handler)
        })
    }

    /**
     * Register post decode handler for current codec
     * @param handler
     * @param priority
     * @protected
     */
    protected addPostSelfDecodeHandler(handler: () => void | Promise<void>, priority: number = 0): void {
        this.postSelfDecodeHandlers.push({
            priority: priority,
            handler: this.#guardPostHandler(handler)
        })
    }

    /**
     * Register post encode handler for packet
     * @description Registered handler call sequence: LIFO (Last In First Out)
     * @param handler
     * @param priority
     * @protected
     */
    protected addPostPacketEncodeHandler(handler: () => void | Promise<void>, priority: number = 0): void {
        this.postPacketHandlers.push({
            priority: priority,
            handler: this.#guardPostHandler(handler)
        })
    }

    /**
     * Register post decode handler for packet
     * @description Registered handler call sequence: FIFO (First In First Out)
     * @param handler
     * @param priority
     * @protected
     */
    protected addPostPacketDecodeHandler(handler: () => void | Promise<void>, priority: number = 0): void {
        this.postPacketHandlers.push({
            priority: priority,
            handler: this.#guardPostHandler(handler)
        })
    }

    /**
     * Wrap a post handler so an exception it throws (sync or async) is contained as a recorded error,
     * the same contract as a field closure: encode/decode never crash on an edge-case input (e.g. a
     * UDP layer encoded without an IP parent for its checksum pseudo-header). The error is attributed
     * to the field whose closure registered the handler, when there is one.
     */
    #guardPostHandler(handler: () => void | Promise<void>): () => void | Promise<void> {
        const fieldIndex: number = this.#activeFieldIndex
        const phase: 'encode' | 'decode' = this.#activeFieldPhase
        const record: (e: unknown) => void = (e: unknown): void => {
            const path: string = fieldIndex >= 0 ? this.#fieldPathAt(phase, phase === 'decode', fieldIndex) : ''
            this.recordError(path, `${phase === 'encode' ? 'Encode' : 'Decode'} error: ${(e as Error).message}`, undefined, {code: 'EXCEPTION'})
        }
        return (): void | Promise<void> => {
            try {
                const result: void | Promise<void> = handler()
                if (result && typeof (result as {then?: unknown}).then === 'function') return (result as Promise<void>).catch(record)
            } catch (e) {
                record(e)
            }
        }
    }

    /**
     * Validate input json node is valid
     * @param headerTreeNode
     */
    public validate(headerTreeNode: HeaderTreeNode): HeaderTreeNode {
        const validate: ValidateFunction = SchemaValidatorOf(this.constructor, this.SCHEMA)
        if (!validate(headerTreeNode)) throw SchemaValidateErrorOf(this.id, validate.errors)
        const issues: CodecInputIssue[] = this.inputIssues(headerTreeNode)
        if (issues.length) {
            throw new CodecSchemaValidateError(issues[0].message, {
                layerId: this.id,
                path: issues[0].path,
                errors: issues.map((issue: CodecInputIssue): CodecSchemaValidationIssue => ({
                    instancePath: issue.path ? `/${issue.path.replace(/\[(\d+)\]/g, '.$1').split('.').join('/')}` : '',
                    schemaPath: '',
                    keyword: issue.keyword,
                    params: issue.params,
                    message: issue.message,
                    path: issue.path
                }))
            })
        }
        return headerTreeNode
    }

    /**
     * What an input the schema accepts still cannot be encoded as, for a rule the schema cannot state
     * (a total over items, say: IPv6 Hop-by-Hop options that do not fit its 8-bit length). Run by
     * validate() after the schema passes, each failure fails encode the way a schema one does: a
     * CodecSchemaValidateError at the field's path. None by default.
     * @param headerTreeNode the validated input, defaults applied
     * @protected
     */
    protected inputIssues(headerTreeNode: HeaderTreeNode): CodecInputIssue[] {
        return []
    }

    /**
     * Decode packet header field by field
     */
    public async decode(): Promise<void> {
        this.#phase = 'decode'
        const paths: string[] | null = this.#byteRanges ? [] : null
        const decodes: (() => void | Promise<void>)[] = this.getFieldCodecs(this.SCHEMA as ProtocolFieldJSONSchema, 'decode', true, [], paths)
        for (let i: number = 0; i < decodes.length; i++) {
            //Decode must never throw (error-accumulation contract): a truncated/corrupt packet can
            //make a field's byte read run past the buffer or hit an invalid value. Contain that to a
            //recorded error so the remaining fields and layers still decode best-effort.
            //Call synchronously and only await genuine Promises — the vast majority of field
            //closures are synchronous, so this avoids a promise allocation + scheduler turn per field.
            if (paths) this.#currentFieldPath = paths[i]
            this.#activeFieldIndex = i
            this.#activeFieldPhase = 'decode'
            try {
                //Invoke with the current instance as `this`. Arrow closures (headers not yet migrated)
                //ignore the binding and use their captured lexical this — the same instance — so this is
                //behaviour-neutral for them; migrated headers use plain functions whose dynamic `this`
                //this provides, letting their SCHEMA be class-cached instead of rebuilt per packet.
                const result: void | Promise<void> = decodes[i].call(this)
                if (result && typeof (result as {then?: unknown}).then === 'function') await result
            } catch (e) {
                this.recordError(paths ? paths[i] : this.#fieldPathAt('decode', true, i), `Decode error: ${(e as Error).message}`, undefined, {code: 'EXCEPTION'})
            }
        }
        //Post-handler reads (cross-field/cross-layer fixups) are not a single field's bytes — clear
        //the tracked path so they are not attributed to whichever field decoded last.
        this.#currentFieldPath = ''
        this.#activeFieldIndex = -1
        const postSelfDecodeHandlers: PostHandlerItem[] = SortPostHandlers(this.postSelfDecodeHandlers)
        let postDecodeHandler: PostHandlerItem | undefined = postSelfDecodeHandlers.shift()
        while (postDecodeHandler) {
            try {
                //Only a handler that returns a Promise is awaited: most are synchronous
                const handled: void | Promise<void> = postDecodeHandler.handler()
                if (handled && typeof (handled as {then?: unknown}).then === 'function') await handled
            } catch (e) {
                this.recordError('', `Decode error: ${(e as Error).message}`, undefined, {code: 'EXCEPTION'})
            }
            postDecodeHandler = postSelfDecodeHandlers.shift()
        }
    }

    /**
     * Encode packet header field by field
     */
    public async encode(): Promise<void> {
        this.#phase = 'encode'
        const encodes: (() => void | Promise<void>)[] = this.getFieldCodecs(this.SCHEMA as ProtocolFieldJSONSchema, 'encode', false)
        for (let i: number = 0; i < encodes.length; i++) {
            const encode: () => void | Promise<void> = encodes[i]
            this.#activeFieldIndex = i
            this.#activeFieldPhase = 'encode'
            //Shape validation is the deliberate fast-fail at the encode entry point (Ajv, in
            //Codec.#encode); it runs before we get here. Past that, a field's encode closure must
            //not crash the whole encode on an edge-case value — contain it to a recorded error so
            //the packet still assembles best-effort (matches the decode contract).
            //Synchronous fast-path (see decode): only await a genuinely returned Promise.
            try {
                //See decode: .call(this) is neutral for arrow closures, dynamic-`this` for migrated ones.
                const result: void | Promise<void> = encode.call(this)
                if (result && typeof (result as {then?: unknown}).then === 'function') await result
            } catch (e) {
                this.recordError(this.#fieldPathAt('encode', false, i), `Encode error: ${(e as Error).message}`, undefined, {code: 'EXCEPTION'})
            }
        }
        this.#activeFieldIndex = -1
        const postSelfEncodeHandlers: PostHandlerItem[] = SortPostHandlers(this.postSelfEncodeHandlers)
        let postEncodeHandler: PostHandlerItem | undefined = postSelfEncodeHandlers.shift()
        while (postEncodeHandler) {
            try {
                //Only a handler that returns a Promise is awaited: most are synchronous
                const handled: void | Promise<void> = postEncodeHandler.handler()
                if (handled && typeof (handled as {then?: unknown}).then === 'function') await handled
            } catch (e) {
                this.recordError('', `Encode error: ${(e as Error).message}`, undefined, {code: 'EXCEPTION'})
            }
            postEncodeHandler = postSelfEncodeHandlers.shift()
        }
        //Encode grows `packet` with headroom (amortized doubling). Restore it to the exact logical
        //length so every reader of codecData.packet — packet-level post handlers, the encode result,
        //and single-layer callers — sees no trailing headroom. subarray is a view (no copy); a
        //following layer simply re-grows from here.
        const encodedLength: number | undefined = this.codecData.packetLength
        if (encodedLength !== undefined && encodedLength < this.codecData.packet.length) {
            this.codecData.packet = this.codecData.packet.subarray(0, encodedLength)
        }
        this.codecData.packetLength = undefined
    }
}
