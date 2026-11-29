import {CodecModuleConstructor} from './types/CodecModuleConstructor'
import {CodecModule} from './types/CodecModule'
import {CodecDecodeResult} from './types/CodecDecodeResult'
import {CodecEncodeInput} from './types/CodecEncodeInput'
import {CodecErrorInfo} from './types/CodecErrorInfo'
import {PostHandlerItem} from './types/PostHandlerItem'
import {CodecData} from './types/CodecData'
import {FlexibleObject} from './lib/FlexibleObject'
import {CodecSchema} from './types/CodecSchema'
import {ProcessPacketDecodePostHandlers, ProcessPacketEncodePostHandlers} from './lib/ProcessPacketPostHandlers'
import {CodecEncodeResult} from './types/CodecEncodeResult'
import {RawData} from './headers/RawData'
import {Trailer} from './headers/Trailer'
import {NextLayer, ConsistencyIssue} from './types/LayerGraph'
import {DissectionField, DissectionLayer} from './types/Dissection'
import {BaseHeader, FieldByteRange} from './abstracts/BaseHeader'
import {ProtocolJSONSchema} from './schema/ProtocolJSONSchema'
import {DemuxProducer, DemuxProducerKind} from './types/DemuxProducer'
import {HeaderTreeNode} from './types/HeaderTreeNode'
import {CodecSchemaValidateError} from './errors/CodecSchemaValidateError'
import * as packetHeaders from './PacketHeaders'

/** A content-heuristic child of a parent (BaseHeader.heuristicParents), for allowedNextLayers() and encode. */
type HeuristicChild = {codecModuleConstructor: CodecModuleConstructor, discriminator: {field: string, value: string | number} | null, required: boolean}

/**
 * The schema-driven packet codec: the entry point a consumer uses to turn bytes into a
 * layered field tree and back.
 *
 * `decode(bytes)` walks the packet layer by layer, selecting each next header by an O(1)
 * dispatch table keyed on the previous layer's demux value (`ethertype:`/`ipproto:`/
 * `tcpport:`…), falling back to a content-heuristic chain for headers that must inspect
 * their own bytes (TLS, IEC104, tunnels), and finally to `RawData` — so decode never
 * throws and always yields a best-effort result plus a field-path-addressed error list.
 * `encode(layers)` looks each layer up by protocol id and re-emits it in the given order.
 * Cross-layer fixups (lengths, checksums) run as post-handlers afterwards. Read-only
 * projections over the same decode are exposed via `dissect()`, `summary()`,
 * `allowedNextLayers()`, `childDiscriminator()` and `checkConsistency()`.
 */
export class Codec {

    readonly #codecModuleConstructors: CodecModuleConstructor[] = []

    readonly #codecSchemas: CodecSchema[] = []

    /**
     * Dispatch table: demux key (e.g. 'ethertype:0800', 'ipproto:6') → codec candidates.
     * Built once at construction for O(1) next-layer selection during decode.
     */
    readonly #dispatchTable: Map<string, CodecModuleConstructor[]> = new Map()

    /**
     * Content-heuristic codecs: headers without demux keys that must inspect
     * their own bytes to match (TLS, IEC104, ethernet tunnels, and any custom
     * codec that did not declare matchKeys). Tried linearly only when the
     * dispatch table misses. Kept in registration order.
     */
    readonly #heuristicCodecs: CodecModuleConstructor[] = []

    /**
     * Range demux table: namespace → sorted list of {lo, hi, codec} for matchKeys like
     * 'tcpport:6000-6063'. Checked when an exact bucket lookup for that namespace's value misses, so a
     * protocol can claim a port range without expanding it into thousands of exact keys.
     */
    readonly #rangeTable: Map<string, {lo: number, hi: number, codecModuleConstructor: CodecModuleConstructor}[]> = new Map()

    /**
     * Encode lookup: PROTOCOL_ID → codec constructor. Built once alongside the dispatch table so
     * #encode resolves each input layer's constructor in O(1) instead of scanning HEADER_CODECS with a
     * `.find` reading the `PROTOCOL_ID` getter — which constructs a throwaway instance (and, for the
     * unmigrated headers, rebuilds SCHEMA) per candidate, i.e. ~O(headers) redundant constructions per
     * encoded layer. First registration wins, preserving the previous `.find` first-match semantics.
     */
    readonly #codecConstructorById: Map<string, CodecModuleConstructor> = new Map()

    /**
     * Editor graph: parent layer id → content-heuristic children that declare it in heuristicParents.
     * Read only by allowedNextLayers(); decode never consults it.
     */
    readonly #heuristicChildren: Map<string, HeuristicChild[]> = new Map()

    /** Memoised childDiscriminator() for encode-time inference (parent\0child → discriminator). */
    readonly #discriminatorCache: Map<string, {field: string, value: string | number} | null> = new Map()

    /**
     * The RawData catch-all. Not part of the dispatch table or heuristic list;
     * used explicitly as the final fallback so decode never fails.
     */
    #rawDataCodec: CodecModuleConstructor = RawData

    /**
     * The Trailer layer: bytes past the end a layer's own length field gives (Ethernet padding). Not
     * part of the dispatch table or heuristic list; decode places it (see #decode), never selects it.
     */
    #trailerCodec: CodecModuleConstructor = Trailer

    protected get HEADER_CODECS(): CodecModuleConstructor[] {
        return this.#codecModuleConstructors
    }

    public get CODEC_SCHEMAS(): CodecSchema[] {
        return this.#codecSchemas
    }

    /**
     * Build a codec over the built-in protocol headers, optionally extended with custom ones.
     * Each custom codec whose `PROTOCOL_ID` matches a built-in replaces it in place; the rest
     * are appended. The dispatch table and heuristic chain are then built from the final set.
     * @param codecModuleConstructors custom header codecs to override built-ins or add new protocols
     */
    constructor(codecModuleConstructors: CodecModuleConstructor[] = []) {
        this.#codecModuleConstructors = this.loadHeaderCodecs()
        if (codecModuleConstructors) {
            const replaced: CodecModuleConstructor[] = []
            codecModuleConstructors.forEach((codecModuleConstructor: CodecModuleConstructor) => {
                const id: string = codecModuleConstructor.PROTOCOL_ID
                this.#codecModuleConstructors.forEach((HEADER_CODEC: CodecModuleConstructor, index: number, array: CodecModuleConstructor[]): void => {
                    if (HEADER_CODEC.PROTOCOL_ID === id) {
                        array[index] = codecModuleConstructor
                        replaced.push(codecModuleConstructor)
                    }
                })
            })
            codecModuleConstructors
                .filter((codecModuleConstructor: CodecModuleConstructor): boolean => !replaced.includes(codecModuleConstructor))
                .forEach((codecModuleConstructor: CodecModuleConstructor): number => this.#codecModuleConstructors.push(codecModuleConstructor))
        }
        this.#codecSchemas = this.loadCodecSchemas()
        this.buildDispatchTable()
    }

    /**
     * Load codec schemas
     * @protected
     */
    protected loadCodecSchemas(): CodecSchema[] {
        return this.HEADER_CODECS.map((codecModuleConstructor: CodecModuleConstructor): CodecSchema => ({
            id: codecModuleConstructor.PROTOCOL_ID,
            name: codecModuleConstructor.PROTOCOL_NAME,
            schema: codecModuleConstructor.PROTOCOL_SCHEMA
        }))
    }

    /**
     * Load header codecs
     * @protected
     */
    protected loadHeaderCodecs(): CodecModuleConstructor[] {
        return [...Object.values(packetHeaders)]
    }

    /**
     * Build the dispatch table and heuristic list from the registered codecs.
     * Called once after all codecs (built-in + custom overrides/additions) are
     * assembled. RawData is pulled out as the explicit fallback.
     * @protected
     */
    protected buildDispatchTable(): void {
        this.#dispatchTable.clear()
        this.#heuristicCodecs.length = 0
        this.#rangeTable.clear()
        this.#codecConstructorById.clear()
        this.#heuristicChildren.clear()
        this.#discriminatorCache.clear()
        for (const codecModuleConstructor of this.HEADER_CODECS) {
            //Read PROTOCOL_ID once (the getter builds a throwaway instance) and register it for O(1)
            //encode lookup; keep the first registration so this matches the old `.find` first-match.
            const protocolId: string = codecModuleConstructor.PROTOCOL_ID
            if (!this.#codecConstructorById.has(protocolId)) this.#codecConstructorById.set(protocolId, codecModuleConstructor)
            if (protocolId === RawData.PROTOCOL_ID) {
                this.#rawDataCodec = codecModuleConstructor
                continue
            }
            if (protocolId === Trailer.PROTOCOL_ID) {
                this.#trailerCodec = codecModuleConstructor
                continue
            }
            for (const heuristicParent of codecModuleConstructor.HEURISTIC_PARENTS || []) {
                const parentId: string = typeof heuristicParent === 'string' ? heuristicParent : heuristicParent.parent
                const entry: HeuristicChild = {
                    codecModuleConstructor: codecModuleConstructor,
                    discriminator: typeof heuristicParent === 'string' ? null : heuristicParent.discriminator,
                    required: typeof heuristicParent !== 'string' && !!heuristicParent.required
                }
                const children: HeuristicChild[] | undefined = this.#heuristicChildren.get(parentId)
                if (children) children.push(entry)
                else this.#heuristicChildren.set(parentId, [entry])
            }
            const matchKeys: string[] = codecModuleConstructor.MATCH_KEYS
            const keyed: boolean = !!(matchKeys && matchKeys.length)
            if (keyed) {
                for (const matchKey of matchKeys) {
                    const range: {namespace: string, lo: number, hi: number} | null = this.#parseRangeKey(matchKey)
                    if (range) {
                        const list: {lo: number, hi: number, codecModuleConstructor: CodecModuleConstructor}[] | undefined = this.#rangeTable.get(range.namespace)
                        const entry: {lo: number, hi: number, codecModuleConstructor: CodecModuleConstructor} = {lo: range.lo, hi: range.hi, codecModuleConstructor: codecModuleConstructor}
                        if (list) list.push(entry)
                        else this.#rangeTable.set(range.namespace, [entry])
                        continue
                    }
                    const bucket: CodecModuleConstructor[] | undefined = this.#dispatchTable.get(matchKey)
                    if (bucket) bucket.push(codecModuleConstructor)
                    else this.#dispatchTable.set(matchKey, [codecModuleConstructor])
                }
            }
            //Also list in the heuristic fallback when unkeyed, OR when a keyed codec opts in — so a
            //content-signed protocol on its well-known port takes the O(1) bucket yet still matches on
            //any other port. A codec may therefore appear in both a bucket and the heuristic chain.
            if (!keyed || codecModuleConstructor.HEURISTIC_FALLBACK) {
                this.#heuristicCodecs.push(codecModuleConstructor)
            }
        }
        //Deterministic ordering: higher matchPriority is tried first within each bucket and within the
        //heuristic chain; Array.sort is stable in Node, so ties keep registration order (all default 0
        //→ order unchanged, so existing behavior is byte-identical).
        for (const bucket of this.#dispatchTable.values()) this.#sortByPriority(bucket)
        for (const ranges of this.#rangeTable.values()) ranges.sort((a: {codecModuleConstructor: CodecModuleConstructor}, b: {codecModuleConstructor: CodecModuleConstructor}): number => b.codecModuleConstructor.MATCH_PRIORITY - a.codecModuleConstructor.MATCH_PRIORITY)
        this.#sortByPriority(this.#heuristicCodecs)
    }

    #sortByPriority(codecModuleConstructors: CodecModuleConstructor[]): void {
        codecModuleConstructors.sort((a: CodecModuleConstructor, b: CodecModuleConstructor): number => b.MATCH_PRIORITY - a.MATCH_PRIORITY)
    }

    /**
     * Parse a range matchKey 'namespace:LO-HI' (decimal, LO<=HI) into its parts, or null if it is a
     * plain exact key. Only integer ranges are supported (ports).
     * @private
     */
    #parseRangeKey(matchKey: string): {namespace: string, lo: number, hi: number} | null {
        const match: RegExpMatchArray | null = matchKey.match(/^([^:]+):(\d+)-(\d+)$/)
        if (!match) return null
        const lo: number = Number(match[2])
        const hi: number = Number(match[3])
        if (lo > hi) return null
        return {namespace: match[1], lo: lo, hi: hi}
    }

    /**
     * Derive the demux keys exposed by the previously decoded layer.
     * The layer order is decided entirely at runtime from these values, so a
     * packet with or without a given header (e.g. an IPv6 packet with or
     * without a Hop-by-Hop header) is handled purely by what its next-header
     * fields actually say — the table itself encodes no layer ordering.
     *
     * etherType → 'ethertype:<value>' namespace.
     * protocol AND nxt → shared 'ipproto:<value>' namespace, so a header
     * registered under 'ipproto:6' (TCP) is reachable above both IPv4
     * (protocol) and IPv6 (nxt).
     * @param prevCodecModule
     * @protected
     */
    protected computeDemuxKeys(prevCodecModule: CodecModule | undefined): string[] {
        if (!prevCodecModule) return []
        //Read the declaration off the already-constructed prev instance (not the static getter, which
        //would build a fresh instance + SCHEMA per decoded layer on the hot path).
        const producers: DemuxProducer[] = prevCodecModule.demuxProducers
        const instance: FlexibleObject = prevCodecModule.instance
        const keys: string[] = []
        for (const producer of producers) {
            const raw: any = (instance as any)[producer.field].getValue()
            if (raw === undefined || raw === null) continue
            keys.push(`${producer.namespace}:${this.#normalizeDemux(raw, producer.kind)}`)
        }
        return keys
    }

    /**
     * Normalize a demux value into its dispatch-key form by the field's STORAGE representation (never
     * by an output radix). uint → decimal string (protocol/nxt/ports are numbers); string → identity
     * (etherType already stores a lower-case fixed-width hex string; case-sensitive maps kept verbatim);
     * guid/bytes → lower-cased. Must produce exactly the string a matchKeys entry uses.
     * @private
     */
    #normalizeDemux(raw: any, kind: DemuxProducerKind): string {
        switch (kind) {
            case 'uint':
                return String(raw)
            case 'guid':
            case 'bytes':
                return String(raw).toLowerCase()
            case 'string':
            default:
                return String(raw)
        }
    }

    /**
     * Select the codec for the next layer: dispatch table → content-heuristic
     * list → RawData. Never returns undefined; RawData always matches unknown
     * or malformed data, so decode cannot fail.
     * @param codecData
     * @param codecModules
     * @protected
     */
    protected selectCodec(codecData: CodecData, codecModules: CodecModule[], rootLinktype?: number): CodecModuleConstructor {
        const prevCodecModule: CodecModule | undefined = codecModules[codecModules.length - 1]
        //Root layer: when a link type is supplied (a pcap DLT value), dispatch the first layer by a
        //'linktype:<dlt>' key so a non-Ethernet link (802.11+radiotap, etc.) selects the right root.
        //Without one, the root falls to the heuristic list (Ethernet matches when there is no parent),
        //so the default decode(packet) behaviour is unchanged.
        const demuxKeys: string[] = (codecModules.length === 0 && rootLinktype !== undefined && rootLinktype !== null)
            ? [`linktype:${rootLinktype}`]
            : this.computeDemuxKeys(prevCodecModule)
        //1. Dispatch table: O(1) lookup by the previous layer's demux value. Every candidate is
        //confirmed by match(), singleton buckets included — a header's own guard is never skipped, so
        //a demux key that is ambiguous across parents (e.g. 'ipproto:0' produced by both an IPv4
        //protocol=0 and an IPv6 next-header=0) still routes correctly, because IPv6 Hop-by-Hop's
        //match() rejects a non-IPv6 parent. Transport headers accept their demux value from both IPv4
        //(protocol) and IPv6 (nxt); see TCP/UDP match().
        for (const matchKey of demuxKeys) {
            const bucket: CodecModuleConstructor[] | undefined = this.#dispatchTable.get(matchKey)
            if (bucket) {
                for (const codecModuleConstructor of bucket) {
                    if (codecModuleConstructor.MATCH(codecData, codecModules)) return codecModuleConstructor
                }
            }
            //Range table: a codec claiming e.g. 'tcpport:6000-6063' matches any value in [lo,hi].
            if (this.#rangeTable.size > 0) {
                const colon: number = matchKey.indexOf(':')
                const ranges: {lo: number, hi: number, codecModuleConstructor: CodecModuleConstructor}[] | undefined = colon > 0 ? this.#rangeTable.get(matchKey.substring(0, colon)) : undefined
                if (ranges) {
                    const value: number = Number(matchKey.substring(colon + 1))
                    if (Number.isInteger(value)) {
                        for (const range of ranges) {
                            if (value >= range.lo && value <= range.hi && range.codecModuleConstructor.MATCH(codecData, codecModules)) return range.codecModuleConstructor
                        }
                    }
                }
            }
        }
        //2. Content-heuristic codecs (tunnels, TCP-payload protocols, undeclared customs).
        for (const codecModuleConstructor of this.#heuristicCodecs) {
            if (codecModuleConstructor.MATCH(codecData, codecModules)) return codecModuleConstructor
        }
        //3. RawData fallback: always matches, so unknown/malformed data still decodes.
        return this.#rawDataCodec
    }

    /**
     * Internal encode headers to packet
     * @param inputs
     * @param reports per input, in order: the encoded module (its errors are read later, once
     *   packet-level post handlers have also had a chance to record) or a codec-level error
     * @private
     */
    async #encode(inputs: CodecEncodeInput[], reports: (CodecModule | CodecErrorInfo)[] = []): Promise<CodecData> {
        const codecData: CodecData = {
            packet: Buffer.from([]),
            startPos: 0,
            postHandlers: []
        }
        const codecModules: CodecModule[] = []
        for (let layerIndex: number = 0; layerIndex < inputs.length; layerIndex++) {
            const input: CodecEncodeInput = inputs[layerIndex]
            const codecModuleConstructor: CodecModuleConstructor | undefined = this.#codecConstructorById.get(input.id)
            if (!codecModuleConstructor) {
                reports.push({id: input.id, path: '', message: `Unknown protocol id: ${input.id}`, severity: 'error', code: 'UNKNOWN_PROTOCOL'})
                continue
            }
            const codecModule: CodecModule = codecModuleConstructor.CREATE_INSTANCE(codecData, codecModules)
            let validated: HeaderTreeNode
            try {
                //Ajv fills schema defaults into, and coerces types in, the object it validates. Work on
                //a deep copy so the caller's input is never changed (re-encoding it later must not
                //replay those defaults as explicit values).
                validated = codecModule.validate(structuredClone(input.data))
            } catch (e) {
                //Name the input layer by position too, so a caller can bind the error to its form.
                if (e instanceof CodecSchemaValidateError) e.layerIndex = layerIndex
                throw e
            }
            codecModule.instance = new FlexibleObject(this.#inferDiscriminator(codecModule, validated, inputs[layerIndex + 1]))
            await codecModule.encode()
            //A layer of no octets is not there for decode to find: the next layer's octets would be read in its place
            if (codecModule.length === 0 && !(codecModule instanceof RawData) && !(codecModule instanceof Trailer)) {
                codecModule.errors.push({id: codecModule.id, path: '', message: `${codecModule.nickname || codecModule.id} wrote no octets, so decode finds no such layer here`, severity: 'warning', code: 'NO_OCTETS'})
            }
            reports.push(codecModule)
            codecData.startPos = codecModule.endPos
            codecModules.push(codecModule)
        }
        return codecData
    }

    /**
     * Demux namespaces whose producer field encode fills from the next input layer when it is left out:
     * the EtherType (eth/vlan/hsr/gre/geneve…) and the IP protocol / IPv6 next header. Explicit values
     * always win, so a deliberately inconsistent packet can still be crafted.
     * @private
     */
    static readonly #INFERRED_NAMESPACES: string[] = ['ethertype', 'ipproto']

    /**
     * When none of a layer's producer fields (in an inferred namespace) was supplied, set the one that
     * routes decode to the next input layer, e.g. eth.etherType = '0800' before ipv4 — the value
     * childDiscriminator() would suggest. A layer whose child is matched by content (LLC after eth)
     * derives its own value instead (see EthernetII's 802.3 length). The value goes on a shallow copy:
     * the caller's input object is left as given, so re-encoding it after the next layer changes infers
     * again instead of replaying a stale "explicit" value.
     * @private
     */
    #inferDiscriminator(codecModule: CodecModule, data: HeaderTreeNode, next: CodecEncodeInput | undefined): HeaderTreeNode {
        if (!next || !data || typeof data !== 'object') return data
        const fields: Record<string, unknown> = data as Record<string, unknown>
        const producers: DemuxProducer[] = codecModule.demuxProducers.filter((producer: DemuxProducer): boolean => Codec.#INFERRED_NAMESPACES.includes(producer.namespace))
        if (!producers.length) {
            //A child matched by content that needs a value of this layer (an IP packet in a GTP-U G-PDU,
            //Message Type 255): set when left out, as for a demux field
            const needs: HeuristicChild | undefined = (this.#heuristicChildren.get(codecModule.id) || [])
                .find((child: HeuristicChild): boolean => child.codecModuleConstructor.PROTOCOL_ID === next.id && !!child.discriminator && !child.discriminator.field.includes('.'))
            if (!needs || !needs.discriminator || fields[needs.discriminator.field] !== undefined) return data
            return {...data, [needs.discriminator.field]: needs.discriminator.value} as HeaderTreeNode
        }
        if (producers.some((producer: DemuxProducer): boolean => fields[producer.field] !== undefined)) return data
        const discriminator: {field: string, value: string | number} | null = this.#childDiscriminatorCached(codecModule.id, next.id)
        if (!discriminator || !producers.some((producer: DemuxProducer): boolean => producer.field === discriminator.field)) return data
        return {...data, [discriminator.field]: discriminator.value} as HeaderTreeNode
    }

    /**
     * The parent field value that routes decode to the child, memoised per parent/child pair for the
     * encode path: it reverses the whole dispatch table, which is too much work to repeat for every
     * encoded layer. Cleared with the table. Read from the unfiltered graph, not from childDiscriminator():
     * a child the editor menu leaves out on this carrier (OSPFv3 over IPv4) still gets its parent field
     * filled, so a deliberately unusual stack can be crafted.
     * @private
     */
    #childDiscriminatorCached(parentLayerId: string, childLayerId: string): {field: string, value: string | number} | null {
        const key: string = `${parentLayerId}\u0000${childLayerId}`
        if (!this.#discriminatorCache.has(key)) this.#discriminatorCache.set(key, Codec.#discriminatorIn(this.#nextLayers(parentLayerId), childLayerId))
        return this.#discriminatorCache.get(key)!
    }

    static #discriminatorIn(nextLayers: NextLayer[], childLayerId: string): {field: string, value: string | number} | null {
        for (const next of nextLayers) {
            if (next.id === childLayerId && next.discriminator) return next.discriminator
        }
        return null
    }

    /**
     * Internal decode packet
     * @param codecData
     * @param codecModules
     * @private
     */
    async #decode(codecData: CodecData, codecModules: CodecModule[] = [], collectRanges: boolean = false, rootLinktype?: number, rawFrom?: number): Promise<void> {
        //rootLinktype only steers the first (root) layer; deeper layers demux off their parent. From layer
        //rawFrom on (see #decodeModules) the bytes are kept as raw.
        const codecModuleConstructor: CodecModuleConstructor = rawFrom !== undefined && codecModules.length >= rawFrom
            ? this.#rawDataCodec
            : this.selectCodec(codecData, codecModules, codecModules.length === 0 ? rootLinktype : undefined)
        const codecModule: CodecModule = codecModuleConstructor.CREATE_INSTANCE(codecData, codecModules)
        //Dissect pass: record each field's byte span. Off for normal decode, so the hot path is untouched.
        if (collectRanges) codecModule.enableByteRangeTracking()
        await codecModule.decode()
        codecData.startPos = codecModule.endPos
        codecModules.push(codecModule)
        if (codecData.startPos >= codecData.packet.length) return
        const payloadEnd: number | undefined = codecModule.payloadEnd()
        if (payloadEnd !== undefined && payloadEnd >= codecData.startPos && payloadEnd < codecData.packet.length) {
            //The layer's own length ends its payload before the bytes do (Ethernet padding, a trailer).
            //Decode the layers above on a view cut at that end, so neither they nor their post-decode
            //handlers see the extra bytes, then keep those bytes as a trailer layer. Nested bounds (IP in
            //IP) cut the view again, each level adding its own trailer.
            if (payloadEnd > codecData.startPos) {
                const payloadData: CodecData = {packet: codecData.packet.subarray(0, payloadEnd), startPos: codecData.startPos, postHandlers: codecData.postHandlers}
                await this.#decode(payloadData, codecModules, collectRanges, undefined, rawFrom)
            }
            codecData.startPos = payloadEnd
            const trailer: CodecModule = this.#trailerCodec.CREATE_INSTANCE(codecData, codecModules)
            if (collectRanges) trailer.enableByteRangeTracking()
            await trailer.decode()
            codecData.startPos = trailer.endPos
            codecModules.push(trailer)
            return
        }
        return this.#decode(codecData, codecModules, collectRanges, rootLinktype, rawFrom)
    }

    /**
     * Decode a packet into its layers, post-decode handlers run. Whatever decode returns re-encodes as
     * the packet: a layer whose fields cannot reproduce its bytes (cut short, malformed beyond what its
     * fields hold) is left to raw from that layer on. Checked only when decode read past the end of the
     * bytes or recorded an error, so a well-formed packet costs nothing more: it is encoded once, and
     * when the bytes differ the layer holding the first different byte becomes raw, until they match
     * (raw always does).
     * @private
     */
    async #decodeModules(packet: Buffer, linktype: number | undefined, collectRanges: boolean): Promise<CodecModule[]> {
        let rawFrom: number | undefined
        //Why the layer at rawFrom is raw: the header it replaced and what that header could not hold
        let reason: string | undefined
        for (;;) {
            const codecData: CodecData = {packet: packet, startPos: 0, postHandlers: []}
            const codecModules: CodecModule[] = []
            await this.#decode(codecData, codecModules, collectRanges, linktype, rawFrom)
            const postDecodeHandlers: PostHandlerItem[] = ProcessPacketDecodePostHandlers(codecData.postHandlers)
            let postDecodeHandler: PostHandlerItem | undefined = postDecodeHandlers.shift()
            while (postDecodeHandler) {
                //Only a handler that returns a Promise is awaited: most are synchronous
                const handled: void | Promise<void> = postDecodeHandler.handler()
                if (handled && typeof (handled as {then?: unknown}).then === 'function') await handled
                postDecodeHandler = postDecodeHandlers.shift()
            }
            const suspect: boolean = codecModules.some((codecModule: CodecModule): boolean => codecModule.readPastEnd || codecModule.errors.some((error: CodecErrorInfo): boolean => error.severity === undefined || error.severity === 'error'))
            const differsAt: number | undefined = suspect ? await this.#firstDifference(packet, codecModules) : undefined
            if (differsAt === undefined) return Codec.#withRawReason(codecModules, rawFrom, reason)
            //The layer holding the first byte that does not come back, or the last one when the bytes ran short.
            //Raw and trailer bytes re-encode verbatim, so a difference there was made by the layer before.
            let culprit: number = codecModules.length - 1
            for (let index: number = 0; index < codecModules.length; index++) {
                if (codecModules[index].startPos <= differsAt && differsAt < codecModules[index].endPos) culprit = index
            }
            while (culprit > 0 && (codecModules[culprit].id === RawData.PROTOCOL_ID || codecModules[culprit].id === this.#trailerCodec.PROTOCOL_ID) && (rawFrom === undefined || culprit < rawFrom)) culprit--
            const next: number = rawFrom !== undefined && culprit >= rawFrom ? rawFrom - 1 : culprit
            if (next < 0 || (next === culprit && codecModules[culprit].id === RawData.PROTOCOL_ID)) return Codec.#withRawReason(codecModules, rawFrom, reason)
            reason = `${codecModules[next].nickname || codecModules[next].id} could not hold these bytes, kept as raw: ${Codec.#whyNotHeld(codecModules[next])}`
            rawFrom = next
        }
    }

    /**
     * Why a header could not hold its bytes, for the raw layer that replaces it: first that the bytes end
     * inside it, then the first error it recorded, one about a value before one about a field it did not
     * find (a missing field re-encodes as missing, so it is rarely the cause)
     * @param codecModule
     */
    static #whyNotHeld(codecModule: CodecModule): string {
        const errors: CodecErrorInfo[] = codecModule.errors.filter((error: CodecErrorInfo): boolean => error.severity === undefined || error.severity === 'error')
        const error: CodecErrorInfo | undefined = errors.find((candidate: CodecErrorInfo): boolean => candidate.message !== 'Not Found') ?? errors[0]
        const recorded: string | undefined = error ? `${error.path ? `${error.path}: ` : ''}${error.message}` : undefined
        if (codecModule.readPastEnd) return recorded ? `the bytes end inside it (${recorded})` : 'the bytes end inside it'
        return recorded ? recorded : 'its fields do not re-encode these bytes'
    }

    /** Record on the raw layer that replaced a header why it did (see #decodeModules). */
    static #withRawReason(codecModules: CodecModule[], rawFrom: number | undefined, reason: string | undefined): CodecModule[] {
        const raw: CodecModule | undefined = rawFrom !== undefined ? codecModules[rawFrom] : undefined
        if (raw && reason && raw.id === RawData.PROTOCOL_ID) raw.errors.push({id: raw.id, path: 'data', message: reason, severity: 'error'})
        return codecModules
    }

    /** The offset of the first byte the decoded layers do not encode back to, or undefined when all do. */
    async #firstDifference(packet: Buffer, codecModules: CodecModule[]): Promise<number | undefined> {
        let encoded: Buffer
        try {
            encoded = (await this.encode(codecModules.map((codecModule: CodecModule): CodecEncodeInput => ({id: codecModule.id, data: codecModule.instance.getValue()})))).packet
        } catch (e) {
            return 0
        }
        if (encoded.equals(packet)) return undefined
        let at: number = 0
        while (at < encoded.length && at < packet.length && encoded[at] === packet[at]) at++
        return at
    }

    /**
     * Decode packet
     * @param packet
     * @param linktype optional pcap link-layer type (DLT) to select the root layer (e.g. 1 = Ethernet,
     *   127 = radiotap). Omit to use the default Ethernet-first root — existing callers are unaffected.
     */
    public async decode(packet: Buffer, linktype?: number): Promise<CodecDecodeResult[]> {
        const codecModules: CodecModule[] = await this.#decodeModules(packet, linktype, false)
        return codecModules.map((codecModule: CodecModule): CodecDecodeResult => ({
            id: codecModule.id,
            name: codecModule.name,
            nickname: codecModule.nickname,
            protocol: codecModule.isProtocol,
            errors: codecModule.errors,
            data: codecModule.instance.getValue()
        }))
    }

    /**
     * Encode packet
     * @param inputs
     */
    public async encode(inputs: CodecEncodeInput[]): Promise<CodecEncodeResult> {
        const reports: (CodecModule | CodecErrorInfo)[] = []
        const codecData: CodecData = await this.#encode(inputs, reports)
        const postEncodeHandlers: PostHandlerItem[] = ProcessPacketEncodePostHandlers(codecData.postHandlers)
        let postEncodeHandler: PostHandlerItem | undefined = postEncodeHandlers.shift()
        while (postEncodeHandler) {
            //Only a handler that returns a Promise is awaited: most are synchronous
            const handled: void | Promise<void> = postEncodeHandler.handler()
            if (handled && typeof (handled as {then?: unknown}).then === 'function') await handled
            postEncodeHandler = postEncodeHandlers.shift()
        }
        //Trailer layers are written only now, once every packet-level post handler has run, so no
        //computed length or checksum counted their bytes (see Trailer).
        reports.forEach((report: CodecModule | CodecErrorInfo, index: number): void => {
            if (!(report instanceof Trailer)) return
            report.appendToPacket(reports.slice(index + 1).some((later: CodecModule | CodecErrorInfo): boolean => later instanceof BaseHeader && !(later instanceof Trailer)))
        })
        //Collect each layer's errors only now, so those recorded by packet-level post handlers (which
        //run after every layer is encoded) are reported too; layer order is preserved. Each names its
        //layer by input index: reports holds one entry per input, in order. The entries are this
        //encode's own (its modules are not reused), so the index goes on them in place.
        const errors: CodecErrorInfo[] = []
        reports.forEach((report: CodecModule | CodecErrorInfo, layerIndex: number): void => {
            const layerErrors: CodecErrorInfo[] = Array.isArray((report as CodecModule).errors) ? (report as CodecModule).errors : [report as CodecErrorInfo]
            for (const errorInfo of layerErrors) {
                errorInfo.layerIndex = layerIndex
                errors.push(errorInfo)
            }
        })
        return {
            packet: codecData.packetLength === undefined ? codecData.packet : codecData.packet.subarray(0, codecData.packetLength),
            errors: errors
        }
    }

    /**
     * Producer fields a layer's schema declares (etherType / protocol / nxt) — the fields whose
     * value decode uses to pick the next layer. Basis for walking the parent→child graph forward.
     * @param layerId
     * @private
     */
    #producersOf(layerId: string): DemuxProducer[] {
        const codecModuleConstructor: CodecModuleConstructor | undefined = this.HEADER_CODECS.find((codec: CodecModuleConstructor): boolean => codec.PROTOCOL_ID === layerId)
        return codecModuleConstructor ? codecModuleConstructor.DEMUX_PRODUCERS : []
    }

    /**
     * Editor helper (read-only projection over the same demux graph decode uses): the layers that
     * may follow `parentLayerId`, each tagged with the {field,value} to set on the parent so decode
     * would route to it. Derived by reversing the dispatch table over the parent's producer fields,
     * plus the content-heuristic children that declare this parent in `heuristicParents` (listed with a
     * null discriminator). RawData (the custom/fallback layer) and Trailer (padding written after every
     * other layer) are always appended: either may follow anything.
     *
     * Headers that run over one IP version only (`ipVersions`: ICMP over IPv4; ICMPv6, OSPFv3 and the
     * IPv6 Hop-by-Hop header over IPv6) are left out when the IP version beneath is known to be the
     * other one, and a header that must directly follow its IP header (`directlyAfterIP`) is listed only
     * under ipv4 / ipv6. The version is known when the parent is ipv4 / ipv6 or runs over one version
     * itself (ipv6-hopopt), or from `options.ancestors`; under AH with no ancestors given, both
     * versions' children are listed (checkConsistency() flags a wrong pick). A header that is part of its
     * own Ethernet frame (`ethernetFrame`: Sercos III) is listed only under Ethernet or a tag of that
     * frame (802.1Q, HSR, LLC/SNAP), not under GRE or GENEVE.
     * @param parentLayerId
     * @param options `ancestors`: the ids of the layers beneath the parent, outermost first (e.g.
     *   ['eth', 'ipv4'] for parent 'ah'), so a parent such as AH can be placed over its IP version
     */
    public allowedNextLayers(parentLayerId: string, options: {ancestors?: string[]} = {}): NextLayer[] {
        const ipVersion: number | undefined = this.#ipVersionAt([...(options.ancestors || []), parentLayerId])
        const parentIsIP: boolean = parentLayerId === 'ipv4' || parentLayerId === 'ipv6'
        return this.#nextLayers(parentLayerId).filter((next: NextLayer): boolean => {
            const codecModuleConstructor: CodecModuleConstructor | undefined = this.#codecConstructorById.get(next.id)
            if (!codecModuleConstructor) return true
            if (codecModuleConstructor.DIRECTLY_AFTER_IP && !parentIsIP) return false
            if (codecModuleConstructor.ETHERNET_FRAME && !BaseHeader.IN_ETHERNET_FRAME([...(options.ancestors || []), parentLayerId])) return false
            const ipVersions: number[] = codecModuleConstructor.IP_VERSIONS
            return !ipVersions.length || ipVersion === undefined || ipVersions.includes(ipVersion)
        })
    }

    /**
     * The IP version of the nearest IP layer in a stack of layer ids (outermost first): 4 or 6 for
     * ipv4 / ipv6, or the single version a layer runs over (ipv6-hopopt); undefined when none says.
     * @private
     */
    #ipVersionAt(stack: string[]): number | undefined {
        for (let i: number = stack.length - 1; i >= 0; i--) {
            if (stack[i] === 'ipv4') return 4
            if (stack[i] === 'ipv6') return 6
            const ipVersions: number[] = this.#codecConstructorById.get(stack[i])?.IP_VERSIONS || []
            if (ipVersions.length === 1) return ipVersions[0]
        }
        return undefined
    }

    /**
     * The unfiltered parent→child graph allowedNextLayers() projects (see there).
     * @param parentLayerId
     * @private
     */
    #nextLayers(parentLayerId: string): NextLayer[] {
        const result: NextLayer[] = []
        const seen: Set<string> = new Set()
        for (const producer of this.#producersOf(parentLayerId)) {
            const prefix: string = `${producer.namespace}:`
            //A child keyed several times in this namespace (SMB1 on tcp:445 and tcp:139) is hinted with the
            //key it lists first in its own matchKeys, the one its author prefers: the first key met in the
            //dispatch table can be a port another child claims first on decode (139 is NBSS's).
            const keyed: Map<string, {key: string, codecModuleConstructor: CodecModuleConstructor}> = new Map()
            for (const [key, constructors] of this.#dispatchTable) {
                if (!key.startsWith(prefix)) continue
                for (const codecModuleConstructor of constructors) {
                    const id: string = codecModuleConstructor.PROTOCOL_ID
                    const known: {key: string, codecModuleConstructor: CodecModuleConstructor} | undefined = keyed.get(id)
                    const rank: (candidate: string) => number = (candidate: string): number => {
                        const index: number = codecModuleConstructor.MATCH_KEYS.indexOf(candidate)
                        return index < 0 ? Number.MAX_SAFE_INTEGER : index
                    }
                    if (!known) keyed.set(id, {key: key, codecModuleConstructor: codecModuleConstructor})
                    else if (rank(key) < rank(known.key)) known.key = key
                }
            }
            for (const [id, {key, codecModuleConstructor}] of keyed) {
                //Dedup by protocol id: a parent with two producers in one namespace (TCP's src+dst
                //port) must not list the same child twice. The first producer encountered wins the
                //discriminator hint (refining src-vs-dst direction is a later step).
                if (seen.has(id)) continue
                seen.add(id)
                const raw: string = key.substring(prefix.length)
                const value: string | number = producer.kind === 'uint' ? Number(raw) : raw
                result.push({id: id, name: codecModuleConstructor.PROTOCOL_NAME, discriminator: {field: producer.field, value: value}})
            }
            //Range-keyed children in this namespace: hint the low end of the range as the discriminator.
            const ranges: {lo: number, codecModuleConstructor: CodecModuleConstructor}[] | undefined = this.#rangeTable.get(producer.namespace)
            if (ranges) {
                for (const range of ranges) {
                    if (seen.has(range.codecModuleConstructor.PROTOCOL_ID)) continue
                    seen.add(range.codecModuleConstructor.PROTOCOL_ID)
                    result.push({id: range.codecModuleConstructor.PROTOCOL_ID, name: range.codecModuleConstructor.PROTOCOL_NAME, discriminator: {field: producer.field, value: range.lo}})
                }
            }
        }
        //Content-heuristic children (LLC after eth, COTP after TPKT, …): routed by their own bytes or by a
        //value encode derives, so usually there is no parent field to set (discriminator null); a child
        //may declare the parent value it needs (RDP: COTP pduType 0xE0).
        for (const {codecModuleConstructor, discriminator} of this.#heuristicChildren.get(parentLayerId) || []) {
            if (seen.has(codecModuleConstructor.PROTOCOL_ID)) continue
            seen.add(codecModuleConstructor.PROTOCOL_ID)
            result.push({id: codecModuleConstructor.PROTOCOL_ID, name: codecModuleConstructor.PROTOCOL_NAME, discriminator: discriminator})
        }
        result.push({id: this.#rawDataCodec.PROTOCOL_ID, name: this.#rawDataCodec.PROTOCOL_NAME, discriminator: null})
        result.push({id: this.#trailerCodec.PROTOCOL_ID, name: this.#trailerCodec.PROTOCOL_NAME, discriminator: null})
        return result
    }

    /**
     * The {field,value} to set on `parentLayerId` so `childLayerId` follows it — used to auto-fill
     * the parent discriminator when a child is added, and to suggest a fix for a consistency issue.
     * Null when the child is not reachable from that parent via the demux graph (RawData, or a
     * content-heuristic child such as TLS/IEC104 whose match is port/content based), or when
     * allowedNextLayers() leaves it out on that carrier (OSPFv3 under ipv4).
     * @param parentLayerId
     * @param childLayerId
     * @param options as for allowedNextLayers()
     */
    public childDiscriminator(parentLayerId: string, childLayerId: string, options: {ancestors?: string[]} = {}): {field: string, value: string | number} | null {
        return Codec.#discriminatorIn(this.allowedNextLayers(parentLayerId, options), childLayerId)
    }

    /**
     * Editor helper: report parent layers whose discriminator field does not point at the child that
     * actually follows (e.g. eth.etherType says IPv6 but the next layer is IPv4). This is advisory
     * only — encode never blocks on it, since a deliberately-inconsistent packet is a valid crafted
     * packet. Only demux-based relationships are checked; content-heuristic children (TLS/IEC104) are
     * not flagged. RawData and Trailer may follow anything and are never flagged. Also reports a header
     * placed on a carrier it does not run over (`kind: 'carrier'`, see ConsistencyIssue). Accepts decode
     * results or encode input (only `id` and `data` are read).
     * @param decoded
     */
    public checkConsistency(decoded: CodecEncodeInput[]): ConsistencyIssue[] {
        const issues: ConsistencyIssue[] = []
        for (let i: number = 0; i < decoded.length - 1; i++) {
            const parent: CodecEncodeInput = decoded[i]
            const child: CodecEncodeInput = decoded[i + 1]
            if (child.id === this.#rawDataCodec.PROTOCOL_ID || child.id === this.#trailerCodec.PROTOCOL_ID) continue
            //A child matched by content that decode reads after this parent only with a value of it (Ethernet
            //after GRE: Protocol Type 6558). Left out, encode sets it.
            const needs: HeuristicChild | undefined = (this.#heuristicChildren.get(parent.id) || []).find((candidate: HeuristicChild): boolean => candidate.required && candidate.codecModuleConstructor.PROTOCOL_ID === child.id)
            if (needs && needs.discriminator) {
                const field: string = needs.discriminator.field
                const expected: string | number = needs.discriminator.value
                const actual: any = parent.data ? (parent.data as any)[field] : undefined
                const same: boolean = typeof expected === 'string' ? String(actual).toLowerCase() === expected.toLowerCase() : Number(actual) === expected
                if (actual !== undefined && actual !== null && !same) {
                    issues.push({index: i, parentId: parent.id, childId: child.id, field: field, actual: actual, suggestion: {field: field, value: expected}, message: `${parent.id}.${field}=${actual} 与下一层 '${child.id}' 不符`, kind: 'discriminator'})
                }
                continue
            }
            //A content-heuristic child (no matchKeys, or heuristicFallback dual) is legitimately
            //reachable off its well-known demux value (e.g. TLS on a non-443 port). Never flag it as
            //inconsistent with the parent's discriminator — it is matched by content, not by the key.
            if (this.#heuristicCodecs.some((codecModuleConstructor: CodecModuleConstructor): boolean => codecModuleConstructor.PROTOCOL_ID === child.id)) continue
            //A parent may expose several producers in one namespace (TCP's src+dst port). The child is
            //consistent if ANY of them routes to it; only flag when NONE do. Report the first producer
            //that actually carried a value as the representative.
            const producers: DemuxProducer[] = this.#producersOf(parent.id)
            let representative: {producer: DemuxProducer, actual: any} | undefined = undefined
            let reachable: boolean = false
            for (const producer of producers) {
                const actual: any = (parent.data as any)[producer.field]
                if (actual === undefined || actual === null) continue
                if (!representative) representative = {producer: producer, actual: actual}
                const bucket: CodecModuleConstructor[] | undefined = this.#dispatchTable.get(`${producer.namespace}:${this.#normalizeDemux(actual, producer.kind)}`)
                if (bucket && bucket.some((codecModuleConstructor: CodecModuleConstructor): boolean => codecModuleConstructor.PROTOCOL_ID === child.id)) { reachable = true; break }
                const ranges: {lo: number, hi: number, codecModuleConstructor: CodecModuleConstructor}[] | undefined = this.#rangeTable.get(producer.namespace)
                if (ranges && Number.isInteger(Number(actual)) && ranges.some((range: {lo: number, hi: number, codecModuleConstructor: CodecModuleConstructor}): boolean => Number(actual) >= range.lo && Number(actual) <= range.hi && range.codecModuleConstructor.PROTOCOL_ID === child.id)) { reachable = true; break }
            }
            if (reachable || !representative) continue
            issues.push({
                index: i,
                parentId: parent.id,
                childId: child.id,
                field: representative.producer.field,
                actual: representative.actual,
                suggestion: this.childDiscriminator(parent.id, child.id),
                message: `${parent.id}.${representative.producer.field}=${representative.actual} 与下一层 '${child.id}' 不符`,
                kind: 'discriminator'
            })
        }
        //Carrier: a header that runs over one IP version only, or that must directly follow its IP
        //header, placed elsewhere. Decode never yields such a stack (match() rejects it and the bytes
        //become raw), so this is for encode input an editor is about to save.
        for (let i: number = 1; i < decoded.length; i++) {
            const parent: CodecEncodeInput = decoded[i - 1]
            const child: CodecEncodeInput = decoded[i]
            const codecModuleConstructor: CodecModuleConstructor | undefined = this.#codecConstructorById.get(child.id)
            if (!codecModuleConstructor) continue
            let message: string | undefined = undefined
            const ipVersions: number[] = codecModuleConstructor.IP_VERSIONS
            if (ipVersions.length) {
                const ipVersion: number | undefined = this.#ipVersionAt(decoded.slice(0, i).map((layer: CodecEncodeInput): string => layer.id))
                const carriers: string = ipVersions.map((version: number): string => `IPv${version}`).join(' / ')
                if (ipVersion === undefined) message = `'${child.id}' 只能承载在 ${carriers} 上，但下面没有 IP 层`
                else if (!ipVersions.includes(ipVersion)) message = `'${child.id}' 只能承载在 ${carriers} 上，但下面最近的 IP 层是 IPv${ipVersion}`
            }
            if (!message && codecModuleConstructor.DIRECTLY_AFTER_IP && parent.id !== 'ipv4' && parent.id !== 'ipv6') {
                message = `'${child.id}' 必须紧跟在 IP 头后面，但前一层是 '${parent.id}'`
            }
            if (!message && codecModuleConstructor.ETHERNET_FRAME && !BaseHeader.IN_ETHERNET_FRAME(decoded.slice(0, i).map((layer: CodecEncodeInput): string => layer.id))) {
                message = `'${child.id}' 必须在以太网帧内（以太网头上，或其中的 802.1Q、HSR、LLC/SNAP 上），但前一层是 '${parent.id}'`
            }
            if (!message) continue
            const producer: DemuxProducer | undefined = this.#producersOf(parent.id).find((demuxProducer: DemuxProducer): boolean => {
                const value: any = parent.data ? (parent.data as any)[demuxProducer.field] : undefined
                return value !== undefined && value !== null
            })
            issues.push({
                index: i - 1,
                parentId: parent.id,
                childId: child.id,
                field: producer ? producer.field : '',
                actual: producer ? (parent.data as any)[producer.field] : '',
                suggestion: null,
                message: message,
                kind: 'carrier'
            })
        }
        return issues.sort((a: ConsistencyIssue, b: ConsistencyIssue): number => a.index - b.index)
    }

    /**
     * Wireshark-style dissection: decode the packet with byte-range tracking on, then project each
     * layer into a field tree carrying the value, the schema label, the exact packet bytes the field
     * occupies, and an error/ok severity. A read-only view over the SAME decode — not a second
     * parser. Normal decode() is untouched (ranges are collected only here).
     * @param packet
     */
    public async dissect(packet: Buffer): Promise<DissectionLayer[]> {
        const codecModules: CodecModule[] = await this.#decodeModules(packet, undefined, true)
        return codecModules.map((codecModule: CodecModule): DissectionLayer => {
            const schema: CodecSchema | undefined = this.#codecSchemas.find((codecSchema: CodecSchema): boolean => codecSchema.id === codecModule.id)
            const ranges: Map<string, FieldByteRange> = codecModule.getByteRanges() ? codecModule.getByteRanges()! : new Map()
            const errorPaths: Set<string> = new Set(codecModule.errors.map((e: CodecErrorInfo): string => e.path))
            return {
                id: codecModule.id,
                name: codecModule.name,
                errors: codecModule.errors,
                fields: this.#dissectFields(codecModule.instance.getValue(), schema ? (schema.schema as any) : undefined, '', ranges, errorPaths, packet)
            }
        })
    }

    /**
     * Recursively project a decoded value tree + its schema (for labels) + the collected byte ranges
     * into dissection fields. Scalar leaves carry their byte span; objects/arrays nest as children.
     * @private
     */
    #dissectFields(data: any, schema: any, pathPrefix: string, ranges: Map<string, FieldByteRange>, errorPaths: Set<string>, packet: Buffer): DissectionField[] {
        const fields: DissectionField[] = []
        if (data === null || typeof data !== 'object') return fields
        const properties: any = schema ? schema.properties : undefined
        for (const key of Object.keys(data)) {
            const node: any = properties ? properties[key] : undefined
            const value: any = data[key]
            const path: string = pathPrefix ? `${pathPrefix}.${key}` : key
            const range: FieldByteRange | undefined = ranges.get(path)
            const field: DissectionField = {name: key, severity: errorPaths.has(path) ? 'error' : 'ok'}
            if (node && node.label) field.label = node.label
            if (range) {
                field.offset = range.offset
                field.length = range.length
                field.rawBytes = packet.subarray(range.offset, range.offset + range.length).toString('hex')
            }
            if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
                field.children = this.#dissectFields(value, node, path, ranges, errorPaths, packet)
            } else if (Array.isArray(value)) {
                field.children = value.map((item: any, index: number): DissectionField => {
                    if (item !== null && typeof item === 'object') {
                        return {name: `${index}`, severity: 'ok', children: this.#dissectFields(item, node ? node.items : undefined, `${path}.${index}`, ranges, errorPaths, packet)}
                    }
                    return {name: `${index}`, severity: 'ok', value: item}
                })
            } else {
                field.value = value
            }
            fields.push(field)
        }
        return fields
    }

    /**
     * One-line human summary of a decoded packet (Wireshark's Info column). The innermost layer that
     * declares a `summary` template in its schema wins (the most specific layer describes the packet);
     * the template's ${dotted.field} placeholders are filled from that layer's decoded data. Falls back
     * to the innermost layer that is neither raw nor a trailer when no template is declared. Read-only projection.
     * @param decoded
     */
    public summary(decoded: CodecDecodeResult[]): string {
        for (let i: number = decoded.length - 1; i >= 0; i--) {
            const schema: ProtocolJSONSchema | undefined = this.#codecSchemas.find((codecSchema: CodecSchema): boolean => codecSchema.id === decoded[i].id)?.schema
            if (schema && schema.summary) return this.#renderSummary(schema.summary, decoded[i].data)
        }
        for (let i: number = decoded.length - 1; i >= 0; i--) {
            if (decoded[i].id !== this.#rawDataCodec.PROTOCOL_ID && decoded[i].id !== this.#trailerCodec.PROTOCOL_ID) return decoded[i].name
        }
        return decoded.length ? decoded[decoded.length - 1].name : ''
    }

    #renderSummary(template: string, data: any): string {
        return template.replace(/\$\{([^}]+)\}/g, (_match: string, path: string): string => {
            const value: any = path.split('.').reduce((object: any, key: string): any => (object == null ? undefined : object[key]), data)
            return value === undefined || value === null ? '' : String(value)
        })
    }
}
