import {test} from 'node:test'
import assert from 'node:assert'
import {Codec} from '../../src/Codec'
import {AllPacketFixtureNames, LoadPacket} from '../lib/Fixtures'
import {writeJsonGolden, loadJsonGolden, goldenExists} from '../lib/Golden'
import {NextLayer, ConsistencyIssue} from '../../src/types/LayerGraph'
import {CodecDecodeResult} from '../../src/types/CodecDecodeResult'
import {CodecEncodeInput} from '../../src/types/CodecEncodeInput'
import {CodecSchema} from '../../src/types/CodecSchema'
import {tsharkAvailable, tsharkFields} from '../lib/Tshark'

const codec: Codec = new Codec()

// Regenerate the derived snapshot below with:  UPDATE_GOLDEN=1 node --test dist-test/test/units/LayerGraph.spec.js
const UPDATE: boolean = process.env.UPDATE_GOLDEN === '1'

function nextIds(parentId: string): string[] {
    return codec.allowedNextLayers(parentId).map((n: NextLayer): string => n.id)
}
function discriminatorOf(parentId: string, childId: string): {field: string, value: string | number} | null {
    const next: NextLayer | undefined = codec.allowedNextLayers(parentId).find((n: NextLayer): boolean => n.id === childId)
    return next ? next.discriminator : null
}

// 2a: the parent→child menu, derived by reversing the demux dispatch table.
test('allowedNextLayers: eth offers ethertype-keyed children plus RawData', (): void => {
    const ids: string[] = nextIds('eth')
    for (const expected of ['ipv4', 'ipv6', 'arp', 'vlan', 'raw']) {
        assert.ok(ids.includes(expected), `eth should be able to be followed by '${expected}', got ${ids.join(',')}`)
    }
    assert.deepStrictEqual(discriminatorOf('eth', 'ipv4'), {field: 'etherType', value: '0800'})
    assert.deepStrictEqual(discriminatorOf('eth', 'ipv6'), {field: 'etherType', value: '86dd'})
    assert.deepStrictEqual(discriminatorOf('eth', 'lldp'), {field: 'etherType', value: '88cc'})
    assert.deepStrictEqual(discriminatorOf('eth', 'hsr'), {field: 'etherType', value: '892f'})
    // HSR carries its inner frame by the original EtherType — GOOSE (0x88b8) dispatches over an HSR parent.
    assert.deepStrictEqual(discriminatorOf('hsr', 'goose'), {field: 'etherType', value: '88b8'})
    // RawData is always available and carries no discriminator.
    assert.deepStrictEqual(discriminatorOf('eth', 'raw'), null)
})

// Golden SNAPSHOT of the entire demux graph — every parent's ordered child menu AND the discriminator
// {field,value} to reach each child — derived live from the per-schema demuxProducers. This is a
// regenerable snapshot (UPDATE_GOLDEN=1) rather than a hand-maintained literal, so adding a protocol needs
// no edit here: registering it and regenerating the goldens captures its menu + discriminator. A demux
// change that is NOT intended (e.g. the historical ARP-leaf fix, or a port collision) shows up as a
// snapshot diff. The file is test/fixtures/goldens/_layergraph.json.
test('demux graph snapshot: full parent→child menu + discriminators', (): void => {
    const menu: Record<string, string[]> = {}
    const discriminators: Record<string, Record<string, {field: string, value: string | number} | null>> = {}
    for (const codecSchema of codec.CODEC_SCHEMAS as CodecSchema[]) {
        const nexts: NextLayer[] = codec.allowedNextLayers(codecSchema.id)
        menu[codecSchema.id] = nexts.map((n: NextLayer): string => n.id)
        discriminators[codecSchema.id] = {}
        for (const n of nexts) discriminators[codecSchema.id][n.id] = n.discriminator
    }
    const snapshot: {menu: typeof menu, discriminators: typeof discriminators} = {menu, discriminators}
    if (UPDATE) {
        writeJsonGolden('_layergraph', snapshot)
        return
    }
    assert.ok(goldenExists('_layergraph'), 'no _layergraph snapshot — run UPDATE_GOLDEN=1 to create it')
    assert.deepStrictEqual(JSON.parse(JSON.stringify(snapshot)), loadJsonGolden('_layergraph'), 'the demux menu/discriminator graph drifted from its snapshot — run UPDATE_GOLDEN=1 if intended')
})

// Boundary: ARP is a leaf (declares no demuxProducers). It must not offer any demux child, and a
// real eth+arp packet followed by nothing must not sprout a phantom layer.
test('ARP is a demux leaf: only RawData and Trailer follow, no phantom child from its protocol field', async (): Promise<void> => {
    assert.deepStrictEqual(nextIds('arp'), ['raw', 'trailer'])
    const decoded: CodecDecodeResult[] = await codec.decode(LoadPacket('arp/baseline').buffer)
    //Its Ethernet padding is a trailer.
    const nonRaw: CodecDecodeResult[] = decoded.filter((l: CodecDecodeResult): boolean => l.id !== 'raw' && l.id !== 'trailer')
    assert.deepStrictEqual(nonRaw.map((l: CodecDecodeResult): string => l.id), ['eth', 'arp'])
    assert.deepStrictEqual(codec.checkConsistency(decoded), [])
})

// Boundary: an unregistered discriminator value (etherType nobody claims) is normal, not an issue,
// when the following layer is RawData.
test('checkConsistency: unregistered etherType followed by raw is not flagged', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await codec.decode(LoadPacket('codec/unknown-ethertype').buffer)
    assert.deepStrictEqual(codec.checkConsistency(decoded), [])
})

test('allowedNextLayers: ipv4 uses protocol, ipv6 uses nxt', (): void => {
    assert.ok(nextIds('ipv4').includes('tcp'))
    assert.ok(nextIds('ipv6').includes('tcp'))
    assert.deepStrictEqual(discriminatorOf('ipv4', 'tcp'), {field: 'protocol', value: 6})
    assert.deepStrictEqual(discriminatorOf('ipv6', 'tcp'), {field: 'nxt', value: 6})
    assert.deepStrictEqual(discriminatorOf('ipv4', 'udp'), {field: 'protocol', value: 17})
    // GRE/VRRP/OSPF are carried over IP by protocol number.
    assert.deepStrictEqual(discriminatorOf('ipv4', 'gre'), {field: 'protocol', value: 47})
    assert.deepStrictEqual(discriminatorOf('ipv6', 'gre'), {field: 'nxt', value: 47})
    assert.deepStrictEqual(discriminatorOf('ipv4', 'ospf'), {field: 'protocol', value: 89})
})

test('allowedNextLayers: a genuine leaf layer offers only RawData and Trailer', (): void => {
    // goose/arp/icmp are true leaves — no demux dimension hangs off them.
    assert.deepStrictEqual(nextIds('goose'), ['raw', 'trailer'])
    assert.deepStrictEqual(nextIds('icmp'), ['raw', 'trailer'])
})

// Representative port-keyed dispatch anchors (the exhaustive per-port map is covered by the snapshot
// above; these pin the semantics: a dual content-heuristic child on 443/2404, and a couple of well-known
// ports, each listed once with a dstport discriminator hint).
test('allowedNextLayers: tcp/udp offer port-keyed children with dstport discriminators', (): void => {
    const tcp: string[] = nextIds('tcp')
    for (const expected of ['tls-handshake', 'IEC104_I_Frame', 'http', 'raw']) {
        assert.ok(tcp.includes(expected), `tcp should offer '${expected}', got ${tcp.join(',')}`)
    }
    assert.deepStrictEqual(discriminatorOf('tcp', 'tls-handshake'), {field: 'dstport', value: 443})
    assert.deepStrictEqual(discriminatorOf('tcp', 'IEC104_I_Frame'), {field: 'dstport', value: 2404})
    assert.deepStrictEqual(discriminatorOf('tcp', 'http'), {field: 'dstport', value: 80})
    assert.deepStrictEqual(discriminatorOf('udp', 'ntp'), {field: 'dstport', value: 123})
    assert.deepStrictEqual(discriminatorOf('udp', 'dns'), {field: 'dstport', value: 53})
    // GENEVE routes its inner frame by protocolType (an EtherType).
    assert.deepStrictEqual(discriminatorOf('geneve', 'ipv4'), {field: 'protocolType', value: '0800'})
})

// 2b: the discriminator to set when adding a child (RawData / heuristic children return null).
test('childDiscriminator returns the parent field+value to make a child follow', (): void => {
    assert.deepStrictEqual(codec.childDiscriminator('eth', 'ipv6'), {field: 'etherType', value: '86dd'})
    assert.deepStrictEqual(codec.childDiscriminator('ipv6', 'tcp'), {field: 'nxt', value: 6})
    assert.strictEqual(codec.childDiscriminator('eth', 'raw'), null)
    // A port-keyed dual child now has a discriminator hint (its well-known port); RawData and
    // not-reachable pairs return null.
    assert.deepStrictEqual(codec.childDiscriminator('tcp', 'tls-handshake'), {field: 'dstport', value: 443})
    assert.strictEqual(codec.childDiscriminator('tcp', 'ipv4'), null)
})

// 2c: consistency detection — advisory, never blocks encode.
test('checkConsistency: a well-formed stack reports no issues', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await codec.decode(LoadPacket('tls/clienthello').buffer)
    assert.deepStrictEqual(codec.checkConsistency(decoded), [])
})

test('checkConsistency: a lying parent discriminator is flagged with an aligning suggestion', async (): Promise<void> => {
    // Use eth→arp: arp is a plain demux child (not a heuristic-chain member), so the consistency
    // mechanism applies. (IPv4/IPv6 are now heuristic-chain members — to also decode as bare-IP tunnel
    // inner payloads — so, like TLS/IEC104, a lying eth.etherType above them is deliberately not
    // flagged; that content/tunnel-reachable edge is intentionally silent in the editor.)
    const decoded: CodecDecodeResult[] = await codec.decode(LoadPacket('arp/baseline').buffer)
    // eth says IPv4 (0800) but the next layer is ARP (etherType should be 0806).
    ;(decoded.find((l: CodecDecodeResult): boolean => l.id === 'eth')!.data as any).etherType = '0800'
    const issues: ConsistencyIssue[] = codec.checkConsistency(decoded)
    assert.strictEqual(issues.length, 1)
    assert.strictEqual(issues[0].parentId, 'eth')
    assert.strictEqual(issues[0].childId, 'arp')
    assert.strictEqual(issues[0].actual, '0800')
    assert.deepStrictEqual(issues[0].suggestion, {field: 'etherType', value: '0806'})
})

test('checkConsistency: a wrong ip.protocol is flagged and suggests the correct protocol number', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await codec.decode(LoadPacket('tls/clienthello').buffer)
    ;(decoded.find((l: CodecDecodeResult): boolean => l.id === 'ipv4')!.data as any).protocol = 17
    const issues: ConsistencyIssue[] = codec.checkConsistency(decoded)
    assert.strictEqual(issues.length, 1)
    assert.deepStrictEqual(issues[0].suggestion, {field: 'protocol', value: 6})
})

// Content-heuristic children were missing from the editor graph, so a layer the decoder
// recognizes (LLC/STP after an 802.3 frame, COTP after TPKT, …) could not be added from scratch.
test('every protocol is reachable from eth through allowedNextLayers', (): void => {
    const reachable: Set<string> = new Set(['eth'])
    const queue: string[] = ['eth']
    while (queue.length) {
        for (const next of codec.allowedNextLayers(queue.shift()!)) {
            if (!reachable.has(next.id)) {
                reachable.add(next.id)
                queue.push(next.id)
            }
        }
    }
    const unreachable: string[] = codec.CODEC_SCHEMAS.map((codecSchema: CodecSchema): string => codecSchema.id).filter((id: string): boolean => !reachable.has(id))
    assert.deepStrictEqual(unreachable, [])
    assert.deepStrictEqual(nextIds('tpkt'), ['cotp', 'raw', 'trailer'])
    assert.ok(nextIds('eth').includes('llc') && nextIds('vlan').includes('llc'))
    assert.strictEqual(discriminatorOf('eth', 'llc'), null, 'the 802.3 length is derived by encode, nothing to set')
    assert.deepStrictEqual(discriminatorOf('cotp', 'rdp'), {field: 'pduType', value: 0xe0})
    assert.deepStrictEqual(discriminatorOf('cotp', 's7comm'), {field: 'pduType', value: 0xf0})
})

//Build root..leaf from defaults only, setting each parent discriminator the way an editor would.
async function BuildAndDecode(ids: string[]): Promise<string[]> {
    const inputs: {id: string, data: any}[] = ids.map((id: string): {id: string, data: any} => ({id: id, data: {}}))
    for (let i: number = 1; i < ids.length; i++) {
        const discriminator: {field: string, value: string | number} | null = discriminatorOf(ids[i - 1], ids[i])
        if (discriminator) inputs[i - 1].data[discriminator.field] = discriminator.value
    }
    const packet: Buffer = (await codec.encode(inputs)).packet
    const decoded: CodecDecodeResult[] = await codec.decode(packet)
    //The packet a default-built stack makes re-encodes as itself once decoded, like a captured one.
    const again: Buffer = (await codec.encode(decoded.map((layer: CodecDecodeResult): {id: string, data: any} => ({id: layer.id, data: layer.data})))).packet
    if (!again.equals(packet)) return [...decoded.map((layer: CodecDecodeResult): string => layer.id), '(does not re-encode as built)']
    return decoded.map((layer: CodecDecodeResult): string => layer.id).slice(0, ids.length)
}

// Listing a layer is not enough: one the editor adds must re-open as that layer. Signature fields
// default to their protocol constants (TPKT version 3, S7comm 0x32, RTPS magic, …) for that reason.
test('layers added through the newly listed edges re-decode as the same stack', async (): Promise<void> => {
    const stacks: string[][] = [
        ['eth', 'llc'], ['eth', 'llc', 'stp'], ['eth', 'llc', 'snap'], ['eth', 'llc', 'snap', 'cdp'], ['eth', 'llc', 'isis'], ['eth', 'vlan', 'llc', 'stp'],
        ['eth', 'ipv4', 'tcp', 'tpkt', 'cotp'], ['eth', 'ipv4', 'tcp', 'tpkt', 'cotp', 's7comm'], ['eth', 'ipv4', 'tcp', 'tpkt', 'cotp', 'iso-session'],
        ['eth', 'ipv4', 'tcp', 'tpkt', 'cotp', 'iso-session', 'mms'], ['eth', 'ipv4', 'tcp', 'tpkt', 'cotp', 'rdp'],
        ['eth', 'ipv4', 'udp', 'rtps'], ['eth', 'ipv4', 'tcp', 'bittorrent'], ['eth', 'ipv6', 'ah', 'ospfv3'],
        ['eth', 'vlan', 'pnio'], ['eth', 'ipv4', 'gre', 'goose'], ['eth', 'ipv4', 'tcp', 'smb1'], ['eth', 'lldp']
    ]
    for (const ids of stacks) assert.deepStrictEqual(await BuildAndDecode(ids), ids)
})

// Every layer the editor offers, added with its defaults under the parent it is offered for (with the
// stack above, as the editor asks), re-opens as that layer: EtherType payloads match under every parent
// that carries an EtherType (802.1Q, HSR, SNAP, GRE, GENEVE), and every header's defaults are a message
// its decoder recognizes (an HTTP request line, the LLDP mandatory TLVs, an MPLS label entry, …).
test('every edge of the layer graph re-decodes when built from defaults alone', async (): Promise<void> => {
    const route: Map<string, string[]> = new Map([['eth', ['eth']]])
    const queue: string[] = ['eth']
    while (queue.length) {
        const parent: string = queue.shift()!
        for (const next of codec.allowedNextLayers(parent, {ancestors: route.get(parent)!.slice(0, -1)})) {
            if (next.id !== 'raw' && next.id !== 'trailer' && !route.has(next.id)) {
                route.set(next.id, [...route.get(parent)!, next.id])
                queue.push(next.id)
            }
        }
    }
    const failing: string[] = []
    let edges: number = 0
    for (const [parent, ids] of route) {
        for (const next of codec.allowedNextLayers(parent, {ancestors: ids.slice(0, -1)})) {
            if (next.id === 'raw' || next.id === 'trailer') continue
            edges++
            const built: string[] = [...ids, next.id]
            const decoded: string[] = await BuildAndDecode(built).catch((): string[] => [])
            if (decoded.join('/') !== built.join('/')) failing.push(`${parent}→${next.id}`)
        }
    }
    assert.ok(edges > 300, `only ${edges} edges`)
    assert.deepStrictEqual(failing, [])
})

// Every layer the editor offers, built from its defaults, is a message Wireshark reads as that protocol with
// no malformed packet and no warning- or error-level expert info (each frame on its own transport port, and
// TCP and ESP sequence analysis off, so tshark sees no conversation between them). MPLS and VXLAN are the exception: an MPLS label stack and a
// VXLAN header must carry a payload (an inner packet, an inner Ethernet frame), which has no empty form.
const NEEDS_A_PAYLOAD: string[] = ['mpls', 'vxlan']
test('every layer of the layer graph built from defaults is a well-formed message for tshark', {skip: !tsharkAvailable()}, async (): Promise<void> => {
    const route: Map<string, string[]> = new Map([['eth', ['eth']]])
    const queue: string[] = ['eth']
    while (queue.length) {
        const parent: string = queue.shift()!
        for (const next of codec.allowedNextLayers(parent, {ancestors: route.get(parent)!.slice(0, -1)})) {
            if (next.id !== 'raw' && next.id !== 'trailer' && !route.has(next.id)) {
                route.set(next.id, [...route.get(parent)!, next.id])
                queue.push(next.id)
            }
        }
    }
    const stacks: string[][] = []
    const packets: Buffer[] = []
    let port: number = 30000
    for (const [parent, ids] of route) {
        for (const next of codec.allowedNextLayers(parent, {ancestors: ids.slice(0, -1)})) {
            if (next.id === 'raw' || next.id === 'trailer' || NEEDS_A_PAYLOAD.includes(next.id)) continue
            const built: string[] = [...ids, next.id]
            const inputs: {id: string, data: any}[] = built.map((id: string): {id: string, data: any} => ({id: id, data: {}}))
            for (let i: number = 1; i < built.length; i++) {
                const discriminator: {field: string, value: string | number} | null = discriminatorOf(built[i - 1], built[i])
                if (discriminator) inputs[i - 1].data[discriminator.field] = discriminator.value
            }
            for (const input of inputs) {
                if (input.id === 'ipv4') Object.assign(input.data, {sip: '10.0.0.1', dip: '10.0.0.2'})
                if (input.id === 'ipv6') Object.assign(input.data, {sip: 'fe80::1', dip: 'fe80::2'})
                if ((input.id === 'tcp' || input.id === 'udp') && input.data.srcport === undefined) input.data.srcport = port++
            }
            stacks.push(built)
            packets.push((await codec.encode(inputs)).packet)
        }
    }
    const rows: {[field: string]: string[]}[] = tsharkFields(packets, ['_ws.malformed', '_ws.expert.severity', '_ws.expert.message'], ['tcp.analyze_sequence_numbers:FALSE', 'esp.do_esp_sequence_analysis:FALSE'])
    const failing: string[] = []
    rows.forEach((row: {[field: string]: string[]}, index: number): void => {
        const serious: boolean = row['_ws.malformed'].length > 0 || row['_ws.expert.severity'].some((severity: string): boolean => Number(severity) >= 0x00600000)
        if (serious) failing.push(`${stacks[index].join('/')}: ${row['_ws.expert.message'].join(', ')}`)
    })
    assert.ok(packets.length > 300, `only ${packets.length} layers built`)
    assert.deepStrictEqual(failing, [])
})

// A discriminator the input leaves out is filled from the next layer (explicit values win).
test('encode fills an omitted etherType / protocol / nxt from the next layer', async (): Promise<void> => {
    const omitted: {packet: Buffer, errors: any[]} = await codec.encode([{id: 'eth', data: {}}, {id: 'ipv4', data: {}}, {id: 'udp', data: {}}])
    assert.strictEqual(omitted.packet.subarray(12, 14).toString('hex'), '0800')
    assert.strictEqual(omitted.packet[14 + 9], 17)
    assert.deepStrictEqual(omitted.errors.filter((error: any): boolean => error.path === 'etherType' || error.path === 'protocol'), [])
    const ipv6: Buffer = (await codec.encode([{id: 'eth', data: {}}, {id: 'vlan', data: {}}, {id: 'ipv6', data: {}}, {id: 'tcp', data: {}}])).packet
    assert.deepStrictEqual((await codec.decode(ipv6)).map((layer: CodecDecodeResult): string => layer.id), ['eth', 'vlan', 'ipv6', 'tcp'])
    //Explicit values always win, so a deliberately inconsistent packet can still be crafted.
    const explicit: Buffer = (await codec.encode([{id: 'eth', data: {etherType: '86dd'}}, {id: 'ipv4', data: {protocol: 0}}, {id: 'udp', data: {}}])).packet
    assert.strictEqual(explicit.subarray(12, 14).toString('hex'), '86dd')
    assert.strictEqual(explicit[14 + 9], 0)
    //Nothing to infer from: still the old default, reported as a defaulted field.
    const leaf: {packet: Buffer, errors: any[]} = await codec.encode([{id: 'eth', data: {}}, {id: 'raw', data: {data: '00'}}])
    assert.strictEqual(leaf.packet.subarray(12, 14).toString('hex'), '0000')
    assert.ok(leaf.errors.some((error: any): boolean => error.id === 'eth' && error.path === 'etherType' && error.message === 'Not Found' && error.severity === 'info'))
})

test('eth/vlan before LLC with etherType omitted carries the IEEE 802.3 length', async (): Promise<void> => {
    for (const ids of [['eth', 'llc', 'stp'], ['eth', 'vlan', 'llc', 'stp']]) {
        const inputs: {id: string, data: any}[] = ids.map((id: string): {id: string, data: any} => ({id: id, data: id === 'llc' ? {dsap: 0x42, ssap: 0x42} : {}}))
        const result: {packet: Buffer, errors: any[]} = await codec.encode(inputs)
        const offset: number = ids.includes('vlan') ? 16 : 12
        const headerEnd: number = offset + 2
        assert.strictEqual(result.packet.readUInt16BE(offset), result.packet.length - headerEnd)
        assert.deepStrictEqual(result.errors.filter((error: any): boolean => error.path === 'etherType'), [])
        assert.deepStrictEqual((await codec.decode(result.packet)).map((layer: CodecDecodeResult): string => layer.id).slice(0, ids.length), ids)
    }
})

// An editor keeps its layer objects and re-encodes them after edits: an inferred discriminator must
// not be written back into them, or the next encode would replay it as an explicit (stale) value.
test('an inferred discriminator is not written back into the caller input', async (): Promise<void> => {
    const inputs: {id: string, data: any}[] = [{id: 'eth', data: {}}, {id: 'ipv4', data: {}}, {id: 'udp', data: {}}]
    assert.strictEqual((await codec.encode(inputs)).packet.subarray(12, 14).toString('hex'), '0800')
    assert.deepStrictEqual(inputs.map((input: {id: string, data: any}): any => input.data), [{}, {}, {}])
    inputs[1] = {id: 'ipv6', data: {}}
    assert.strictEqual((await codec.encode(inputs)).packet.subarray(12, 14).toString('hex'), '86dd')
    const llc: {id: string, data: any}[] = [{id: 'eth', data: {}}, {id: 'llc', data: {dsap: 0x42, ssap: 0x42}}, {id: 'stp', data: {}}]
    await codec.encode(llc)
    assert.deepStrictEqual(llc[0].data, {})
})

// The menu lists what decode reads: every pair of adjacent layers any fixture decodes to is offered by
// allowedNextLayers(parent, {ancestors}). Children matched by content declare the parents they follow
// (heuristicParents), which their match() reads too: Ethernet in VXLAN, GRE and GENEVE, IP in a GTP-U
// G-PDU, TLS records and IEC 104 APDUs after one another in a TCP segment.
test('every pair of adjacent layers a fixture decodes to is listed by allowedNextLayers', async (): Promise<void> => {
    const missing: Set<string> = new Set()
    for (const name of AllPacketFixtureNames()) {
        const ids: string[] = (await codec.decode(LoadPacket(name).buffer)).map((layer: CodecDecodeResult): string => layer.id)
        for (let i: number = 1; i < ids.length; i++) {
            if (!codec.allowedNextLayers(ids[i - 1], {ancestors: ids.slice(0, i - 1)}).some((next: NextLayer): boolean => next.id === ids[i])) missing.add(`${ids[i - 1]} → ${ids[i]} (${name})`)
        }
    }
    assert.deepStrictEqual([...missing], [])
})

test('tunnels, TLS records and IEC 104 APDUs list the layers decode reads after them, with the value to set', (): void => {
    const discriminator = (parent: string, child: string, ancestors: string[]): unknown => {
        const next: NextLayer | undefined = codec.allowedNextLayers(parent, {ancestors: ancestors}).find((layer: NextLayer): boolean => layer.id === child)
        return next ? next.discriminator : 'not listed'
    }
    assert.strictEqual(discriminator('vxlan', 'eth', ['eth', 'ipv4', 'udp']), null)
    for (const tunnel of ['gre', 'geneve']) assert.deepStrictEqual(discriminator(tunnel, 'eth', ['eth', 'ipv4']), {field: 'protocolType', value: '6558'}, tunnel)
    for (const ip of ['ipv4', 'ipv6']) assert.deepStrictEqual(discriminator('gtp', ip, ['eth', 'ipv4', 'udp']), {field: 'msgType', value: 255}, ip)
    //MPLS keeps its payload as a field: nothing decodes after it
    assert.strictEqual(discriminator('mpls', 'eth', ['eth']), 'not listed')
    const tls: string[] = ['tls-handshake', 'tls-ccsp', 'tls-alert', 'tls-appdata', 'tls-heartbeat']
    for (const parent of tls) for (const child of tls) assert.strictEqual(discriminator(parent, child, ['eth', 'ipv4', 'tcp']), null, `${parent} → ${child}`)
    const iec104: string[] = ['IEC104_I_Frame', 'IEC104_S_Frame', 'IEC104_U_Frame']
    for (const parent of iec104) for (const child of iec104) assert.strictEqual(discriminator(parent, child, ['eth', 'ipv4', 'tcp']), null, `${parent} → ${child}`)
})

// The value a content-matched child needs of its parent is set by encode when the parent leaves it out,
// as a demux field is; one given that is not it is reported by checkConsistency()
test('encode sets the parent value a content-matched child needs, and checkConsistency reports another one', async (): Promise<void> => {
    const ipv4: CodecEncodeInput = {id: 'ipv4', data: {sip: '10.0.0.1', dip: '10.0.0.2'}}
    const stacks: CodecEncodeInput[][] = [
        [{id: 'eth', data: {}}, ipv4, {id: 'gre', data: {}}, {id: 'eth', data: {}}, ipv4],
        [{id: 'eth', data: {}}, ipv4, {id: 'udp', data: {dstport: 6081}}, {id: 'geneve', data: {}}, {id: 'eth', data: {}}, ipv4],
        [{id: 'eth', data: {}}, ipv4, {id: 'udp', data: {dstport: 2152}}, {id: 'gtp', data: {}}, ipv4, {id: 'icmp', data: {}}],
        [{id: 'eth', data: {}}, ipv4, {id: 'udp', data: {dstport: 2152}}, {id: 'gtp', data: {}}, {id: 'ipv6', data: {sip: '::1', dip: '::2'}}, {id: 'icmpv6', data: {}}]
    ]
    for (const stack of stacks) {
        const decoded: CodecDecodeResult[] = await codec.decode((await codec.encode(stack)).packet)
        assert.deepStrictEqual(decoded.map((layer: CodecDecodeResult): string => layer.id), stack.map((layer: CodecEncodeInput): string => layer.id))
        assert.deepStrictEqual(codec.checkConsistency(decoded), [])
    }
    const gre: ConsistencyIssue[] = codec.checkConsistency([{id: 'eth', data: {}}, ipv4, {id: 'gre', data: {protocolType: '0800'}}, {id: 'eth', data: {}}])
    assert.deepStrictEqual(gre.map((issue: ConsistencyIssue): unknown[] => [issue.index, issue.field, issue.actual, issue.suggestion, issue.kind]), [[2, 'protocolType', '0800', {field: 'protocolType', value: '6558'}, 'discriminator']])
    const gtp: ConsistencyIssue[] = codec.checkConsistency([{id: 'eth', data: {}}, ipv4, {id: 'udp', data: {dstport: 2152}}, {id: 'gtp', data: {msgType: 1}}, ipv4])
    assert.deepStrictEqual(gtp.map((issue: ConsistencyIssue): unknown[] => [issue.index, issue.field, issue.actual, issue.suggestion]), [[3, 'msgType', 1, {field: 'msgType', value: 255}]])
})
