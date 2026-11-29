import {test} from 'node:test'
import assert from 'node:assert'
import {LoadPacket} from '../../lib/Fixtures'
import {AssertRoundTrip, AssertDecodeSurvives, AssertLayers, Layer, codec} from '../../lib/RoundTrip'
import {CodecDecodeResult} from '../../../src/types/CodecDecodeResult'
import {CodecEncodeResult} from '../../../src/types/CodecEncodeResult'
import {CodecEncodeInput} from '../../../src/types/CodecEncodeInput'
import {CodecErrorInfo} from '../../../src/types/CodecErrorInfo'
import {tsharkAvailable, tsharkFields, tsharkVerbose} from '../../lib/Tshark'

// No OSPFv3 capture is available, so every packet here is built by the encoder and judged by tshark:
// its checksum verdict ("[correct]") is only printed in the verbose text, OSPF has no status field.

// eth/ipv6 from a link-local router to AllSPFRouters (ff02::5), hop limit 1, then `layers`.
function ipv6Stack(...layers: CodecEncodeInput[]): CodecEncodeInput[] {
    return [
        {id: 'eth', data: {dmac: '33:33:00:00:00:05', smac: '02:00:00:00:00:01'}},
        {id: 'ipv6', data: {sip: 'fe80::1', dip: 'ff02::5', hllm: 1}},
        ...layers
    ]
}

function ospfv3Bytes(packet: Buffer): string {
    return packet.subarray(54).toString('hex')
}

function warnings(result: CodecEncodeResult): CodecErrorInfo[] {
    return result.errors.filter((error: CodecErrorInfo): boolean => error.severity !== 'info')
}

function assertChecksumCorrect(packet: Buffer, checksum: number): void {
    assert.match(tsharkVerbose(packet), new RegExp(`Checksum: 0x${checksum.toString(16).padStart(4, '0')} \\[correct\\]`), 'tshark: checksum correct')
}

// A Hello with no neighbours is the 16-octet header + the 20-octet Hello body. The checksum covers the
// whole packet with the IPv6 pseudo-header prepended (RFC 5340 A.3.1). Left out, the Hello body takes
// its defaults: priority 1, Options V6|E|R, hello interval 10, dead interval 40.
test('OSPFv3 Hello with no neighbours: 36 octets, checksum over the IPv6 pseudo-header', async (): Promise<void> => {
    const built: CodecEncodeResult = await codec.encode(ipv6Stack({id: 'ospfv3', data: {type: 1, routerId: '1.1.1.1', areaId: '0.0.0.0'}}))
    assert.strictEqual(ospfv3Bytes(built.packet), '03010024' + '01010101' + '00000000' + 'fb8c' + '00' + '00' +
        '00000000' + '01' + '000013' + '000a' + '0028' + '00000000' + '00000000')
    assert.deepStrictEqual(warnings(built), [])
    assert.strictEqual(built.packet[20], 89, 'IPv6 Next Header 89, inferred from ospfv3')
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(built.packet)
    AssertLayers(decoded, ['eth', 'ipv6', 'ospfv3'])
    assert.deepStrictEqual(Layer(decoded, 'ospfv3').data, {
        version: 3, type: 1, packetLength: 36, routerId: '1.1.1.1', areaId: '0.0.0.0', checksum: 0xfb8c, instanceId: 0, reserved: '00',
        hello: {interfaceId: 0, routerPriority: 1, options: 0x13, helloInterval: 10, routerDeadInterval: 40,
            designatedRouter: '0.0.0.0', backupDesignatedRouter: '0.0.0.0', neighbors: []}
    })
    //The same Hello with every body field zero, checked against a hand computation and tshark.
    const zero: CodecEncodeResult = await codec.encode(ipv6Stack({id: 'ospfv3', data: {
        routerId: '1.1.1.1', areaId: '0.0.0.0', hello: {routerPriority: 0, options: 0, helloInterval: 0, routerDeadInterval: 0}
    }}))
    assert.strictEqual(ospfv3Bytes(zero.packet), '030100240101010100000000fcd1' + '0000' + '00'.repeat(20))
    if (!tsharkAvailable()) return
    assertChecksumCorrect(built.packet, 0xfb8c)
    assertChecksumCorrect(zero.packet, 0xfcd1)
})

test('OSPFv3 Hello with two neighbours: tshark reads the same fields and a correct checksum', async (): Promise<void> => {
    const {packet}: CodecEncodeResult = await codec.encode(ipv6Stack({id: 'ospfv3', data: {
        routerId: '1.1.1.1', areaId: '0.0.0.1', instanceId: 0,
        hello: {interfaceId: 5, routerPriority: 1, options: 0x13, helloInterval: 10, routerDeadInterval: 40,
            designatedRouter: '1.1.1.1', backupDesignatedRouter: '2.2.2.2', neighbors: ['2.2.2.2', '3.3.3.3']}
    }}))
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(packet)
    const ospfv3: any = Layer(decoded, 'ospfv3').data
    assert.strictEqual(ospfv3.packetLength, 44, '16-octet header + 20-octet Hello + 2 neighbour IDs')
    assert.deepStrictEqual(ospfv3.hello.neighbors, ['2.2.2.2', '3.3.3.3'])
    if (!tsharkAvailable()) return
    const fields: string[] = ['ospf.version', 'ospf.packet_length', 'ospf.srcrouter', 'ospf.area_id', 'ospf.v3.instance_id', 'ospf.hello.interface_id',
        'ospf.hello.router_priority', 'ospf.v3.options', 'ospf.hello.hello_interval', 'ospf.hello.router_dead_interval',
        'ospf.hello.designated_router', 'ospf.hello.backup_designated_router', 'ospf.hello.active_neighbor', '_ws.malformed']
    const row: {[field: string]: string[]} = tsharkFields([packet], fields)[0]
    assert.deepStrictEqual(row, {
        'ospf.version': ['3'], 'ospf.packet_length': ['44'], 'ospf.srcrouter': ['1.1.1.1'], 'ospf.area_id': ['0.0.0.1'], 'ospf.v3.instance_id': ['0'],
        'ospf.hello.interface_id': ['5'], 'ospf.hello.router_priority': ['1'], 'ospf.v3.options': ['0x000013'], 'ospf.hello.hello_interval': ['10'],
        'ospf.hello.router_dead_interval': ['40'], 'ospf.hello.designated_router': ['1.1.1.1'], 'ospf.hello.backup_designated_router': ['2.2.2.2'],
        'ospf.hello.active_neighbor': ['2.2.2.2', '3.3.3.3'], '_ws.malformed': []
    })
    assertChecksumCorrect(packet, ospfv3.checksum)
})

// A non-Hello type keeps its body verbatim as rawBody: an LS Acknowledgment carrying one 20-octet LSA
// header (a Router-LSA).
test('OSPFv3 non-Hello type keeps its body as rawBody (byte-perfect)', async (): Promise<void> => {
    const lsaHeader: string = '0001' + '2001' + '00000000' + '01010101' + '80000001' + 'a5c3' + '0028'
    const {packet}: CodecEncodeResult = await codec.encode(ipv6Stack({id: 'ospfv3', data: {type: 5, routerId: '1.1.1.1', areaId: '0.0.0.0', rawBody: lsaHeader}}))
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(packet)
    const ospfv3: any = Layer(decoded, 'ospfv3').data
    assert.strictEqual(ospfv3.type, 5, 'LS Acknowledgment')
    assert.strictEqual(ospfv3.packetLength, 36)
    assert.strictEqual(ospfv3.rawBody, lsaHeader, 'body preserved verbatim')
    assert.ok(!ospfv3.hello || ospfv3.hello.interfaceId === undefined, 'Hello body not decoded for a non-Hello type')
    if (tsharkAvailable()) assertChecksumCorrect(packet, ospfv3.checksum)
})

// AH is how OSPFv3 is authenticated (RFC 4552): the IPv6 layer beneath is still the one the checksum
// pseudo-header comes from.
test('OSPFv3 behind AH decodes as OSPFv3 and its checksum uses the IPv6 pseudo-header', async (): Promise<void> => {
    const {packet}: CodecEncodeResult = await codec.encode(ipv6Stack(
        {id: 'ah', data: {spi: 256, sequenceNumber: 1, icv: '000000000000000000000000'}},
        {id: 'ospfv3', data: {routerId: '1.1.1.1', areaId: '0.0.0.0'}}
    ))
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(packet)
    AssertLayers(decoded, ['eth', 'ipv6', 'ah', 'ospfv3'])
    const ospfv3: any = Layer(decoded, 'ospfv3').data
    assert.strictEqual(ospfv3.checksum, 0xfb8c, 'the same checksum as without AH: same pseudo-header, same packet')
    if (tsharkAvailable()) assertChecksumCorrect(packet, ospfv3.checksum)
})

// An OSPFv3 layer added with nothing filled in re-opens as OSPFv3 and dissects cleanly.
test('OSPFv3 built from defaults re-decodes as OSPFv3', async (): Promise<void> => {
    const result: CodecEncodeResult = await codec.encode([{id: 'eth', data: {}}, {id: 'ipv6', data: {}}, {id: 'ospfv3', data: {}}])
    assert.deepStrictEqual(warnings(result), [])
    AssertLayers(await codec.decode(result.packet), ['eth', 'ipv6', 'ospfv3'])
    if (!tsharkAvailable()) return
    assert.deepStrictEqual(tsharkFields([result.packet], ['ospf.version', 'ospf.msg', '_ws.malformed'])[0], {'ospf.version': ['3'], 'ospf.msg': ['1'], '_ws.malformed': []})
})

// Any given value, 0 included, is written as given.
test('OSPFv3 writes an explicit Packet Length and checksum as given, zero included', async (): Promise<void> => {
    const {packet}: CodecEncodeResult = await codec.encode(ipv6Stack({id: 'ospfv3', data: {routerId: '1.1.1.1', areaId: '0.0.0.0', packetLength: 0, checksum: 0}}))
    assert.strictEqual(packet.readUInt16BE(54 + 2), 0, 'Packet Length 0 on the wire')
    assert.strictEqual(packet.readUInt16BE(54 + 12), 0, 'checksum 0 on the wire')
    assert.strictEqual(packet.length - 54, 36, 'the Hello body is still written in full')
})

// OSPFv3 runs over IPv6. Without an IPv6 layer the checksum has no pseudo-header: it is written as 0
// with a warning, and the packet does not decode as OSPFv3 over IPv4.
test('OSPFv3 without an IPv6 layer beneath: checksum 0 with a warning', async (): Promise<void> => {
    const result: CodecEncodeResult = await codec.encode([{id: 'eth', data: {}}, {id: 'ipv4', data: {}}, {id: 'ospfv3', data: {}}])
    assert.deepStrictEqual(warnings(result), [{
        id: 'ospfv3', path: 'checksum', message: 'Cannot compute OSPFv3 checksum: no IPv6 layer beneath OSPFv3', severity: 'warning', layerIndex: 2
    }])
    assert.strictEqual(result.packet.readUInt16BE(34 + 12), 0)
    const decoded: CodecDecodeResult[] = await codec.decode(result.packet)
    assert.ok(!decoded.some((layer: CodecDecodeResult): boolean => layer.id === 'ospfv3' || layer.id === 'ospf'), 'neither OSPFv3 over IPv4 nor OSPFv2 with version 3')
})

// No capture means OSPFv3 is not in the fixture-driven fuzz corpus: cut a Hello at every length here
// instead. Decode must survive and its tree must encode again as the cut bytes: a layer the cut leaves
// its fields unable to hold is left to raw from that layer on.
test('OSPFv3 truncated: decode survives and its tree encodes again as the cut bytes', async (): Promise<void> => {
    const {packet}: CodecEncodeResult = await codec.encode(ipv6Stack({id: 'ospfv3', data: {
        routerId: '1.1.1.1', areaId: '0.0.0.0', hello: {neighbors: ['2.2.2.2', '3.3.3.3']}
    }}))
    for (let length: number = 54; length < packet.length; length++) {
        const decoded: CodecDecodeResult[] = await AssertDecodeSurvives(packet.subarray(0, length))
        const reencoded: CodecEncodeResult = await codec.encode(decoded)
        assert.strictEqual(reencoded.packet.toString('hex'), packet.subarray(0, length).toString('hex'), `cut at ${length}`)
        assert.deepStrictEqual(reencoded.errors.filter((error: CodecErrorInfo): boolean => /^(Encode|Decode) error:/.test(error.message)), [], `cut at ${length}`)
    }
})

// Version tells the two apart on protocol number 89: every OSPFv2 capture still decodes as ospf, and an
// OSPFv3 packet over IPv6 is never taken for OSPFv2.
test('OSPFv2 captures still decode as ospf, OSPFv3 as ospfv3', async (): Promise<void> => {
    //The MD5-authenticated Hello carries its authentication data after the packet, which decodes as raw.
    for (const name of ['ospf/hello', 'ospf/db-description', 'ospf/md5-hello']) {
        AssertLayers((await AssertRoundTrip(LoadPacket(name).buffer)).slice(0, 3), ['eth', 'ipv4', 'ospf'])
    }
    const {packet}: CodecEncodeResult = await codec.encode(ipv6Stack({id: 'ospfv3', data: {routerId: '1.1.1.1', areaId: '0.0.0.0'}}))
    AssertLayers(await codec.decode(packet), ['eth', 'ipv6', 'ospfv3'])
})
