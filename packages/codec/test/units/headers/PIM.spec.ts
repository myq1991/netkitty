import {test} from 'node:test'
import assert from 'node:assert'
import {LoadPacket} from '../../lib/Fixtures'
import {AssertRoundTrip, AssertDecodeSurvives, AssertLayers, Layer, codec} from '../../lib/RoundTrip'
import {CodecDecodeResult} from '../../../src/types/CodecDecodeResult'
import {CodecEncodeResult} from '../../../src/types/CodecEncodeResult'
import {CodecEncodeInput} from '../../../src/types/CodecEncodeInput'
import {tsharkAvailable, tsharkLayers, TsharkLayers} from '../../lib/Tshark'

async function fixtureLayers(name: string): Promise<CodecEncodeInput[]> {
    return (await codec.decode(LoadPacket(name).buffer)).map((layer: CodecDecodeResult): CodecEncodeInput => ({id: layer.id, data: layer.data}))
}

// PIM-SM v2 (ipproto 103) Hello message — 4-byte header (version/type + reserved + checksum) followed
// by the Hello options body, kept verbatim. Decode layering + byte-perfect round-trip.
test('PIM Hello: header + verbatim body + byte-perfect round-trip', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('pim/hello').buffer)
    AssertLayers(decoded, ['eth', 'ipv4', 'pim'])
    const pim: any = Layer(decoded, 'pim').data
    assert.strictEqual(pim.version, 2, 'PIMv2')
    assert.strictEqual(pim.type, 0, 'Hello')
    assert.strictEqual(pim.reserved, '00', 'reserved byte kept verbatim')
    assert.strictEqual(pim.checksum, 0x67ca, 'checksum as captured')
    assert.strictEqual(pim.body, '000100020069001300040000000100140004aabbccdd', 'Hello options body verbatim')
})

// Crafting: a minimal PIM message (version 2, type 0, empty body) — the fixed 4-byte header alone must
// re-encode byte-identically, defaulting version to 2 and honoring the supplied checksum verbatim.
test('PIM faithfully encodes a crafted minimal Hello and honors the checksum verbatim', async (): Promise<void> => {
    const {packet}: CodecEncodeResult = await codec.encode([
        {id: 'eth', data: {dmac: '01:00:5e:00:00:0d', smac: '00:00:00:00:00:01', etherType: '0800'}},
        {id: 'ipv4', data: {sip: '192.0.2.1', dip: '224.0.0.13', ttl: 1, protocol: 103}},
        {id: 'pim', data: {version: 2, type: 0, reserved: '00', checksum: 0x1234}}
    ])
    const decoded: CodecDecodeResult[] = await codec.decode(packet)
    AssertLayers(decoded, ['eth', 'ipv4', 'pim'])
    const pim: any = Layer(decoded, 'pim').data
    assert.strictEqual(pim.version, 2, 'PIMv2')
    assert.strictEqual(pim.type, 0, 'Hello')
    assert.strictEqual(pim.checksum, 0x1234, 'supplied checksum honored, not recomputed')
    assert.strictEqual(pim.body, '', 'empty body')
    assert.strictEqual((await codec.encode(decoded)).packet.toString('hex'), packet.toString('hex'), 'byte-perfect')
})

// honor semantics for a non-Hello type + non-canonical reserved byte: a crafted Join/Prune (type 3)
// with a body and a non-zero reserved byte must round-trip byte-for-byte (reserved re-emitted verbatim).
test('PIM honors a crafted Join/Prune with a non-zero reserved byte and a body', async (): Promise<void> => {
    const {packet}: CodecEncodeResult = await codec.encode([
        {id: 'eth', data: {dmac: '01:00:5e:00:00:0d', smac: '00:00:00:00:00:01', etherType: '0800'}},
        {id: 'ipv4', data: {sip: '192.0.2.2', dip: '224.0.0.13', ttl: 1, protocol: 103}},
        {id: 'pim', data: {version: 2, type: 3, reserved: 'ab', checksum: 0xbeef, body: '0102030405060708'}}
    ])
    const decoded: CodecDecodeResult[] = await codec.decode(packet)
    const pim: any = Layer(decoded, 'pim').data
    assert.strictEqual(pim.type, 3, 'Join/Prune')
    assert.strictEqual(pim.reserved, 'ab', 'non-canonical reserved byte kept verbatim')
    assert.strictEqual(pim.checksum, 0xbeef, 'checksum honored verbatim')
    assert.strictEqual(pim.body, '0102030405060708', 'body verbatim')
    assert.strictEqual((await codec.encode(decoded)).packet.toString('hex'), packet.toString('hex'), 'byte-perfect')
})

// Negative: a truncated PIM message must survive decode without throwing; and an IP/103 payload shorter
// than the 4-byte fixed header must NOT be claimed as PIM (falls through to raw).
test('PIM truncation survives, and a sub-header IP/103 payload is not claimed as PIM', async (): Promise<void> => {
    const full: Buffer = LoadPacket('pim/hello').buffer
    // truncate mid-body — decode must not throw and must still produce layers
    await AssertDecodeSurvives(full.subarray(0, full.length - 5))
    // truncate to just 2 bytes of PIM payload (< 4-byte header): PIM must not match, trailing goes raw
    const decoded: CodecDecodeResult[] = await codec.decode(full.subarray(0, 36))
    assert.ok(!decoded.some((l: CodecDecodeResult): boolean => l.id === 'pim'), 'sub-header payload must not be claimed as PIM')
    assert.strictEqual(decoded[decoded.length - 1].id, 'raw', 'the 2 stray bytes fall through to raw')
})

// Real PIM over IPv6: the checksum adds the IPv6 pseudo-header (next header 103); a Register covers only
// its 8-byte header (pseudo-header length 8), not the encapsulated data packet.
test('PIM over IPv6: Hello and Register captures decode and round-trip', async (): Promise<void> => {
    const hello: any = Layer(await AssertRoundTrip(LoadPacket('pim/ipv6-hello').buffer), 'pim').data
    assert.strictEqual(hello.type, 0, 'Hello')
    assert.strictEqual(hello.checksum, 0x9ff4)
    const register: any = Layer(await AssertRoundTrip(LoadPacket('pim/ipv6-register').buffer), 'pim').data
    assert.strictEqual(register.type, 1, 'Register')
    assert.strictEqual(register.checksum, 0xe859)
    assert.ok(register.body.startsWith('000000006'), 'Register flags then the encapsulated IPv6 packet, verbatim')
})

// Left out, the checksum is computed: over the whole message on IPv4, plus the pseudo-header on IPv6, and
// over the 8-byte header only for a Register — each capture reproduces its own bytes. Given, it is
// written as given, 0 included.
test('PIM checksum: computed when left out, written as given otherwise', async (): Promise<void> => {
    for (const name of ['pim/hello', 'pim/ipv6-hello', 'pim/ipv6-register']) {
        const layers: CodecEncodeInput[] = await fixtureLayers(name)
        delete (layers[2].data as any).checksum
        assert.strictEqual((await codec.encode(layers)).packet.toString('hex'), LoadPacket(name).hex, `${name}: left out, the captured checksum is computed`)
    }
    const layers: CodecEncodeInput[] = await fixtureLayers('pim/ipv6-register')
    ;(layers[2].data as any).checksum = 0
    const packet: Buffer = (await codec.encode(layers)).packet
    assert.strictEqual(packet.readUInt16BE(14 + 40 + 2), 0, 'explicit 0 is written as 0')
    assert.strictEqual(packet.length, LoadPacket('pim/ipv6-register').buffer.length)
})

test('PIM version defaults to 2 when left out', async (): Promise<void> => {
    const {packet}: CodecEncodeResult = await codec.encode([
        {id: 'eth', data: {dmac: '01:00:5e:00:00:0d', smac: '00:00:00:00:00:01', etherType: '0800'}},
        {id: 'ipv4', data: {sip: '192.0.2.1', dip: '224.0.0.13', ttl: 1, protocol: 103}},
        {id: 'pim', data: {type: 0, reserved: '00'}}
    ])
    assert.strictEqual(Layer(await codec.decode(packet), 'pim').data.version, 2)
})

// Independent oracle for the cases no capture has: a Register over IPv4 (8-byte coverage, no pseudo-header)
// and a Join/Prune over IPv4, both built with the checksum left out, are valid to tshark.
test('PIM over IPv4: a Register and a Join/Prune built with the checksum left out are valid to tshark', {skip: !tsharkAvailable() && 'tshark not installed'}, async (): Promise<void> => {
    //Register: flags 0, then an encapsulated IPv4/UDP packet (20 + 8 + 4 bytes).
    const inner: string = '4500002000004000401100000a0000010a000002' + '04d2162e000c0000' + 'deadbeef'
    const register: CodecEncodeResult = await codec.encode([
        {id: 'eth', data: {dmac: '00:00:00:00:00:02', smac: '00:00:00:00:00:01', etherType: '0800'}},
        {id: 'ipv4', data: {sip: '192.0.2.1', dip: '192.0.2.9', ttl: 64, protocol: 103}},
        {id: 'pim', data: {type: 1, reserved: '00', body: '00000000' + inner}}
    ])
    const registerLayers: TsharkLayers = tsharkLayers(register.packet)
    assert.strictEqual(registerLayers.pim['pim.type'], '1', 'tshark sees a Register')
    assert.strictEqual(registerLayers.pim['pim.cksum.status'], '1', 'Register: tshark checksum Good')
    //Join/Prune: upstream neighbor 192.0.2.2, 1 group, holdtime 210, group 239.1.1.1/32 with one join.
    const joinPrune: CodecEncodeResult = await codec.encode([
        {id: 'eth', data: {dmac: '01:00:5e:00:00:0d', smac: '00:00:00:00:00:01', etherType: '0800'}},
        {id: 'ipv4', data: {sip: '192.0.2.1', dip: '224.0.0.13', ttl: 1, protocol: 103}},
        {id: 'pim', data: {type: 3, reserved: '00', body: '0100c0000202' + '000100d2' + '01000020ef010101' + '00010000' + '01000720c0000201'}}
    ])
    const joinLayers: TsharkLayers = tsharkLayers(joinPrune.packet)
    assert.strictEqual(joinLayers.pim['pim.type'], '3', 'tshark sees a Join/Prune')
    assert.strictEqual(joinLayers.pim['pim.cksum.status'], '1', 'Join/Prune: tshark checksum Good')
})
