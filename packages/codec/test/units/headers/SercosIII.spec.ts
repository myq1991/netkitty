import {test} from 'node:test'
import assert from 'node:assert'
import {LoadPacket} from '../../lib/Fixtures'
import {AssertRoundTrip, AssertDecodeSurvives, AssertLayers, Layer, codec} from '../../lib/RoundTrip'
import {CodecDecodeResult} from '../../../src/types/CodecDecodeResult'
import {CodecEncodeResult} from '../../../src/types/CodecEncodeResult'
import {CodecEncodeInput} from '../../../src/types/CodecEncodeInput'

async function fixtureLayers(name: string): Promise<CodecEncodeInput[]> {
    return (await codec.decode(LoadPacket(name).buffer)).map((layer: CodecDecodeResult): CodecEncodeInput => ({id: layer.id, data: layer.data}))
}

// Sercos III (ethertype 0x88CD) MDT0 carrying the Master Sync Telegram (MST). The 6-byte header —
// Telegram Type byte (channel/type/cycle-count-valid/telegram number) + Phase field byte + CRC32 —
// is structured; the per-device body is kept verbatim. Byte-perfect decode→encode.
test('Sercos III MDT0: MST header fields + byte-perfect round-trip', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('sercos3/mdt0').buffer)
    AssertLayers(decoded, ['eth', 'sercos3'])
    const s: any = Layer(decoded, 'sercos3').data
    assert.strictEqual(s.channel, 0, 'P-Telegram')
    assert.strictEqual(s.telegramType, 0, 'MDT')
    assert.strictEqual(s.cycleCountValid, 1, 'cycle count valid')
    assert.strictEqual(s.reserved, 0, 'byte-0 reserved bit')
    assert.strictEqual(s.telegramNumber, 0, 'telegram 0')
    assert.strictEqual(s.phase, 2, 'communication phase CP2')
    assert.strictEqual(s.cycleCnt, 0, 'cycle count')
    assert.strictEqual(s.crc32, '12345678', 'MST CRC32 written as given (a placeholder in this hand-built frame)')
})

// AT0 (Acknowledge Telegram) — the same EtherType, distinguished only by the Telegram Type bit (0x40).
test('Sercos III AT0: telegram type bit distinguishes AT from MDT + byte-perfect round-trip', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('sercos3/at0').buffer)
    AssertLayers(decoded, ['eth', 'sercos3'])
    const s: any = Layer(decoded, 'sercos3').data
    assert.strictEqual(s.telegramType, 1, 'AT')
    assert.strictEqual(s.telegramNumber, 0, 'telegram 0')
    assert.strictEqual(s.phase, 2, 'communication phase CP2')
    assert.strictEqual(s.crc32, '90abcdef', 'MST CRC32 written as given (a placeholder in this hand-built frame)')
})

// Crafting: a minimal MDT is assembled from header fields only. The Phase field byte is reassembled from
// the disjoint phase (0x8f) and cycle-count (0x70) sub-values, and the byte-0 reserved bit is preserved;
// the crafted frame must re-encode byte-identically.
test('Sercos III faithfully encodes a crafted telegram and reassembles the phase byte', async (): Promise<void> => {
    const {packet}: CodecEncodeResult = await codec.encode([
        {id: 'eth', data: {dmac: '01:11:11:11:11:11', smac: '00:11:22:33:44:55', etherType: '88cd'}},
        {id: 'sercos3', data: {
            channel: 1, telegramType: 0, cycleCountValid: 1, reserved: 1, telegramNumber: 3,
            phase: 2, cycleCnt: 3, crc32: 'aabbccdd', data: 'cafe'
        }}
    ])
    const decoded: CodecDecodeResult[] = await codec.decode(packet)
    AssertLayers(decoded, ['eth', 'sercos3'])
    const s: any = Layer(decoded, 'sercos3').data
    assert.strictEqual(s.channel, 1, 'S-Telegram')
    assert.strictEqual(s.telegramType, 0, 'MDT')
    assert.strictEqual(s.reserved, 1, 'byte-0 reserved bit preserved')
    assert.strictEqual(s.telegramNumber, 3)
    assert.strictEqual(s.phase, 2, 'phase decoded back from reassembled byte 1')
    assert.strictEqual(s.cycleCnt, 3, 'cycle count decoded back from reassembled byte 1')
    // byte 1 must be (phase & 0x8f) | (cycleCnt << 4) = 0x02 | 0x30 = 0x32
    assert.strictEqual(packet[14 + 1], 0x32, 'phase byte reassembled from disjoint phase + cycleCnt')
    assert.strictEqual(s.crc32, 'aabbccdd', 'CRC32 honored verbatim')
    assert.strictEqual(s.data, 'cafe')
    assert.strictEqual((await codec.encode(decoded)).packet.toString('hex'), packet.toString('hex'), 'byte-perfect')
})

// Negative: a 0x88CD frame shorter than the 6-byte MST header must NOT be claimed as Sercos III (it
// falls through to raw); and a truncated Sercos III frame must survive decode without throwing.
test('Sercos III requires the 6-byte header, and truncation survives', async (): Promise<void> => {
    const {packet}: CodecEncodeResult = await codec.encode([
        {id: 'eth', data: {dmac: '01:11:11:11:11:11', smac: '00:11:22:33:44:55', etherType: '88cd'}},
        // only 4 payload bytes — below the 6-byte MST header, so not Sercos III
        {id: 'raw', data: {data: '20021234'}}
    ])
    const decoded: CodecDecodeResult[] = await codec.decode(packet)
    assert.ok(!decoded.some((l: CodecDecodeResult): boolean => l.id === 'sercos3'), 'sub-header frame must not be claimed as Sercos III')
    assert.strictEqual(decoded[decoded.length - 1].id, 'raw')

    // Truncating the per-device body (Ethernet header + MST header intact) still decodes and survives.
    const full: Buffer = LoadPacket('sercos3/mdt0').buffer
    const survived: CodecDecodeResult[] = await AssertDecodeSurvives(full.subarray(0, full.length - 4))
    AssertLayers(survived, ['eth', 'sercos3'])
})

// A real AT0 (openSAFETY over Sercos III, Wireshark sample capture). The MST CRC32 is CRC-32 (IEEE 802.3)
// over the Ethernet destination, source and EtherType plus the Telegram Type and Phase octets, sent
// little-endian: left out, encode reproduces the captured 0x653ac03b.
test('Sercos III real AT0: MST CRC32 left out reproduces the capture', async (): Promise<void> => {
    const capture: Buffer = LoadPacket('sercos3/at0-cp4-opensafety').buffer
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(capture)
    const s: any = Layer(decoded, 'sercos3').data
    assert.strictEqual(s.phase, 4, 'CP4')
    assert.strictEqual(s.cycleCnt, 2)
    assert.strictEqual(s.crc32, '3bc03a65', 'tshark: siii.mst.crc32 0x653ac03b')
    const layers: CodecEncodeInput[] = await fixtureLayers('sercos3/at0-cp4-opensafety')
    delete layers[1].data.crc32
    assert.strictEqual((await codec.encode(layers)).packet.toString('hex'), capture.toString('hex'))
    //The CRC covers the cycle count (byte 1): the capture's next cycle carries 0x788dd05f.
    layers[1].data.cycleCnt = 3
    const next: Buffer = (await codec.encode(layers)).packet
    assert.strictEqual(next.subarray(16, 20).toString('hex'), '5fd08d78')
})

// Any given CRC, 0 included, is written as given.
test('Sercos III writes an explicit CRC32 as given, zero included', async (): Promise<void> => {
    const layers: CodecEncodeInput[] = await fixtureLayers('sercos3/at0-cp4-opensafety')
    layers[1].data.crc32 = '00000000'
    const packet: Buffer = (await codec.encode(layers)).packet
    assert.strictEqual(packet.subarray(16, 20).toString('hex'), '00000000')
})

// A Sercos III layer added with nothing filled in re-opens as Sercos III with a computed CRC32; with no
// Ethernet header beneath there is nothing to compute it over, which is reported.
test('Sercos III built from defaults re-decodes with a computed CRC32', async (): Promise<void> => {
    const {packet}: CodecEncodeResult = await codec.encode([{id: 'eth', data: {}}, {id: 'sercos3', data: {}}])
    const decoded: CodecDecodeResult[] = await codec.decode(packet)
    AssertLayers(decoded, ['eth', 'sercos3'])
    assert.notStrictEqual((Layer(decoded, 'sercos3').data as any).crc32, '00000000')
    const alone: CodecEncodeResult = await codec.encode([{id: 'sercos3', data: {}}])
    assert.strictEqual(alone.packet.subarray(2, 6).toString('hex'), '00000000')
    assert.ok(alone.errors.some((error: any): boolean => error.id === 'sercos3' && error.path === 'crc32'), 'no Ethernet header beneath is reported')
})
