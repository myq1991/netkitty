import {test} from 'node:test'
import assert from 'node:assert'
import {LoadPacket} from '../../lib/Fixtures'
import {AssertRoundTrip, AssertDecodeSurvives, AssertLayers, Layer, codec} from '../../lib/RoundTrip'
import {CodecDecodeResult} from '../../../src/types/CodecDecodeResult'
import {CodecEncodeResult} from '../../../src/types/CodecEncodeResult'
import {CodecEncodeInput} from '../../../src/types/CodecEncodeInput'
import {tsharkAvailable, tsharkLayers} from '../../lib/Tshark'

// The first value tshark reports for `field` anywhere in its layer tree (fields nest under subtrees).
function tsharkField(node: unknown, field: string): unknown {
    if (node === null || typeof node !== 'object') return undefined
    for (const [key, value] of Object.entries(node as object)) {
        if (key === field) return value
        const found: unknown = tsharkField(value, field)
        if (found !== undefined) return found
    }
    return undefined
}

async function fixtureLayers(name: string): Promise<CodecEncodeInput[]> {
    return (await codec.decode(LoadPacket(name).buffer)).map((layer: CodecDecodeResult): CodecEncodeInput => ({id: layer.id, data: layer.data}))
}

// IEEE C37.118.2 command frame (tcp:4712) — the 14-byte common header + body + CHK.
test('C37.118 command frame: common header + body + byte-perfect round-trip', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('c37118/command').buffer)
    AssertLayers(decoded, ['eth', 'ipv4', 'tcp', 'c37118'])
    const c: any = Layer(decoded, 'c37118').data
    assert.strictEqual(c.leadIn, 'aa', 'SYNC lead-in 0xAA')
    assert.strictEqual(c.sync.frameType, 4, 'command frame')
    assert.strictEqual(c.sync.version, 1)
    assert.strictEqual(c.framesize, 18)
    assert.strictEqual(c.idcode, 1)
    assert.strictEqual(c.soc, 0x5f000000, 'second of century')
    assert.strictEqual(c.body, '0001', 'command word')
    assert.strictEqual(c.chk, '1551', 'CRC-CCITT')
})

// Crafting: build a config-2 frame (type 3) with a body and confirm the CHK is placed at FRAMESIZE-2.
test('C37.118 faithfully encodes a crafted config-2 frame (body bounded by FRAMESIZE, CHK at the end)', async (): Promise<void> => {
    const {packet}: CodecEncodeResult = await codec.encode([
        {id: 'eth', data: {dmac: '00:00:00:00:00:00', smac: '00:00:00:00:00:00', etherType: '0800'}},
        {id: 'ipv4', data: {sip: '10.0.0.1', dip: '10.0.0.2', protocol: 6}},
        {id: 'tcp', data: {srcport: 4712, dstport: 40000}},
        {id: 'c37118', data: {
            leadIn: 'aa', sync: {reserved: 0, frameType: 3, version: 1},
            framesize: 23, idcode: 7, soc: 0x60000000, timeQuality: 0, fractionOfSecond: 0,
            body: '11223344556677', chk: 'abcd' // header 14 + 7-byte body + 2-byte CHK = 23
        }}
    ])
    const decoded: CodecDecodeResult[] = await codec.decode(packet)
    AssertLayers(decoded, ['eth', 'ipv4', 'tcp', 'c37118'])
    const c: any = Layer(decoded, 'c37118').data
    assert.strictEqual(c.sync.frameType, 3, 'config-2')
    assert.strictEqual(c.idcode, 7)
    assert.strictEqual(c.body, '11223344556677', 'body preserved verbatim')
    assert.strictEqual(c.chk, 'abcd', 'CHK honored verbatim (a crafted frame may carry any check word)')
    assert.strictEqual((await codec.encode(decoded)).packet.toString('hex'), packet.toString('hex'), 'byte-perfect')
})

// A TCP/4712 payload without the 0xAA SYNC lead-in must fall through to raw.
test('C37.118 rejects a payload without the 0xAA SYNC lead-in (falls through to raw)', async (): Promise<void> => {
    const {packet}: CodecEncodeResult = await codec.encode([
        {id: 'eth', data: {dmac: '00:00:00:00:00:00', smac: '00:00:00:00:00:00', etherType: '0800'}},
        {id: 'ipv4', data: {sip: '10.0.0.1', dip: '10.0.0.2', protocol: 6}},
        {id: 'tcp', data: {srcport: 40000, dstport: 4712}},
        {id: 'raw', data: {data: 'bb41001200015f00000000000000000001'}} // 0xBB, not 0xAA
    ])
    const decoded: CodecDecodeResult[] = await codec.decode(packet)
    assert.ok(!decoded.some((l: CodecDecodeResult): boolean => l.id === 'c37118'), 'must not claim a non-C37.118 payload')
    assert.strictEqual(decoded[decoded.length - 1].id, 'raw')
})

// When FRAMESIZE is omitted from a crafted frame it is derived from the actual body + CHK (14-byte
// header + body + CHK), so the emitted frame is internally consistent.
test('C37.118 auto-computes FRAMESIZE from the body + CHK when omitted', async (): Promise<void> => {
    const {packet}: CodecEncodeResult = await codec.encode([
        {id: 'eth', data: {dmac: '00:00:00:00:00:00', smac: '00:00:00:00:00:00', etherType: '0800'}},
        {id: 'ipv4', data: {sip: '10.0.0.1', dip: '10.0.0.2', protocol: 6}},
        {id: 'tcp', data: {srcport: 4712, dstport: 40000}},
        {id: 'c37118', data: {
            leadIn: 'aa', sync: {reserved: 0, frameType: 4, version: 1},
            idcode: 1, soc: 0, timeQuality: 0, fractionOfSecond: 0, body: '0001', chk: '1551'
        }}
    ])
    const decoded: CodecDecodeResult[] = await codec.decode(packet)
    AssertLayers(decoded, ['eth', 'ipv4', 'tcp', 'c37118'])
    // header 14 + body 2 + CHK 2 = 18
    assert.strictEqual((Layer(decoded, 'c37118').data as any).framesize, 18, 'auto-computed FRAMESIZE')
})

test('C37.118 truncated mid-frame: decode survives without throwing', async (): Promise<void> => {
    const full: Buffer = LoadPacket('c37118/command').buffer
    await AssertDecodeSurvives(full.subarray(0, full.length - 3))
})

// The real command frame with CHK (and FRAMESIZE) left out re-encodes to the captured bytes: CRC-CCITT
// (polynomial 0x1021, initial 0xFFFF) over the 16 octets before the CHK gives the captured 0x1551.
test('C37.118 computes CHK and FRAMESIZE when left out, reproducing the capture', async (): Promise<void> => {
    const capture: Buffer = LoadPacket('c37118/command').buffer
    const layers: CodecEncodeInput[] = await fixtureLayers('c37118/command')
    delete layers[3].data.chk
    delete layers[3].data.framesize
    assert.strictEqual((await codec.encode(layers)).packet.toString('hex'), capture.toString('hex'))
})

// A crafted frame with a different body and CHK left out: tshark's own CRC check reports it Good.
test('C37.118 CHK computed for a crafted frame is good per tshark', async (): Promise<void> => {
    const layers: CodecEncodeInput[] = await fixtureLayers('c37118/command')
    const input: any = layers[3].data
    delete input.chk
    delete input.framesize
    Object.assign(input, {idcode: 42, body: '0002'})
    const {packet}: CodecEncodeResult = await codec.encode(layers)
    const c: any = Layer(await codec.decode(packet), 'c37118').data
    assert.strictEqual(c.framesize, 18)
    assert.notStrictEqual(c.chk, '1551', 'recomputed for the new content')
    if (tsharkAvailable()) assert.strictEqual(tsharkField(tsharkLayers(packet), 'synphasor.checksum.status'), '1', 'tshark: Checksum Status Good')
})

// Any given value, 0 included, is written as given.
test('C37.118 writes an explicit CHK and FRAMESIZE as given, zero included', async (): Promise<void> => {
    const layers: CodecEncodeInput[] = await fixtureLayers('c37118/command')
    Object.assign(layers[3].data, {framesize: 0, chk: '0000'})
    const {packet}: CodecEncodeResult = await codec.encode(layers)
    const frame: Buffer = packet.subarray(packet.length - 18)
    assert.strictEqual(frame.readUInt16BE(2), 0, 'FRAMESIZE 0 on the wire')
    assert.strictEqual(frame.subarray(14).toString('hex'), '00010000', 'body, then CHK 0000')
})

// A C37.118 layer added with nothing filled in (lead-in defaults to 0xAA, version to 1) re-opens as
// C37.118 with FRAMESIZE 16 (header + CHK). (tshark does not dissect a body-less 16-octet frame, so
// its CRC check is covered by the crafted frame above.)
test('C37.118 built from defaults re-decodes as C37.118', async (): Promise<void> => {
    const {packet}: CodecEncodeResult = await codec.encode([{id: 'eth', data: {}}, {id: 'ipv4', data: {}}, {id: 'tcp', data: {dstport: 4712}}, {id: 'c37118', data: {}}])
    const decoded: CodecDecodeResult[] = await codec.decode(packet)
    AssertLayers(decoded, ['eth', 'ipv4', 'tcp', 'c37118'])
    const c: any = Layer(decoded, 'c37118').data
    assert.strictEqual(c.leadIn, 'aa')
    assert.strictEqual(c.sync.version, 1)
    assert.strictEqual(c.framesize, 16)
    assert.match(c.chk, /^[0-9a-f]{4}$/)
})
