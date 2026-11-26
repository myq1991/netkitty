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

// DNP3 (IEEE 1815, tcp:20000) read request — the Data Link header + verbatim data-block payload.
test('DNP3 read request: link header + data blocks + byte-perfect round-trip', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('dnp3/read-request').buffer)
    AssertLayers(decoded, ['eth', 'ipv4', 'tcp', 'dnp3'])
    const dnp3: any = Layer(decoded, 'dnp3').data
    assert.strictEqual(dnp3.start, '0564', 'DNP3 start bytes')
    assert.strictEqual(dnp3.length, 11)
    assert.strictEqual(dnp3.control.dir, true, 'direction bit')
    assert.strictEqual(dnp3.control.prm, true, 'primary')
    assert.strictEqual(dnp3.control.functionCode, 4, 'unconfirmed user data')
    assert.strictEqual(dnp3.destination, 4, 'little-endian destination address')
    assert.strictEqual(dnp3.source, 1, 'little-endian source address')
    assert.strictEqual(dnp3.headerCrc, '0130', 'header CRC, low octet first')
    assert.strictEqual(dnp3.payload, 'c0c0013c0106ff50', 'data block (transport + app + block CRC) kept verbatim')
})

// Crafting: build a link-layer Reset (function 0) with no user data — Length 5, empty payload.
test('DNP3 faithfully encodes a crafted link-layer Reset (no user data)', async (): Promise<void> => {
    const {packet}: CodecEncodeResult = await codec.encode([
        {id: 'eth', data: {dmac: '00:00:00:00:00:00', smac: '00:00:00:00:00:00', etherType: '0800'}},
        {id: 'ipv4', data: {sip: '10.0.0.1', dip: '10.0.0.2', protocol: 6}},
        {id: 'tcp', data: {srcport: 40000, dstport: 20000}},
        {id: 'dnp3', data: {
            start: '0564', length: 5,
            control: {dir: true, prm: true, fcb: false, fcv: false, functionCode: 0},
            destination: 10, source: 20, headerCrc: 'abcd', payload: ''
        }}
    ])
    const decoded: CodecDecodeResult[] = await codec.decode(packet)
    AssertLayers(decoded, ['eth', 'ipv4', 'tcp', 'dnp3'])
    const dnp3: any = Layer(decoded, 'dnp3').data
    assert.strictEqual(dnp3.control.functionCode, 0, 'link reset')
    assert.strictEqual(dnp3.destination, 10)
    assert.strictEqual(dnp3.source, 20)
    assert.strictEqual(dnp3.headerCrc, 'abcd', 'CRC honored verbatim (a crafted frame may carry any CRC)')
    assert.strictEqual(dnp3.payload, '')
    assert.strictEqual((await codec.encode(decoded)).packet.toString('hex'), packet.toString('hex'), 'byte-perfect')
})

// A TCP/20000 payload without the 0x0564 start signature must fall through to raw.
test('DNP3 rejects a payload without the 0x0564 start signature (falls through to raw)', async (): Promise<void> => {
    const {packet}: CodecEncodeResult = await codec.encode([
        {id: 'eth', data: {dmac: '00:00:00:00:00:00', smac: '00:00:00:00:00:00', etherType: '0800'}},
        {id: 'ipv4', data: {sip: '10.0.0.1', dip: '10.0.0.2', protocol: 6}},
        {id: 'tcp', data: {srcport: 40000, dstport: 20000}},
        {id: 'raw', data: {data: 'deadbeef0bc404000100abcd'}} // no 0564 start
    ])
    const decoded: CodecDecodeResult[] = await codec.decode(packet)
    assert.ok(!decoded.some((l: CodecDecodeResult): boolean => l.id === 'dnp3'), 'must not claim a non-DNP3 payload')
    assert.strictEqual(decoded[decoded.length - 1].id, 'raw')
})

test('DNP3 truncated mid-frame: decode survives without throwing', async (): Promise<void> => {
    const full: Buffer = LoadPacket('dnp3/read-request').buffer
    await AssertDecodeSurvives(full.subarray(0, full.length - 4))
})

// A real Select spanning two data blocks (16 + 5 user data octets, each block followed by its CRC):
// Length counts the 21 user data octets + 5, not the 4 CRC octets the payload also carries.
test('DNP3 two-block Select: Length and header CRC left out reproduce the capture', async (): Promise<void> => {
    const capture: Buffer = LoadPacket('dnp3/select-two-blocks').buffer
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(capture)
    const dnp3: any = Layer(decoded, 'dnp3').data
    assert.strictEqual(dnp3.length, 26)
    assert.strictEqual(dnp3.headerCrc, 'c9b7')
    const layers: CodecEncodeInput[] = await fixtureLayers('dnp3/select-two-blocks')
    delete layers[3].data.length
    delete layers[3].data.headerCrc
    assert.strictEqual((await codec.encode(layers)).packet.toString('hex'), capture.toString('hex'))
})

// A crafted frame with Length and the header CRC left out: Length 5 + 6 user data octets, and tshark
// (an independent CRC-16/DNP check) reports the header CRC Good.
test('DNP3 computes Length and the header CRC when they are left out', async (): Promise<void> => {
    const layers: CodecEncodeInput[] = await fixtureLayers('dnp3/read-request')
    const input: any = layers[3].data
    delete input.length
    delete input.headerCrc
    input.destination = 0x1234
    const {packet}: CodecEncodeResult = await codec.encode(layers)
    const dnp3: any = Layer(await codec.decode(packet), 'dnp3').data
    assert.strictEqual(dnp3.length, 11, '5 + 6 user data octets, the block CRC not counted')
    assert.match(dnp3.headerCrc, /^[0-9a-f]{4}$/)
    assert.notStrictEqual(dnp3.headerCrc, '0130', 'recomputed for the new destination')
    if (tsharkAvailable()) assert.strictEqual(tsharkField(tsharkLayers(packet), 'dnp.hdr.CRC.status'), '1', 'tshark: Data Link Header Checksum Status Good')
})

// Any given value, 0 included, is written as given: a test instrument crafts wrong lengths/CRCs on purpose.
test('DNP3 writes an explicit Length and header CRC as given, zero included', async (): Promise<void> => {
    const layers: CodecEncodeInput[] = await fixtureLayers('dnp3/read-request')
    Object.assign(layers[3].data, {length: 0, headerCrc: '0000'})
    const {packet}: CodecEncodeResult = await codec.encode(layers)
    const start: number = packet.length - 18
    assert.strictEqual(packet[start + 2], 0, 'Length 0 on the wire')
    assert.strictEqual(packet.subarray(start + 8, start + 10).toString('hex'), '0000', 'header CRC 0000 on the wire')
    assert.strictEqual(packet.subarray(start + 10).toString('hex'), 'c0c0013c0106ff50', 'the payload is still written in full')
})

// A DNP3 layer added with nothing filled in (start defaults to 0x0564) re-opens as DNP3, Length 5.
test('DNP3 built from defaults re-decodes as DNP3 with a consistent header', async (): Promise<void> => {
    const {packet}: CodecEncodeResult = await codec.encode([{id: 'eth', data: {}}, {id: 'ipv4', data: {}}, {id: 'tcp', data: {dstport: 20000}}, {id: 'dnp3', data: {}}])
    const decoded: CodecDecodeResult[] = await codec.decode(packet)
    AssertLayers(decoded, ['eth', 'ipv4', 'tcp', 'dnp3'])
    assert.strictEqual((Layer(decoded, 'dnp3').data as any).length, 5)
    if (tsharkAvailable()) assert.strictEqual(tsharkField(tsharkLayers(packet), 'dnp.hdr.CRC.status'), '1', 'tshark: Data Link Header Checksum Status Good')
})
