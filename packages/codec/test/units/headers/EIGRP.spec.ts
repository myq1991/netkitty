import {test} from 'node:test'
import assert from 'node:assert'
import {LoadPacket} from '../../lib/Fixtures'
import {AssertRoundTrip, AssertDecodeSurvives, AssertLayers, Layer, codec} from '../../lib/RoundTrip'
import {CodecDecodeResult} from '../../../src/types/CodecDecodeResult'
import {CodecEncodeResult} from '../../../src/types/CodecEncodeResult'
import {CodecEncodeInput} from '../../../src/types/CodecEncodeInput'

// A frame's layers re-encoded with `field` of the EIGRP layer set to `value` (undefined: left out).
async function reencode(frame: Buffer, field: string, value: unknown): Promise<Buffer> {
    const layers: CodecEncodeInput[] = (await codec.decode(frame)).map((layer: CodecDecodeResult): CodecEncodeInput => ({id: layer.id, data: layer.data}))
    const eigrp: any = layers.find((layer: CodecEncodeInput): boolean => layer.id === 'eigrp')!.data
    if (value === undefined) delete eigrp[field]
    else eigrp[field] = value
    return (await codec.encode(layers)).packet
}

// EIGRP (ip proto 88) Hello — 20-byte fixed header + a Parameters TLV and a Software Version TLV.
test('EIGRP Hello: header + TLV chain + byte-perfect round-trip', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('eigrp/hello').buffer)
    AssertLayers(decoded, ['eth', 'ipv4', 'eigrp'])
    const eigrp: any = Layer(decoded, 'eigrp').data
    assert.strictEqual(eigrp.version, 2, 'version 2')
    assert.strictEqual(eigrp.opcode, 5, 'Hello')
    assert.strictEqual(eigrp.checksum, 0xee68, 'checksum as captured')
    assert.strictEqual(eigrp.flags, 0, 'flags')
    assert.strictEqual(eigrp.sequence, 0, 'sequence')
    assert.strictEqual(eigrp.ack, 0, 'acknowledge')
    assert.strictEqual(eigrp.virtualRouterId, 0, 'virtual router id')
    assert.strictEqual(eigrp.autonomousSystem, 100, 'AS 100')
    assert.deepStrictEqual(eigrp.tlvs, [
        {type: 1, length: 12, value: '010001000000000f'}, // Parameters: K1..K6 + hold time 15
        {type: 4, length: 8, value: '0c040102'}            // Software Version: EIGRP 12.4 / TLV 1.2
    ], 'Parameters + Software Version TLVs kept verbatim')
})

// honor-else-derive: an explicit Length is honored verbatim even when it disagrees with the value byte
// count (a crafted TLV may lie), and a Length that overruns the IP payload clamps the value on decode but
// re-emits the lie byte-for-byte.
test('EIGRP honors an explicit TLV Length (does not derive over it), and derives when omitted', async (): Promise<void> => {
    // Supplied length 12 for a self-consistent Parameters TLV; a second TLV with the Length omitted must be
    // derived as 4 (header) + value byte count.
    const {packet}: CodecEncodeResult = await codec.encode([
        {id: 'eth', data: {dmac: '00:00:00:00:00:00', smac: '00:00:00:00:00:00', etherType: '0800'}},
        {id: 'ipv4', data: {sip: '192.168.1.1', dip: '224.0.0.10', protocol: 88}},
        {id: 'eigrp', data: {version: 2, opcode: 5, autonomousSystem: 100, tlvs: [
            {type: 1, length: 12, value: '010001000000000f'},
            {type: 4, value: '0c040102'}
        ]}}
    ])
    const decoded: CodecDecodeResult[] = await codec.decode(packet)
    AssertLayers(decoded, ['eth', 'ipv4', 'eigrp'])
    const eigrp: any = Layer(decoded, 'eigrp').data
    assert.strictEqual(eigrp.tlvs[0].length, 12, 'supplied Length honored')
    assert.strictEqual(eigrp.tlvs[1].length, 8, 'omitted Length derived = 4 + 4-byte value')
    assert.strictEqual((await codec.encode(decoded)).packet.toString('hex'), packet.toString('hex'), 'byte-perfect')
})

// Negative: a non-88 IP payload must NOT be claimed as EIGRP (falls through to raw), and a truncated EIGRP
// packet must survive decode without throwing.
test('EIGRP is not claimed on a non-88 protocol, and truncation survives', async (): Promise<void> => {
    const {packet}: CodecEncodeResult = await codec.encode([
        {id: 'eth', data: {dmac: '00:00:00:00:00:00', smac: '00:00:00:00:00:00', etherType: '0800'}},
        {id: 'ipv4', data: {sip: '192.168.1.1', dip: '192.168.1.2', protocol: 17}}, // UDP, not EIGRP
        {id: 'raw', data: {data: '0205000000000000000000000000000000000064'}}
    ])
    const decoded: CodecDecodeResult[] = await codec.decode(packet)
    assert.ok(!decoded.some((l: CodecDecodeResult): boolean => l.id === 'eigrp'), 'must not be claimed as EIGRP on proto 17')

    const full: Buffer = LoadPacket('eigrp/hello').buffer
    for (let cut: number = 1; cut <= 24; cut++) {
        await AssertDecodeSurvives(full.subarray(0, full.length - cut))
    }
})

// EIGRP for IPv6 Hello (AS 666), Wireshark sample capture eigrp-for-ipv6-updates.pcap frame 1: checksum
// 0xec32, which tshark reports Good. Kept inline rather than as a corpus fixture.
const EIGRP_IPV6_HELLO: string = '33330000000ac4013a44000086dd6e000000002858fffe80000000000000c6013afffe440000ff02000000000000000000000000000a' +
    '0205ec320000000000000000000000000000029a0001000c010001000000000f000400080c040102'

// The checksum covers the whole EIGRP packet, with no pseudo-header over IPv4 or IPv6. Left out it is
// computed (both captures reproduce their bytes); given, it is written as given, 0 included.
test('EIGRP checksum: computed when left out over IPv4 and IPv6, written as given otherwise', async (): Promise<void> => {
    const ipv4: Buffer = LoadPacket('eigrp/hello').buffer
    assert.strictEqual((await reencode(ipv4, 'checksum', undefined)).toString('hex'), ipv4.toString('hex'), 'IPv4 capture: 0xee68 computed')
    const ipv6: Buffer = Buffer.from(EIGRP_IPV6_HELLO, 'hex')
    assert.strictEqual((await reencode(ipv6, 'checksum', undefined)).toString('hex'), EIGRP_IPV6_HELLO, 'IPv6 capture: 0xec32 computed')
    const zero: Buffer = await reencode(ipv4, 'checksum', 0)
    assert.strictEqual(zero.readUInt16BE(34 + 2), 0, 'explicit 0 is written as 0')
    assert.strictEqual(zero.length, ipv4.length)
})
