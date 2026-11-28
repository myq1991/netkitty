import {test} from 'node:test'
import assert from 'node:assert'
import {LoadPacket} from '../../lib/Fixtures'
import {AssertRoundTrip, AssertDecodeSurvives, AssertLayers, Layer, codec} from '../../lib/RoundTrip'
import {CodecDecodeResult} from '../../../src/types/CodecDecodeResult'
import {CodecEncodeResult} from '../../../src/types/CodecEncodeResult'
import {CodecEncodeInput} from '../../../src/types/CodecEncodeInput'
import {HeaderTreeNode} from '../../../src/types/HeaderTreeNode'
import {tsharkAvailable, tsharkLayers, TsharkLayers} from '../../lib/Tshark'

// DCCP-Request (ipproto:33) over IPv4 — fixed 9-byte prefix structured, remainder kept verbatim.
test('DCCP Request: header fields + byte-perfect round-trip', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('dccp/request').buffer)
    AssertLayers(decoded, ['eth', 'ipv4', 'dccp'])
    const dccp: any = Layer(decoded, 'dccp').data
    assert.strictEqual(dccp.srcPort, 40000, 'source port')
    assert.strictEqual(dccp.dstPort, 5001, 'destination port')
    assert.strictEqual(dccp.dataOffset, 5, 'data offset = 5 words (20-byte header)')
    assert.strictEqual(dccp.ccval, 0, 'CCVal')
    assert.strictEqual(dccp.cscov, 0, 'CsCov (full coverage)')
    assert.strictEqual(dccp.type, 0, 'Request')
    assert.strictEqual(dccp.x, 1, 'extended sequence numbers')
    // headerOptions = reserved(1)=00 + seq(6)=000000000001 + service code(4)=00000000 => 11 bytes (bytes 9..20)
    assert.strictEqual(dccp.headerOptions, '0000000000000100000000', 'reserved + seq + service code kept verbatim')
    assert.strictEqual(dccp.payload, 'abcd', 'application data after the header')
})

// Crafting: a minimal DCCP-Close (type 6) with Data Offset auto-derived from the verbatim header
// remainder — the packet must re-encode byte-identically and the derived length must be correct.
test('DCCP faithfully encodes a crafted Close and auto-derives Data Offset', async (): Promise<void> => {
    // X=0 short header: reserved(1)+seq(3) = 4 bytes of headerOptions => header = 9 + 4 = 13 => ceil(13/4)=4 words
    const {packet}: CodecEncodeResult = await codec.encode([
        {id: 'eth', data: {dmac: '00:00:00:00:00:00', smac: '00:00:00:00:00:00', etherType: '0800'}},
        {id: 'ipv4', data: {sip: '192.0.2.1', dip: '192.0.2.2', protocol: 33}},
        {id: 'dccp', data: {srcPort: 5001, dstPort: 40000, ccval: 0, cscov: 0, res: 0, type: 6, x: 0, headerOptions: '00000000'}}
    ])
    const decoded: CodecDecodeResult[] = await codec.decode(packet)
    AssertLayers(decoded, ['eth', 'ipv4', 'dccp'])
    const dccp: any = Layer(decoded, 'dccp').data
    assert.strictEqual(dccp.type, 6, 'Close')
    assert.strictEqual(dccp.dataOffset, 4, 'auto-derived Data Offset = ceil((9+4)/4) = 4 words')
    assert.strictEqual((await codec.encode(decoded)).packet.toString('hex'), packet.toString('hex'), 'byte-perfect')
})

// honor-else-derive Data Offset: a crafted datagram supplies an explicit Data Offset — it must be
// honored verbatim (not overwritten by the derived value) so a datagram that lies about it round-trips.
test('DCCP honors an explicitly supplied Data Offset (does not derive over it)', async (): Promise<void> => {
    const {packet}: CodecEncodeResult = await codec.encode([
        {id: 'eth', data: {dmac: '00:00:00:00:00:00', smac: '00:00:00:00:00:00', etherType: '0800'}},
        {id: 'ipv4', data: {sip: '192.0.2.1', dip: '192.0.2.2', protocol: 33}},
        {id: 'dccp', data: {srcPort: 5001, dstPort: 40000, ccval: 0, cscov: 0, res: 0, type: 6, x: 0, dataOffset: 3, headerOptions: '000000', payload: 'cafe'}}
    ])
    const decoded: CodecDecodeResult[] = await codec.decode(packet)
    const dccp: any = Layer(decoded, 'dccp').data
    assert.strictEqual(dccp.dataOffset, 3, 'supplied Data Offset honored (12-byte header)')
    assert.strictEqual(dccp.payload, 'cafe', 'application data after Data Offset*4')
    assert.strictEqual((await codec.encode(decoded)).packet.toString('hex'), packet.toString('hex'), 'byte-perfect')
})

// Negative: a truncated DCCP datagram must survive decode without throwing; and IP proto 33 with fewer
// than 12 bytes of payload must NOT be claimed as DCCP (falls through to raw).
test('DCCP truncation survives, and a too-short proto-33 payload is not claimed', async (): Promise<void> => {
    const full: Buffer = LoadPacket('dccp/request').buffer
    await AssertDecodeSurvives(full.subarray(0, full.length - 4))
    await AssertDecodeSurvives(full.subarray(0, 20))

    // 8-byte payload under IP proto 33 — below the 12-byte generic-header floor.
    const {packet}: CodecEncodeResult = await codec.encode([
        {id: 'eth', data: {dmac: '00:00:00:00:00:00', smac: '00:00:00:00:00:00', etherType: '0800'}},
        {id: 'ipv4', data: {sip: '192.0.2.1', dip: '192.0.2.2', protocol: 33}},
        {id: 'raw', data: {data: '9c40138905000000'}}
    ])
    const decoded: CodecDecodeResult[] = await codec.decode(packet)
    assert.ok(!decoded.some((l: CodecDecodeResult): boolean => l.id === 'dccp'), 'too-short proto-33 payload must not be claimed as DCCP')
    assert.strictEqual(decoded[decoded.length - 1].id, 'raw')
})

// Left out, the checksum covers the IPv4 pseudo-header (protocol 33), the header and, with CsCov 0, all
// application data: the capture reproduces 0x1cdc. Given, it is written as given, 0 included.
test('DCCP checksum: computed when left out, written as given otherwise', async (): Promise<void> => {
    const capture: Buffer = LoadPacket('dccp/request').buffer
    const layers: () => Promise<CodecEncodeInput[]> = async (): Promise<CodecEncodeInput[]> => (await codec.decode(capture)).map((layer: CodecDecodeResult): CodecEncodeInput => ({id: layer.id, data: layer.data}))
    const leftOut: CodecEncodeInput[] = await layers()
    delete (leftOut[2].data as any).checksum
    assert.strictEqual((await codec.encode(leftOut)).packet.toString('hex'), capture.toString('hex'), 'left out, 0x1cdc is computed')
    const zero: CodecEncodeInput[] = await layers()
    ;(zero[2].data as any).checksum = 0
    const packet: Buffer = (await codec.encode(zero)).packet
    assert.strictEqual(packet.readUInt16BE(34 + 6), 0, 'explicit 0 is written as 0')
    assert.strictEqual(packet.length, capture.length)
})

// Independent oracle for partial coverage (no capture has CsCov > 0) and for IPv6: DCCP-Data packets
// whose application data runs past the coverage, built with the checksum left out, are valid to tshark.
test('DCCP with partial checksum coverage, and over IPv6, built with the checksum left out is valid to tshark', {skip: !tsharkAvailable() && 'tshark not installed'}, async (): Promise<void> => {
    //DCCP-Data, X=1: Reserved + 48-bit sequence number = 7 bytes, a 16-byte header (Data Offset 4).
    const data: (cscov: number, payload: string) => HeaderTreeNode = (cscov: number, payload: string): HeaderTreeNode => ({
        srcPort: 40000, dstPort: 5001, ccval: 0, cscov: cscov, res: 0, type: 2, x: 1, headerOptions: '00000000000002', payload: payload
    })
    const ipv4: (dccp: HeaderTreeNode) => CodecEncodeInput[] = (dccp: HeaderTreeNode): CodecEncodeInput[] => [
        {id: 'eth', data: {dmac: '00:11:22:33:44:55', smac: '66:77:88:99:aa:bb', etherType: '0800'}},
        {id: 'ipv4', data: {sip: '192.168.0.1', dip: '192.168.0.2', protocol: 33}},
        {id: 'dccp', data: dccp}
    ]
    const cases: [string, CodecEncodeInput[]][] = [
        ['CsCov 1 (header only)', ipv4(data(1, '00112233445566778899aabbccddeeff'))],
        ['CsCov 3 (8 of 13 data bytes)', ipv4(data(3, '00112233445566778899aabbcc'))],
        ['CsCov 0 over IPv6, odd data length', [
            {id: 'eth', data: {dmac: '00:11:22:33:44:55', smac: '66:77:88:99:aa:bb', etherType: '86dd'}},
            {id: 'ipv6', data: {sip: '2001:db8::1', dip: '2001:db8::2', nxt: 33, hllm: 64}},
            {id: 'dccp', data: data(0, '0011223344')}
        ]]
    ]
    for (const [name, layers] of cases) {
        const dccp: {[field: string]: unknown} = (tsharkLayers((await codec.encode(layers)).packet) as TsharkLayers).dccp
        assert.ok(dccp, `${name}: tshark dissects DCCP`)
        assert.strictEqual(dccp['dccp.checksum.status'], '1', `${name}: tshark checksum Good`)
    }
})

// Left out, a DCCP layer is a Request (type 0) with X=1 and its header remainder (RFC 4340 §5.1): Reserved,
// Sequence Number 1 and Service Code 0, a 20-octet header (Data Offset 5) that decodes as DCCP.
test('DCCP built with everything left out is a 20-octet Request that re-decodes as DCCP', async (): Promise<void> => {
    const {packet}: CodecEncodeResult = await codec.encode([
        {id: 'eth', data: {dmac: '00:00:00:00:00:00', smac: '00:00:00:00:00:00', etherType: '0800'}},
        {id: 'ipv4', data: {sip: '192.0.2.1', dip: '192.0.2.2', protocol: 33}},
        {id: 'dccp', data: {}}
    ])
    assert.strictEqual(packet.length, 34 + 20, 'Data Offset 5: a 20-octet header')
    const decoded: CodecDecodeResult[] = await codec.decode(packet)
    AssertLayers(decoded, ['eth', 'ipv4', 'dccp'])
    const dccp: any = Layer(decoded, 'dccp').data
    assert.strictEqual(dccp.dataOffset, 5)
    assert.strictEqual(dccp.type, 0, 'Request')
    assert.strictEqual(dccp.x, 1, '48-bit sequence numbers')
    assert.strictEqual(dccp.headerOptions, '00' + '000000000001' + '00000000', 'Reserved, Sequence Number 1, Service Code 0')
    assert.notStrictEqual(dccp.checksum, 0, 'checksum computed')
})
