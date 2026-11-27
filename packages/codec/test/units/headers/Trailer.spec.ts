import {test} from 'node:test'
import assert from 'node:assert'
import {LoadPacket} from '../../lib/Fixtures'
import {AssertRoundTrip, AssertLayers, Layer, LayerIds, codec} from '../../lib/RoundTrip'
import {CodecDecodeResult} from '../../../src/types/CodecDecodeResult'
import {CodecEncodeResult} from '../../../src/types/CodecEncodeResult'
import {CodecEncodeInput} from '../../../src/types/CodecEncodeInput'
import {DissectionLayer} from '../../../src/types/Dissection'

// Bytes past the end a layer's own length field gives (IPv4 Total Length, IPv6 Payload Length, an 802.3
// length) are Ethernet padding or a device trailer, not payload. Decode bounds the layers above by that
// length and keeps the rest as a `trailer` layer; encode writes trailer bytes last, after every length
// and checksum, so a computed one never counts them.

const ECHO: CodecEncodeInput[] = [
    {id: 'eth', data: {dmac: '02:00:00:00:00:02', smac: '02:00:00:00:00:01'}},
    {id: 'ipv4', data: {sip: '10.0.0.1', dip: '10.0.0.2'}},
    {id: 'icmp', data: {type: 8, code: 0, ident: 1, seq: 1, message: '61626364'}}
]

/** The decoded layers as encode input, with the given fields of the given layers left out. */
function LeaveOut(decoded: CodecDecodeResult[], fields: [string, string][]): CodecEncodeInput[] {
    return decoded.map((layer: CodecDecodeResult): CodecEncodeInput => {
        const data: any = structuredClone(layer.data)
        for (const [id, field] of fields) if (layer.id === id) delete data[field]
        return {id: layer.id, data: data}
    })
}

test('an ICMP echo padded to 60 octets decodes the padding as a trailer, not as ICMP data', async (): Promise<void> => {
    const {packet}: CodecEncodeResult = await codec.encode(ECHO)
    assert.strictEqual(packet.length, 46)
    const padded: Buffer = Buffer.concat([packet, Buffer.alloc(60 - packet.length)])
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(padded)
    AssertLayers(decoded, ['eth', 'ipv4', 'icmp', 'trailer'])
    assert.strictEqual((Layer(decoded, 'icmp').data as any).message, '61626364')
    assert.deepStrictEqual(Layer(decoded, 'trailer').data, {data: '00'.repeat(14)})
    assert.deepStrictEqual(Layer(decoded, 'trailer').errors, [])
    //Lengths and checksums left out are computed without the padding, so the frame comes back as captured.
    const reencoded: CodecEncodeResult = await codec.encode(LeaveOut(decoded, [['ipv4', 'length'], ['ipv4', 'checksum'], ['icmp', 'checksum']]))
    assert.strictEqual(reencoded.packet.toString('hex'), padded.toString('hex'))
    assert.strictEqual(reencoded.packet.readUInt16BE(16), 32, 'Total Length still 32')
    //The summary describes the ICMP layer, not the trailer.
    assert.strictEqual(codec.summary(decoded), codec.summary(await codec.decode(packet)))
})

test('a non-zero trailer is written last and counted by no computed length or checksum', async (): Promise<void> => {
    const plain: CodecEncodeResult = await codec.encode(ECHO)
    const withTrailer: CodecEncodeResult = await codec.encode([...ECHO, {id: 'trailer', data: {data: 'deadbeef'}}])
    assert.deepStrictEqual(withTrailer.errors.filter((error: any): boolean => error.severity !== 'info'), [])
    assert.strictEqual(withTrailer.packet.toString('hex'), plain.packet.toString('hex') + 'deadbeef', 'IPv4 length and both checksums unchanged')
    const decoded: CodecDecodeResult[] = await codec.decode(withTrailer.packet)
    AssertLayers(decoded, ['eth', 'ipv4', 'icmp', 'trailer'])
    assert.ok(decoded.every((layer: CodecDecodeResult): boolean => layer.errors.length === 0), 'checksums verify')
})

test('IPv6 bounds its payload by Payload Length', async (): Promise<void> => {
    const input: CodecEncodeInput[] = [
        {id: 'eth', data: {}},
        {id: 'ipv6', data: {sip: 'fe80::1', dip: 'fe80::2'}},
        {id: 'udp', data: {srcport: 1000, dstport: 2000}},
        {id: 'raw', data: {data: 'aabb'}}
    ]
    const plain: CodecEncodeResult = await codec.encode(input)
    const {packet}: CodecEncodeResult = await codec.encode([...input, {id: 'trailer', data: {data: '0102'}}])
    assert.strictEqual(packet.toString('hex'), plain.packet.toString('hex') + '0102')
    assert.strictEqual(packet.readUInt16BE(18), 10, 'Payload Length counts UDP header + 2 octets')
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(packet)
    AssertLayers(decoded, ['eth', 'ipv6', 'udp', 'raw', 'trailer'])
    assert.deepStrictEqual(Layer(decoded, 'raw').data, {data: 'aabb'})
    assert.deepStrictEqual(Layer(decoded, 'udp').errors, [], 'UDP checksum verifies without the trailer')
})

test('an 802.3 length bounds LLC, also behind 802.1Q, and a left-out length excludes the padding', async (): Promise<void> => {
    const config: Buffer = LoadPacket('stp/config-bpdu').buffer
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(config)
    AssertLayers(decoded, ['eth', 'llc', 'stp', 'trailer'])
    const reencoded: CodecEncodeResult = await codec.encode(LeaveOut(decoded, [['eth', 'etherType']]))
    assert.strictEqual(reencoded.packet.toString('hex'), config.toString('hex'), '802.3 length recomputed as captured')

    const tagged: CodecEncodeResult = await codec.encode([
        {id: 'eth', data: {dmac: '01:80:c2:00:00:00', smac: '00:11:22:33:44:55'}},
        {id: 'vlan', data: {id: 10}},
        {id: 'llc', data: {dsap: 0x42, ssap: 0x42, control: '03'}},
        {id: 'stp', data: {protocolIdentifier: '0000', protocolVersion: 0, bpduType: 0x80}},
        {id: 'trailer', data: {data: '000000000000'}}
    ])
    assert.strictEqual(tagged.packet.readUInt16BE(16), 7, '802.3 length behind the tag: LLC 3 + TCN 4')
    AssertLayers(await AssertRoundTrip(tagged.packet), ['eth', 'vlan', 'llc', 'stp', 'trailer'])
})

test('an Ethernet/IPv4 ARP packet ends after 28 octets: the padding is a trailer', async (): Promise<void> => {
    const arp: Buffer = LoadPacket('arp/baseline').buffer
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(arp)
    AssertLayers(decoded, ['eth', 'arp', 'trailer'])
    assert.deepStrictEqual(Layer(decoded, 'trailer').data, {data: arp.subarray(42).toString('hex')})
    //Other declared address sizes: the fixed 28-octet fields do not cover the packet, so no bound.
    const otherSizes: Buffer = Buffer.from(arp)
    otherSizes[14 + 4] = 8
    assert.ok(!LayerIds(await AssertRoundTrip(otherSizes)).includes('trailer'))
})

test('nested IP layers each bound their own payload and keep their own trailer', async (): Promise<void> => {
    const {packet}: CodecEncodeResult = await codec.encode([
        {id: 'eth', data: {}},
        {id: 'ipv4', data: {sip: '192.0.2.1', dip: '192.0.2.2'}},
        {id: 'gre', data: {protocolType: '0800'}},
        {id: 'ipv4', data: {sip: '10.0.0.1', dip: '10.0.0.2'}},
        {id: 'udp', data: {srcport: 1000, dstport: 2000}},
        {id: 'raw', data: {data: 'aabb'}}
    ])
    //Two octets after the inner datagram but inside the outer one (outer Total Length raised by 2), then
    //one octet after the outer datagram.
    const frame: Buffer = Buffer.concat([packet, Buffer.from('dddd', 'hex'), Buffer.from('ee', 'hex')])
    frame.writeUInt16BE(frame.readUInt16BE(16) + 2, 16)
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(frame)
    AssertLayers(decoded, ['eth', 'ipv4', 'gre', 'ipv4', 'udp', 'raw', 'trailer', 'trailer'])
    assert.deepStrictEqual(decoded.filter((layer: CodecDecodeResult): boolean => layer.id === 'trailer').map((layer: CodecDecodeResult): any => layer.data), [{data: 'dddd'}, {data: 'ee'}])
    assert.deepStrictEqual(Layer(decoded, 'raw').data, {data: 'aabb'})
})

test('a length field that sets no usable bound decodes as before: no trailer', async (): Promise<void> => {
    const {packet}: CodecEncodeResult = await codec.encode([...ECHO, {id: 'raw', data: {data: '0000'}}])
    //Total Length 0 (a segmentation-offload capture): the payload runs to the end of the frame.
    const offload: Buffer = Buffer.from(packet)
    offload.writeUInt16BE(0, 16)
    assert.ok(!LayerIds(await AssertRoundTrip(offload)).includes('trailer'))
    //Total Length larger than the frame (a capture cut at the snap length).
    const cut: Buffer = Buffer.from(packet)
    cut.writeUInt16BE(1500, 16)
    assert.ok(!LayerIds(await AssertRoundTrip(cut)).includes('trailer'))
    //Total Length shorter than the IPv4 header.
    const short: Buffer = Buffer.from(packet)
    short.writeUInt16BE(10, 16)
    assert.ok(!LayerIds(await AssertRoundTrip(short)).includes('trailer'))
    //A frame that ends exactly at Total Length has no trailer either.
    assert.ok(!LayerIds(await AssertRoundTrip(packet)).includes('trailer'))
})

test('a layer given after a trailer is written before it, with a warning', async (): Promise<void> => {
    const result: CodecEncodeResult = await codec.encode([...ECHO, {id: 'trailer', data: {data: 'ff'}}, {id: 'raw', data: {data: 'aa'}}])
    assert.ok(result.packet.toString('hex').endsWith('aaff'))
    assert.ok(result.errors.some((error: any): boolean => error.id === 'trailer' && error.severity === 'warning'), JSON.stringify(result.errors))
})

test('the trailer is offered after any layer and never flagged by checkConsistency', async (): Promise<void> => {
    assert.ok(codec.allowedNextLayers('icmp').some((next: any): boolean => next.id === 'trailer'))
    assert.strictEqual(codec.childDiscriminator('ipv4', 'trailer'), null)
    assert.deepStrictEqual(codec.checkConsistency(await codec.decode(LoadPacket('stp/config-bpdu').buffer)), [])
})

test('dissect places the trailer bytes at their offset in the frame', async (): Promise<void> => {
    const config: Buffer = LoadPacket('stp/config-bpdu').buffer
    const layers: DissectionLayer[] = await codec.dissect(config)
    const trailer: DissectionLayer | undefined = layers.find((layer: DissectionLayer): boolean => layer.id === 'trailer')
    assert.ok(trailer)
    const field: any = trailer!.fields.find((f: any): boolean => f.name === 'data')
    assert.deepStrictEqual({offset: field.offset, length: field.length}, {offset: 52, length: 8})
})
