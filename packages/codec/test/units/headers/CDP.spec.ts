import {test} from 'node:test'
import assert from 'node:assert'
import {LoadPacket} from '../../lib/Fixtures'
import {AssertRoundTrip, AssertLayers, Layer, codec} from '../../lib/RoundTrip'
import {CodecDecodeResult} from '../../../src/types/CodecDecodeResult'
import {CodecEncodeInput} from '../../../src/types/CodecEncodeInput'
import {tsharkAvailable, tsharkLayers, TsharkLayers} from '../../lib/Tshark'

async function fixtureLayers(name: string): Promise<CodecEncodeInput[]> {
    return (await codec.decode(LoadPacket(name).buffer)).map((layer: CodecDecodeResult): CodecEncodeInput => ({id: layer.id, data: layer.data}))
}

function cdpOf(layers: CodecEncodeInput[]): any {
    return layers.find((layer: CodecEncodeInput): boolean => layer.id === 'cdp')!.data
}

// 802.3 + LLC/SNAP + CDP: offset of the CDP message in these frames.
const CDP_OFFSET: number = 14 + 8

test('CDP Device ID frame: header + TLV + byte-perfect round-trip', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('cdp/device-id').buffer)
    AssertLayers(decoded, ['eth', 'llc', 'snap', 'cdp'])
    const cdp: any = Layer(decoded, 'cdp').data
    assert.strictEqual(cdp.version, 2)
    assert.strictEqual(cdp.ttl, 180)
    assert.strictEqual(cdp.checksum, 'e2c8', 'stored checksum kept as captured (tshark: Bad)')
    assert.deepStrictEqual(cdp.tlvs, [{type: 1, length: 7, value: '535731'}], 'Device ID "SW1"')
})

test('CDP advertisement from a Cisco switch: thirteen TLVs + byte-perfect round-trip', async (): Promise<void> => {
    const cdp: any = Layer(await AssertRoundTrip(LoadPacket('cdp/v2-switch').buffer), 'cdp').data
    assert.strictEqual(cdp.checksum, '09a0')
    assert.strictEqual(cdp.tlvs.length, 13)
    assert.strictEqual(Buffer.from(cdp.tlvs[0].value, 'hex').toString(), 'myswitch', 'Device ID')
})

// Left out, the checksum is computed the way Cisco does: the Internet checksum, except that an odd
// trailing octet is added as a signed low byte instead of being padded with a zero octet. The switch
// capture (443 bytes, ends in 0xfd) reproduces its checksum; the Device ID frame (11 bytes, ends in
// 0x31) gets 0xa9bb, the value tshark says its stored 0xe2c8 should be.
test('CDP checksum: computed when left out, for both kinds of odd trailing octet', async (): Promise<void> => {
    const switchLayers: CodecEncodeInput[] = await fixtureLayers('cdp/v2-switch')
    delete cdpOf(switchLayers).checksum
    assert.strictEqual((await codec.encode(switchLayers)).packet.toString('hex'), LoadPacket('cdp/v2-switch').hex, 'high-bit trailing octet: 0x09a0 computed')
    const deviceLayers: CodecEncodeInput[] = await fixtureLayers('cdp/device-id')
    delete cdpOf(deviceLayers).checksum
    const packet: Buffer = (await codec.encode(deviceLayers)).packet
    assert.strictEqual(packet.subarray(CDP_OFFSET + 2, CDP_OFFSET + 4).toString('hex'), 'a9bb', 'low-bit trailing octet: 0xa9bb computed')
})

test('CDP writes an explicit 0 checksum and TLV Length as given, and derives a left-out TLV Length', async (): Promise<void> => {
    const capture: Buffer = LoadPacket('cdp/v2-switch').buffer
    const layers: CodecEncodeInput[] = await fixtureLayers('cdp/v2-switch')
    cdpOf(layers).checksum = '0000'
    cdpOf(layers).tlvs[0].length = 0
    const packet: Buffer = (await codec.encode(layers)).packet
    assert.strictEqual(packet.readUInt16BE(CDP_OFFSET + 2), 0, 'checksum 0 on the wire')
    assert.strictEqual(packet.readUInt16BE(CDP_OFFSET + 6), 0, 'TLV Length 0 on the wire')
    assert.strictEqual(packet.length, capture.length, 'the TLV value is still written in full')
    assert.strictEqual(packet.subarray(CDP_OFFSET + 8).toString('hex'), capture.subarray(CDP_OFFSET + 8).toString('hex'), 'every other byte as captured')

    const derived: CodecEncodeInput[] = await fixtureLayers('cdp/device-id')
    delete cdpOf(derived).tlvs[0].length
    assert.strictEqual((await codec.encode(derived)).packet.toString('hex'), LoadPacket('cdp/device-id').hex, 'left out, the TLV Length is 4 + value')
})

// Independent oracle: built with the checksum left out, the odd-length Device ID frame and an even-length
// one are valid to tshark.
test('CDP frames built with the checksum left out are valid to tshark', {skip: !tsharkAvailable() && 'tshark not installed'}, async (): Promise<void> => {
    const odd: CodecEncodeInput[] = await fixtureLayers('cdp/device-id')
    delete cdpOf(odd).checksum
    const even: CodecEncodeInput[] = await fixtureLayers('cdp/device-id')
    delete cdpOf(even).checksum
    cdpOf(even).tlvs = [{type: 1, value: Buffer.from('SW12').toString('hex')}]
    for (const [name, packet] of [['odd length', (await codec.encode(odd)).packet], ['even length', (await codec.encode(even)).packet]] as [string, Buffer][]) {
        const cdp: {[field: string]: unknown} = (tsharkLayers(packet) as TsharkLayers).cdp
        assert.ok(cdp, `${name}: tshark dissects CDP`)
        assert.strictEqual(cdp['cdp.checksum.status'], '1', `${name}: tshark checksum Good`)
    }
})
