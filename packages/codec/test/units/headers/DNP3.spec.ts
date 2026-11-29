import {test} from 'node:test'
import assert from 'node:assert'
import {LoadPacket} from '../../lib/Fixtures'
import {AssertRoundTrip, AssertDecodeSurvives, AssertLayers, Layer, codec} from '../../lib/RoundTrip'
import {CodecDecodeResult} from '../../../src/types/CodecDecodeResult'
import {CodecEncodeResult} from '../../../src/types/CodecEncodeResult'
import {CodecEncodeInput} from '../../../src/types/CodecEncodeInput'
import {CodecErrorInfo} from '../../../src/types/CodecErrorInfo'
import {tsharkAvailable, tsharkFields, tsharkLayers} from '../../lib/Tshark'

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

// DNP3 (IEEE 1815, tcp:20000) read request — the Data Link header + the user data, its block CRC removed.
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
    assert.strictEqual(dnp3.userData, 'c0c0013c0106', 'transport + application octets, the block CRC ff50 verified and removed')
    assert.strictEqual(dnp3.payload, undefined, 'one encode authority: no verbatim payload when every block CRC verifies')
})

// Crafting: build a link-layer Reset (function 0) with no user data — Length 5, no data blocks.
test('DNP3 faithfully encodes a crafted link-layer Reset (no user data)', async (): Promise<void> => {
    const {packet}: CodecEncodeResult = await codec.encode([
        {id: 'eth', data: {dmac: '00:00:00:00:00:00', smac: '00:00:00:00:00:00', etherType: '0800'}},
        {id: 'ipv4', data: {sip: '10.0.0.1', dip: '10.0.0.2', protocol: 6}},
        {id: 'tcp', data: {srcport: 40000, dstport: 20000}},
        {id: 'dnp3', data: {
            start: '0564', length: 5,
            control: {dir: true, prm: true, fcb: false, fcv: false, functionCode: 0},
            destination: 10, source: 20, headerCrc: 'abcd', userData: ''
        }}
    ])
    const decoded: CodecDecodeResult[] = await codec.decode(packet)
    AssertLayers(decoded, ['eth', 'ipv4', 'tcp', 'dnp3'])
    const dnp3: any = Layer(decoded, 'dnp3').data
    assert.strictEqual(dnp3.control.functionCode, 0, 'link reset')
    assert.strictEqual(dnp3.destination, 10)
    assert.strictEqual(dnp3.source, 20)
    assert.strictEqual(dnp3.headerCrc, 'abcd', 'CRC honored verbatim (a crafted frame may carry any CRC)')
    assert.strictEqual(dnp3.userData, '')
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
    assert.strictEqual(dnp3.userData, 'c1c1030c012801000100030164000000' + '6400000000', 'both blocks de-blocked, CRCs 7b5e and 005b removed')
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

// eth/ipv4/tcp to port 20000 and a DNP3 frame (DIR/PRM, function 4, destination 1, source 2) carrying
// `data`; a distinct source port per frame keeps tshark from taking one for a retransmission of another.
function dnp3Stack(data: object, srcport: number = 40000): CodecEncodeInput[] {
    return [
        {id: 'eth', data: {dmac: '02:00:00:00:00:02', smac: '02:00:00:00:00:01'}},
        {id: 'ipv4', data: {sip: '10.0.0.1', dip: '10.0.0.2'}},
        {id: 'tcp', data: {srcport: srcport, dstport: 20000, seq: 1, flags: {ack: true, push: true}, window: 1024}},
        {id: 'dnp3', data: {control: {dir: true, prm: true, fcb: false, fcv: false, functionCode: 4}, destination: 1, source: 2, ...data}}
    ]
}

function dnp3Frame(packet: Buffer): string {
    return packet.subarray(54).toString('hex')
}

// userData carries the transport + application octets without CRCs: encode splits them into 16-octet
// blocks and appends each block's CRC-16/DNP, low octet first, and Length counts only the data octets.
test('DNP3 userData: encode adds the data-block CRCs', async (): Promise<void> => {
    const {packet, errors}: CodecEncodeResult = await codec.encode(dnp3Stack({userData: 'c0c1013c0206'}))
    assert.strictEqual(dnp3Frame(packet), '05640bc401000200699e' + 'c0c1013c0206' + '52c3', 'Length 11, header CRC, one block + its CRC')
    assert.deepStrictEqual(errors.filter((error: CodecErrorInfo): boolean => error.id === 'dnp3'), [])
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(packet)
    assert.strictEqual((Layer(decoded, 'dnp3').data as any).userData, 'c0c1013c0206')
})

// 16 octets fill exactly one block; 19 need a second block of 3; 32 fill exactly two.
test('DNP3 userData of 16, 19 and 32 octets: one block per 16 octets, each with its CRC', async (): Promise<void> => {
    const first: string = '000102030405060708090a0b0c0d0e0f'
    const second: string = '101112131415161718191a1b1c1d1e1f'
    const cases: {userData: string, blocks: string[]}[] = [
        {userData: first, blocks: [first]},
        {userData: first + '101112', blocks: [first, '101112']},
        {userData: first + second, blocks: [first, second]}
    ]
    const packets: Buffer[] = []
    for (const [i, dnp3Case] of cases.entries()) {
        const octets: number = dnp3Case.userData.length / 2
        const {packet}: CodecEncodeResult = await codec.encode(dnp3Stack({userData: dnp3Case.userData}, 40000 + i))
        const frame: Buffer = packet.subarray(54)
        assert.strictEqual(frame[2], 5 + octets, `${octets} octets: Length counts the data octets only`)
        let offset: number = 10
        for (const block of dnp3Case.blocks) {
            const size: number = block.length / 2
            assert.strictEqual(frame.subarray(offset, offset + size).toString('hex'), block, `${octets} octets: block data`)
            offset += size + 2
        }
        assert.strictEqual(offset, frame.length, `${octets} octets: ${dnp3Case.blocks.length} block(s), each followed by a 2-octet CRC`)
        const decoded: CodecDecodeResult[] = await AssertRoundTrip(packet)
        assert.strictEqual((Layer(decoded, 'dnp3').data as any).userData, dnp3Case.userData)
        packets.push(packet)
    }
    if (!tsharkAvailable()) return
    //Checksum status 1 is "Good": tshark checks every data chunk CRC on its own.
    const rows: {[field: string]: string[]}[] = tsharkFields(packets, ['dnp.hdr.CRC.status', 'dnp.data_chunk.CRC.status'])
    cases.forEach((dnp3Case: {userData: string, blocks: string[]}, i: number): void => {
        const octets: number = dnp3Case.userData.length / 2
        assert.deepStrictEqual(rows[i]['dnp.hdr.CRC.status'], ['1'], `${octets} octets: tshark header CRC`)
        assert.deepStrictEqual(rows[i]['dnp.data_chunk.CRC.status'], dnp3Case.blocks.map((): string => '1'), `${octets} octets: tshark data chunk CRCs`)
    })
})

// A block CRC that does not verify: decode keeps the data blocks verbatim as payload (no userData),
// warns which block is bad, and re-encoding the decoded tree reproduces the frame.
test('DNP3 with a bad data-block CRC decodes as a verbatim payload with a warning', async (): Promise<void> => {
    const capture: Buffer = Buffer.from(LoadPacket('dnp3/select-two-blocks').buffer)
    capture[capture.length - 1] ^= 0xff
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(capture)
    const dnp3: CodecDecodeResult = Layer(decoded, 'dnp3')
    assert.strictEqual((dnp3.data as any).userData, undefined)
    assert.strictEqual((dnp3.data as any).payload, 'c1c1030c0128010001000301640000007b5e' + '640000000000a4')
    assert.deepStrictEqual(dnp3.errors, [{
        id: 'dnp3',
        path: 'payload',
        message: 'Data block 2 CRC 00a4 does not match the computed 005b; the data blocks are kept verbatim as payload',
        severity: 'warning'
    }])
})

// A capture that ends inside the last data block: the payload holds what is there, with a warning.
test('DNP3 cut short inside a data block decodes as a verbatim payload with a warning', async (): Promise<void> => {
    const full: Buffer = LoadPacket('dnp3/read-request').buffer
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(full.subarray(0, full.length - 1))
    const dnp3: CodecDecodeResult = Layer(decoded, 'dnp3')
    assert.strictEqual((dnp3.data as any).payload, 'c0c0013c0106ff')
    assert.deepStrictEqual(dnp3.errors.map((error: CodecErrorInfo): string => `${error.severity}: ${error.message}`), [
        'warning: Data block 1 is truncated: 7 of 8 octets; the data blocks are kept verbatim as payload'
    ])
})

// payload is the way to craft a wrong block CRC: given, it is written verbatim and wins over userData.
test('DNP3 given both payload and userData writes the payload and warns that userData was ignored', async (): Promise<void> => {
    const {packet, errors}: CodecEncodeResult = await codec.encode(dnp3Stack({payload: 'c0c1013c02060000', userData: 'c0c1013c0206'}))
    assert.strictEqual(dnp3Frame(packet), '05640bc401000200699e' + 'c0c1013c0206' + '0000', 'payload written as given, its zero CRC included')
    assert.deepStrictEqual(errors.filter((error: CodecErrorInfo): boolean => error.id === 'dnp3'), [{
        id: 'dnp3',
        path: 'userData',
        message: 'Ignored: payload is given and is written verbatim instead',
        severity: 'warning',
        layerIndex: 3
    }])
    //An empty payload counts as left out, like every other empty hex field: userData is used.
    const empty: CodecEncodeResult = await codec.encode(dnp3Stack({payload: '', userData: 'c0c1013c0206'}))
    assert.strictEqual(dnp3Frame(empty.packet), '05640bc401000200699e' + 'c0c1013c0206' + '52c3')
})
