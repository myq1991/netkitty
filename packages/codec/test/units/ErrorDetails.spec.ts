import {test} from 'node:test'
import assert from 'node:assert'
import {codec} from '../lib/RoundTrip'
import {LoadPacket} from '../lib/Fixtures'
import {CodecDecodeResult} from '../../src/types/CodecDecodeResult'
import {CodecEncodeInput} from '../../src/types/CodecEncodeInput'
import {CodecEncodeResult} from '../../src/types/CodecEncodeResult'
import {CodecErrorInfo} from '../../src/types/CodecErrorInfo'
import {CodecSchemaValidateError} from '../../src/errors/CodecSchemaValidateError'

/**
 * What a problem in result.errors says besides its message: the layer it is about (layerIndex, the index
 * in the encode() input array), its kind (code), and for a given length, count or checksum that differs
 * from what is written, the two values.
 */

type Layers = CodecEncodeInput[]

async function decodedInputs(layers: Layers): Promise<Layers> {
    const decoded: CodecDecodeResult[] = await codec.decode((await codec.encode(layers)).packet)
    return decoded.map((layer: CodecDecodeResult): CodecEncodeInput => ({id: layer.id, data: structuredClone(layer.data)}))
}

function notInfo(result: CodecEncodeResult): CodecErrorInfo[] {
    return result.errors.filter((error: CodecErrorInfo): boolean => error.severity !== 'info')
}

const VXLAN: Layers = [
    {id: 'eth', data: {}},
    {id: 'ipv4', data: {sip: '10.0.0.1', dip: '10.0.0.2'}},
    {id: 'udp', data: {srcport: 40000, dstport: 4789}},
    {id: 'vxlan', data: {}},
    {id: 'eth', data: {}},
    {id: 'ipv4', data: {sip: '10.1.0.1', dip: '10.1.0.2'}},
    {id: 'udp', data: {srcport: 1, dstport: 2}},
    {id: 'raw', data: {data: 'aabbccdd'}}
]

// The same protocol twice (the outer and the inner UDP of VXLAN): its problems name their layer, those
// recorded after every layer is encoded (UDP checksums are) included
test('encode names the layer of each problem by its input index', async (): Promise<void> => {
    const base: Layers = await decodedInputs(VXLAN)
    const outer: Layers = structuredClone(base)
    ;(outer[2].data as any).checksum ^= 0xffff
    assert.deepStrictEqual(notInfo(await codec.encode(outer)).map((error: CodecErrorInfo): [string, string, number | undefined] => [error.id, error.path, error.layerIndex]), [['udp', 'checksum', 2]])
    //The inner checksum edited and the outer one kept as decoded: the outer checksum covers the inner frame, so both differ
    const inner: Layers = structuredClone(base)
    ;(inner[6].data as any).checksum ^= 0xffff
    assert.deepStrictEqual(notInfo(await codec.encode(inner)).map((error: CodecErrorInfo): [string, string, number | undefined] => [error.id, error.path, error.layerIndex]), [['udp', 'checksum', 2], ['udp', 'checksum', 6]])
    //Every problem has one, info included
    assert.ok((await codec.encode(VXLAN)).errors.every((error: CodecErrorInfo): boolean => typeof error.layerIndex === 'number'))
    //The index a schema failure throws with names the same layer
    const invalid: Layers = structuredClone(base)
    ;(invalid[5].data as any).sip = 'zz'
    await assert.rejects(codec.encode(invalid), (error: unknown): boolean => error instanceof CodecSchemaValidateError && error.layerIndex === 5)
})

// An input of an unknown id writes nothing but still has its index, so the layers after it keep theirs
test('an unknown protocol id is reported at its index, and the layers after it keep theirs', async (): Promise<void> => {
    const result: CodecEncodeResult = await codec.encode([{id: 'eth', data: {}}, {id: 'no-such-protocol', data: {}}, {id: 'ipv4', data: {sip: '10.0.0.1', dip: '10.0.0.2', checksum: 1}}])
    assert.deepStrictEqual(notInfo(result).map((error: CodecErrorInfo): [string, string | undefined, number | undefined] => [error.id, error.code, error.layerIndex]), [
        ['no-such-protocol', 'UNKNOWN_PROTOCOL', 1],
        ['ipv4', 'GIVEN_DIFFERS', 2]
    ])
})

// A given value that differs from the calculated one: the two values, of the field's type, and whether
// it may be a PDU continued in the next TCP segment, besides the message (whose wording is unchanged)
test('a given value that differs from the calculated one carries the code, the two values and the TCP case', async (): Promise<void> => {
    const layers: Layers = await decodedInputs([{id: 'eth', data: {}}, {id: 'ipv4', data: {sip: '10.0.0.1', dip: '10.0.0.2'}}, {id: 'udp', data: {srcport: 1, dstport: 2}}, {id: 'raw', data: {data: 'aabbccdd'}}])
    ;(layers[2].data as any).checksum = 4660
    delete (layers[1].data as any).length
    delete (layers[1].data as any).checksum
    delete (layers[2].data as any).length
    const unchanged: CodecErrorInfo[] = notInfo(await codec.encode(layers))
    const edited: Layers = structuredClone(layers)
    ;(edited[3].data as any).data = 'aabbccddeeff'
    const afterEdit: CodecErrorInfo[] = notInfo(await codec.encode(edited))
    assert.strictEqual(unchanged.length, 1)
    assert.strictEqual(afterEdit.length, 1)
    const {calculated, message, ...rest}: CodecErrorInfo = unchanged[0]
    assert.deepStrictEqual(rest, {id: 'udp', path: 'checksum', severity: 'warning', code: 'GIVEN_DIFFERS', given: 4660, tcpContinuation: false, layerIndex: 2})
    assert.strictEqual(message, `Checksum 4660 differs from ${calculated}, the value encode calculates for what is written; written as given`)
    assert.strictEqual(typeof calculated, 'number')
    //The given value is the same; the calculated one follows the content the checksum covers
    assert.strictEqual(afterEdit[0].given, 4660)
    assert.notStrictEqual(afterEdit[0].calculated, calculated)
    //Over TCP, a length larger than the frame carries
    const tpkt: Layers = await decodedInputs([{id: 'eth', data: {}}, {id: 'ipv4', data: {sip: '10.0.0.1', dip: '10.0.0.2'}}, {id: 'tcp', data: {srcport: 40000, dstport: 102}}, {id: 'tpkt', data: {}}, {id: 'raw', data: {data: '02f080'}}])
    for (const layer of tpkt.slice(1, 3)) for (const field of ['length', 'checksum']) delete (layer.data as any)[field]
    ;(tpkt[3].data as any).length += 100
    const continued: CodecErrorInfo[] = notInfo(await codec.encode(tpkt))
    assert.deepStrictEqual(continued.map((error: CodecErrorInfo): unknown[] => [error.id, error.code, error.given, error.calculated, error.tcpContinuation, error.layerIndex]), [['tpkt', 'GIVEN_DIFFERS', 107, 7, true, 3]])
    assert.ok(continued[0].message.endsWith('written as given (over TCP, the rest may follow in the next segment)'))
    //A hex field gives hex: the value given as given, the calculated one in lower case
    const sercos: CodecEncodeResult = await codec.encode([{id: 'eth', data: {}}, {id: 'sercos3', data: {crc32: 'ABCDEF01'}}])
    const crc: CodecErrorInfo | undefined = notInfo(sercos).find((error: CodecErrorInfo): boolean => error.code === 'GIVEN_DIFFERS')
    assert.ok(crc, JSON.stringify(sercos.errors))
    assert.strictEqual(crc!.given, 'ABCDEF01')
    assert.match(String(crc!.calculated), /^[0-9a-f]{8}$/)
    //A padding compared by its size: the message gives the sizes, the problem the octets
    const sctp: Layers = await decodedInputs([{id: 'eth', data: {}}, {id: 'ipv4', data: {sip: '10.0.0.1', dip: '10.0.0.2'}}, {id: 'sctp', data: {srcport: 1, dstport: 2, chunks: [{type: 0, flags: 3, value: 'aabbcc'}]}}])
    ;(sctp[2].data as any).chunks[0].padding = 'ffff'
    const padding: CodecErrorInfo | undefined = notInfo(await codec.encode(sctp)).find((error: CodecErrorInfo): boolean => error.path === 'chunks[0].padding')
    assert.deepStrictEqual([padding?.given, padding?.calculated, padding?.message.startsWith('Padding 2 octets differs from 1 octet,')], ['ffff', '00', true])
})

// Problems pass through JSON (worker threads, IPC) unchanged: no bigint, no key with an undefined value
test('the problems of an encode pass through JSON unchanged', async (): Promise<void> => {
    const base: Layers = await decodedInputs(VXLAN)
    for (const layer of base) for (const field of ['checksum', 'length']) if (typeof (layer.data as any)[field] === 'number') (layer.data as any)[field] += 1
    const result: CodecEncodeResult = await codec.encode(base)
    assert.ok(result.errors.length >= 4, JSON.stringify(result.errors))
    assert.deepStrictEqual(JSON.parse(JSON.stringify(result.errors)), result.errors)
})

// 'Not Found': a field left out (info, on encode) or missing from the bytes (error, on decode)
test('a field not there is NOT_FOUND on encode and on decode', async (): Promise<void> => {
    const encoded: CodecEncodeResult = await codec.encode([{id: 'eth', data: {}}, {id: 'ipv4', data: {sip: '10.0.0.1', dip: '10.0.0.2'}}])
    const info: CodecErrorInfo[] = encoded.errors.filter((error: CodecErrorInfo): boolean => error.message === 'Not Found')
    assert.ok(info.length > 0)
    assert.ok(info.every((error: CodecErrorInfo): boolean => error.code === 'NOT_FOUND' && error.severity === 'info'))
    const sv: CodecDecodeResult | undefined = (await codec.decode(LoadPacket('sv/baseline').buffer)).find((layer: CodecDecodeResult): boolean => layer.id === 'sv')
    const decodeErrors: CodecErrorInfo[] = sv ? sv.errors.filter((error: CodecErrorInfo): boolean => error.message === 'Not Found') : []
    assert.ok(decodeErrors.length > 0, JSON.stringify(sv))
    assert.ok(decodeErrors.every((error: CodecErrorInfo): boolean => error.code === 'NOT_FOUND' && error.severity === 'error' && error.layerIndex === undefined))
})

// A layer of no octets cannot be decoded: the octets after it would be read in its place
test('a layer that writes no octets is reported', async (): Promise<void> => {
    for (const layers of [
        [{id: 'eth', data: {}}, {id: 'mpls', data: {entries: []}}, {id: 'ipv4', data: {sip: '10.0.0.1', dip: '10.0.0.2'}}],
        [{id: 'eth', data: {}}, {id: 'ipv4', data: {sip: '10.0.0.1', dip: '10.0.0.2'}}, {id: 'udp', data: {dstport: 25826}}, {id: 'collectd', data: {parts: []}}]
    ] as Layers[]) {
        const result: CodecEncodeResult = await codec.encode(layers)
        const empty: CodecErrorInfo[] = result.errors.filter((error: CodecErrorInfo): boolean => error.code === 'NO_OCTETS')
        assert.deepStrictEqual(empty.map((error: CodecErrorInfo): unknown[] => [error.id, error.path, error.severity, error.layerIndex]), [[layers[layers.length === 3 ? 1 : 3].id, '', 'warning', layers.length === 3 ? 1 : 3]])
    }
    //An empty raw layer or trailer is no layer to find
    const raw: CodecEncodeResult = await codec.encode([{id: 'eth', data: {}}, {id: 'raw', data: {data: ''}}])
    assert.ok(!raw.errors.some((error: CodecErrorInfo): boolean => error.code === 'NO_OCTETS'))
})
