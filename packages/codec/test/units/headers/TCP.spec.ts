import {test} from 'node:test'
import assert from 'node:assert'
import {LoadPacket} from '../../lib/Fixtures'
import {AssertRoundTrip, AssertDecodeSurvives, AssertLayers, Layer, codec} from '../../lib/RoundTrip'
import {CodecDecodeResult} from '../../../src/types/CodecDecodeResult'

test('TCP baseline: field decode + byte-perfect round-trip', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('tcp/baseline').buffer)
    AssertLayers(decoded, ['eth', 'ipv4', 'tcp'])
    const tcp: any = Layer(decoded, 'tcp').data
    assert.strictEqual(tcp.srcport, 65319)
    assert.strictEqual(tcp.dstport, 443)
    assert.strictEqual(tcp.seq, 1676493975)
    assert.strictEqual(tcp.checksum, 5855)
    assert.strictEqual(tcp.hdrLen, 44, 'header with options must decode full data-offset length')
})

test('TCP with HTTP payload: payload decodes as http (now registered) + round-trip', async (): Promise<void> => {
    // Previously HTTP had no codec so this GET fell to raw; with the HTTP header registered it is now
    // decoded as an http layer. The TCP round-trip is byte-perfect either way.
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('tcp/http-get').buffer)
    AssertLayers(decoded, ['eth', 'ipv4', 'tcp', 'http'])
})

test('TCP truncated mid-header: decode survives', async (): Promise<void> => {
    await AssertDecodeSurvives(LoadPacket('tcp/baseline').buffer.subarray(0, 40))
})

// BUG #1 (REAL): TCP options 32-bit alignment padding is dead code.
// TCP.ts:930-934 guards padding with `const headerBitLength = this.length * 8; if (headerBitLength % 4)`.
// A byte count times 8 is always divisible by 4, so the condition is always false and the
// padding branch never runs. Combined with hdrLen being written as Math.floor(length/4)
// (TCP.ts:239/243), a header whose options do not land on a 4-byte boundary produces a Data
// Offset that is rounded DOWN and does not cover all option bytes. Per RFC 9293 the TCP header
// (Data Offset * 4) must be a multiple of 4 and must cover every option byte, padding with
// End-of-Option-List/zeroes as needed.
// Repro: replace the options with MSS(4 bytes) + Window-Scale(3 bytes) = 7 option bytes, so the
// header is 20 + 7 = 27 bytes. Correct encoding pads to 28 (Data Offset = 7). The bug encodes
// Data Offset = 6 (24 bytes), truncating the Window-Scale option on re-decode.
test('TCP unaligned options must be padded to a 32-bit boundary', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await codec.decode(LoadPacket('tcp/baseline').buffer)
    const tcp: any = Layer(decoded, 'tcp').data
    tcp.options = [
        {option: 'MSS', mss: 1460},
        {option: 'Window-Scale', shift: 7}
    ]
    delete tcp.hdrLen     // left out => recompute Data Offset from the encoded header length
    delete tcp.checksum   // left out => recompute the checksum over the new header
    const encoded = await codec.encode(decoded)
    // Read the Data Offset straight off the wire: ethernet(14) + IPv4 header, then TCP byte 12.
    const tcpStart: number = 14 + (encoded.packet[14] & 0x0f) * 4
    const dataOffsetWords: number = encoded.packet[tcpStart + 12] >> 4
    const headerBytes: number = dataOffsetWords * 4
    // 20 base + 7 option bytes (MSS 4 + Window-Scale 3), padded to the next 32-bit boundary => 28.
    assert.strictEqual(headerBytes, 28, 'Data Offset must cover all option bytes and be 4-byte aligned')
    assert.ok(headerBytes >= 27, 'Data Offset must not truncate the option area')
    assert.strictEqual(headerBytes % 4, 0, 'TCP header length must be a multiple of 4 (RFC 9293)')
})

// RFC 5482: the User Timeout option is Kind=28, Length=4, with a single 16-bit value whose top
// bit is Granularity and low 15 bits are the timeout. It was previously emitted as a malformed
// 5-byte option (Length=5, 16-bit timeout + separate granularity byte).
test('TCP User Timeout option (RFC 5482): Length=4, G+15-bit timeout, round-trips', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('tcp/uto-option').buffer)
    const tcp: any = Layer(decoded, 'tcp').data
    const uto: any = tcp.options.find((o: any): boolean => o.option === 'UTO')
    assert.ok(uto, 'UTO option must decode')
    assert.strictEqual(uto.granularity, 1)
    assert.strictEqual(uto.timeout, 100)
})

// Options of a kind without a named item (MPTCP 30, TCP Fast Open 34, experimental 254) are walked
// by their length octet like any TLV: data is the length − 2 value octets. Decode used to start data at
// the length octet and stop one short, so the last octet was read as the next option's kind.
test('TCP options with no named item (MPTCP, TCP Fast Open, experimental) decode as {kind, data} and round-trip', async (): Promise<void> => {
    const mptcp: any = Layer(await AssertRoundTrip(LoadPacket('tcp/mptcp-syn').buffer), 'tcp')
    assert.deepStrictEqual(mptcp.data.options, [
        {option: 'MSS', mss: 1460}, {option: 'SACK-Permitted'}, {option: 'TS', tsval: 2915538103, tsecr: 0},
        {option: 'NOP'}, {option: 'Window-Scale', shift: 7}, {kind: 30, data: '0181'}
    ])
    assert.deepStrictEqual(mptcp.errors, [])
    const tfo: any = Layer(await AssertRoundTrip(LoadPacket('tcp/tfo-cookie').buffer), 'tcp')
    assert.deepStrictEqual(tfo.data.options, [
        {option: 'MSS', mss: 1460}, {option: 'SACK-Permitted'}, {kind: 34, data: '0102030405060708'},
        {option: 'NOP'}, {option: 'NOP'}, {kind: 254, data: 'f989aabbccdd'}, {option: 'EOL'}, {option: 'EOL'}
    ])
    assert.deepStrictEqual(tfo.errors, [])
    //A cookie request carries no data: kind and length only.
    const {packet}: {packet: Buffer} = await codec.encode([{id: 'eth', data: {}}, {id: 'ipv4', data: {sip: '10.0.0.1', dip: '10.0.0.2'}}, {id: 'tcp', data: {options: [{option: 'MSS', mss: 1460}, {kind: 34, data: ''}]}}])
    const request: any = Layer(await AssertRoundTrip(packet), 'tcp')
    assert.deepStrictEqual(request.data.options, [{option: 'MSS', mss: 1460}, {kind: 34, data: ''}, {option: 'EOL'}, {option: 'EOL'}])
})

// A named kind whose length octet is not its own (MSS 6, Timestamp 8) is kept as {kind, data} with an
// error, and an option that cannot be walked (no length octet, a length below 2, or one past the end
// of the header) ends the walk: the rest of the area is optionsTrailing. Either way every octet
// re-encodes as captured, and nothing is read past the header into the payload.
test('TCP options whose length does not fit keep their octets, with an error, and the payload stays the payload', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('tcp/malformed-option-lengths').buffer)
    AssertLayers(decoded, ['eth', 'ipv4', 'tcp', 'raw'])
    const tcp: any = Layer(decoded, 'tcp')
    assert.deepStrictEqual(tcp.data.options, [{kind: 2, data: '05b40000'}, {kind: 8, data: '000000010000'}])
    assert.strictEqual(tcp.data.optionsTrailing, 'fe09aabb0000')
    assert.deepStrictEqual(tcp.errors.map((error: {path: string, message: string}): string => `${error.path}: ${error.message}`), [
        'options[0]: MSS option TLV length should be 4',
        'options[1]: Timestamp option TLV length should be 10',
        'optionsTrailing: Option kind 254 has TLV length 9, past the end of the options area (6 octets left): the remaining 6 octets kept as trailing octets'
    ])
    assert.strictEqual(Layer(decoded, 'raw').data.data, 'deadbeef')
    const stack: (data: any) => any[] = (data: any): any[] => [{id: 'eth', data: {}}, {id: 'ipv4', data: {sip: '10.0.0.1', dip: '10.0.0.2'}}, {id: 'tcp', data: data}]
    const cases: [any, any[], string, string][] = [
        [{options: [{option: 'NOP'}, {option: 'NOP'}, {option: 'NOP'}], optionsTrailing: '63'}, [{option: 'NOP'}, {option: 'NOP'}, {option: 'NOP'}], '63', 'Option kind 99 has no length octet: the remaining 1 octet kept as trailing octets'],
        [{optionsTrailing: 'fe010000'}, [], 'fe010000', 'Option kind 254 has TLV length 1, less than 2: the remaining 4 octets kept as trailing octets'],
        [{optionsTrailing: '0501aabb'}, [], '0501aabb', 'Option kind 5 has TLV length 1, less than 2: the remaining 4 octets kept as trailing octets']
    ]
    for (const [data, options, trailing, message] of cases) {
        const {packet}: {packet: Buffer} = await codec.encode(stack(data))
        const layer: any = Layer(await AssertRoundTrip(packet), 'tcp')
        assert.deepStrictEqual([layer.data.options, layer.data.optionsTrailing, layer.errors.map((error: {message: string}): string => error.message)], [options, trailing, [message]])
    }
    //Window Scale above 14 (RFC 7323) is written as given with a warning, decodes with an error and re-encodes as captured.
    const {packet, errors}: {packet: Buffer, errors: {path: string, message: string, severity?: string}[]} = await codec.encode(stack({options: [{option: 'Window-Scale', shift: 200}]}))
    assert.deepStrictEqual(errors.filter((error: {severity?: string}): boolean => error.severity === 'warning').map((error: {path: string, message: string}): string => `${error.path}: ${error.message}`), ['options[0]: Window Scale option TLV value should between 0 and 14'])
    const scale: any = Layer(await AssertRoundTrip(packet), 'tcp')
    assert.deepStrictEqual(scale.data.options[0], {option: 'Window-Scale', shift: 200})
    assert.deepStrictEqual(scale.errors.map((error: {message: string}): string => error.message), ['Window Scale option TLV value should between 0 and 14'])
})
