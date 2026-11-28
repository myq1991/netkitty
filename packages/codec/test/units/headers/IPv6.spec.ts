import {test} from 'node:test'
import assert from 'node:assert'
import {LoadPacket} from '../../lib/Fixtures'
import {AssertRoundTrip, AssertLayers, AssertDecodeSurvives, Layer, Decode, codec} from '../../lib/RoundTrip'
import {CodecDecodeResult} from '../../../src/types/CodecDecodeResult'

test('IPv6 with Hop-by-Hop options header: field decode + round-trip', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('ipv6/hopbyhop-icmpv6').buffer)
    AssertLayers(decoded, ['eth', 'ipv6', 'ipv6-hopopt', 'icmpv6'])
    const ipv6: any = Layer(decoded, 'ipv6').data
    assert.strictEqual(ipv6.version, 6)
    assert.strictEqual(ipv6.nxt, 0, 'next header = hop-by-hop options')
    assert.strictEqual(ipv6.sip, 'fe80:0000:0000:0000:d754:0b32:a0b0:3646')
    assert.strictEqual(ipv6.dip, 'ff02:0000:0000:0000:0000:0000:0000:0016')
})

test('IPv6 with Segment Routing extension header: unsupported extension falls to raw (current behavior)', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('ipv6/segment-routing').buffer)
    AssertLayers(decoded, ['eth', 'ipv6', 'raw'])
})

// The dispatch table normalizes IPv4 `protocol` and IPv6 `nxt` into a shared
// 'ipproto:' namespace, so TCP (registered under ipproto:6) resolves above IPv6.
test('IPv6 + TCP: TCP layer decoded above IPv6 (no extension header present)', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('ipv6/tcp').buffer)
    AssertLayers(decoded, ['eth', 'ipv6', 'tcp'])
})

// BUG #1 (REAL) — IPv6HopByHopOptions.ts:522 encodes the Endpoint Identification option
// (type 138 / 0x8A, per the source comments at :18 and :331) with `new TLV(0x0C, ...)`.
// 0x0C is the ILNP-Nonce tag copied from the previous switch case, not the 0x8A that the
// decoder reads at :453. Decoding this packet yields an 'Endpoint-Identification' item, but
// re-encoding rewrites the option type byte 0x8A -> 0x0C, so the packet is not reproduced
// byte-for-byte. Correct behavior: Endpoint Identification must encode as option type 0x8A
// and the decode->encode round-trip must reproduce the original bytes.
test('IPv6 Hop-by-Hop Endpoint Identification option: round-trip must preserve type 0x8A', async (): Promise<void> => {
    const buffer: Buffer = LoadPacket('ipv6/hopopt-endpoint-id').buffer
    const decoded: CodecDecodeResult[] = await Decode(buffer)
    AssertLayers(decoded, ['eth', 'ipv6', 'ipv6-hopopt'])
    const hop: any = Layer(decoded, 'ipv6-hopopt').data
    const eid: any = hop.items.find((item: any): boolean => item.type === 'Endpoint-Identification')
    assert.ok(eid, 'Endpoint Identification option (type 0x8A) must decode')
    assert.strictEqual(eid.id.toLowerCase(), '000102030405060708090a0b0c0d0e0f')
    // Fails today: encode emits 0x0C (ILNP-Nonce) instead of 0x8A for this option.
    await AssertRoundTrip(buffer)
})

// BUG #2 (REAL, encode path) — IPv6HopByHopOptions.ts does not pad the options area to an
// 8-octet boundary on encode (RFC 8200 §4.3: an extension header is an integral multiple of
// 8 octets; the options area = HdrExtLen*8 + 6 bytes). The decoder at :372 additionally uses
// `len*8 + 7` (one byte too many), but its fallback loop self-corrects for well-formed packets,
// so the observable defect is the missing alignment padding on encode. When the encoded options
// do not total a multiple of 8, the encoder emits a short header while the len field still
// claims (len+1)*8 bytes, so the next header's bytes leak into the hop-by-hop options.
test('IPv6 Hop-by-Hop options: encoder must pad the options area to an 8-octet boundary', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await Decode(LoadPacket('ipv6/hopbyhop-icmpv6').buffer)
    const hop: any = Layer(decoded, 'ipv6-hopopt').data
    // Drop the trailing PadN so only the 4-byte Router-Alert option remains: the options area
    // is then 4 bytes and the header is 6 bytes -> NOT an 8-octet multiple.
    hop.items = hop.items.filter((item: any): boolean => item.type !== 'PadN')
    hop.len = 0 // exercise the encoder's length-recompute path
    const encoded = await codec.encode(decoded)
    const redecoded: CodecDecodeResult[] = await Decode(encoded.packet)
    const rehop: any = Layer(redecoded, 'ipv6-hopopt').data
    // Correct: the encoder inserts PadN, keeping the header 8-octet aligned; no foreign byte
    // leaks in as an option and the following ICMPv6 (MLDv2, type 143) stays intact.
    const leaked: boolean = rehop.items.some((item: any): boolean => typeof item.type === 'number')
    assert.ok(!leaked, 'no following-header byte should leak into the hop-by-hop options')
    const icmpv6: any = Layer(redecoded, 'icmpv6').data
    assert.strictEqual(icmpv6.type, 143, 'ICMPv6 (MLDv2) must remain intact after re-encode')
})

// RFC 8200 §4.2: Pad1 (type 0) is a single octet with no Length/Value. An interior Pad1 must
// be decoded as such and must not desync the option stream (the old node-tlv parser read a
// length octet after every type, mis-parsing interior Pad1). Also exercises the options-area
// length (len*8+6) and the bounded, never-throwing walker.
test('IPv6 Hop-by-Hop interior Pad1: options decode without desync + round-trip', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('ipv6/hopopt-pad1').buffer)
    AssertLayers(decoded, ['eth', 'ipv6', 'ipv6-hopopt', 'icmpv6'])
    const hop: any = Layer(decoded, 'ipv6-hopopt').data
    assert.deepStrictEqual(hop.items.map((it: any): string => it.type), ['Router-Alert', 'Pad1', 'Pad1'])
    assert.strictEqual(Layer(decoded, 'icmpv6').data.type, 143, 'ICMPv6 must stay intact after interior Pad1')
})

test('IPv6 Hop-by-Hop truncated at every length: decode never throws', async (): Promise<void> => {
    const full: Buffer = LoadPacket('ipv6/hopopt-pad1').buffer
    for (let n: number = 14; n < full.length; n++) {
        await AssertDecodeSurvives(full.subarray(0, n))
    }
})

test('IPv6 Hop-by-Hop fixed-size option of another size is kept as a Custom item', async (): Promise<void> => {
    //hopopt-endpoint-id with a 13-octet Endpoint Identification (16 octets is its size) and PadN 5.
    const full: Buffer = LoadPacket('ipv6/hopopt-endpoint-id').buffer
    const options: Buffer = Buffer.from('8a0d000102030405060708090a0b0c' + '01050000000000', 'hex')
    const buffer: Buffer = Buffer.concat([full.subarray(0, 14 + 40 + 2), options])
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(buffer)
    assert.deepStrictEqual((Layer(decoded, 'ipv6-hopopt').data as any).items, [{type: 0x8A, data: '000102030405060708090a0b0c'}, {type: 'PadN', n: 5}])
})

// An option is type, one length octet, value (RFC 8200 §4.2), up to 255 value octets. Encode used a BER
// TLV writer, so a value of 128 octets or more got a multi-octet length (PadN n=128 as 01 81 80 …) and the
// header was written wrong, with no error; a long option decoded from a packet did not re-encode.
test('IPv6 Hop-by-Hop options of 128 to 255 value octets keep a one-octet length and round-trip', async (): Promise<void> => {
    const stack: (items: any[]) => any[] = (items: any[]): any[] => [{id: 'eth', data: {}}, {id: 'ipv6', data: {sip: '::1', dip: '::2'}}, {id: 'ipv6-hopopt', data: {items: items}}, {id: 'raw', data: {data: 'aa'}}]
    for (const [item, octets] of [[{type: 'PadN', n: 128}, '0180'], [{type: 'PadN', n: 255}, '01ff'], [{type: 99, data: 'ab'.repeat(200)}, '63c8'], [{type: 'MPL-Option', value: 'cd'.repeat(255)}, '0bff']] as [any, string][]) {
        const {packet}: {packet: Buffer} = await codec.encode(stack([item]))
        assert.strictEqual(packet.subarray(56, 58).toString('hex'), octets, JSON.stringify(item).slice(0, 40))
        const decoded: CodecDecodeResult[] = await AssertRoundTrip(packet)
        AssertLayers(decoded, ['eth', 'ipv6', 'ipv6-hopopt', 'raw'])
        assert.deepStrictEqual(Layer(decoded, 'ipv6-hopopt').data.items[0], item)
    }
    //A value that cannot fit one length octet fails validation; SMF_DPD hash is hex like every other value.
    for (const [item, path, message] of [[{type: 'PadN', n: 256}, 'items[0].n', 'must be <= 255'], [{type: 99, data: 'ab'.repeat(256)}, 'items[0].data', 'must NOT have more than 510 characters'], [{type: 'SMF_DPD', hash: 'zz'}, 'items[0].hash', 'must match format "hex"']] as [any, string, string][]) {
        await assert.rejects(codec.encode(stack([item])), (error: any): boolean => error.path === path && error.message === message, JSON.stringify(item).slice(0, 40))
    }
})

// The 8-bit Hdr Ext Len counts 8-octet units less one, so the header is at most 2048 octets. Options that
// would make it longer fail encode at `items` (the length used to wrap, with an error, and the bytes were
// wrong); options that fill it exactly encode and round-trip.
test('IPv6 Hop-by-Hop options beyond a 2048-octet header fail validation; a full header round-trips', async (): Promise<void> => {
    const stack: (items: any[]) => any[] = (items: any[]): any[] => [{id: 'eth', data: {}}, {id: 'ipv6', data: {sip: '::1', dip: '::2'}}, {id: 'ipv6-hopopt', data: {items: items}}, {id: 'raw', data: {data: 'aa'}}]
    //7 options of 2 + 255 octets and one of 2 + 245: 2 + 1799 + 247 = 2048 octets
    const full: any[] = [...Array(7).fill({type: 99, data: 'ab'.repeat(255)}), {type: 99, data: 'ab'.repeat(245)}]
    const {packet}: {packet: Buffer} = await codec.encode(stack(full))
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(packet)
    assert.strictEqual(Layer(decoded, 'ipv6-hopopt').data.len, 255)
    const over: any[] = [...full.slice(0, 7), {type: 99, data: 'ab'.repeat(246)}]
    await assert.rejects(codec.encode(stack(over)), (error: any): boolean => error.layerIndex === 2 && error.path === 'items' && error.errors[0].keyword === 'maxHeaderLength' && error.message === 'must fit a header of at most 2048 octets (these options make 2056)')
})
