import {test} from 'node:test'
import assert from 'node:assert'
import {LoadPacket} from '../../lib/Fixtures'
import {codec, Layer, AssertRoundTrip, AssertLayers} from '../../lib/RoundTrip'
import {CodecDecodeResult} from '../../../src/types/CodecDecodeResult'

// This real IEC 61850-9-2 frame carries a savPdu whose BER cannot be parsed.
// Decode must never throw (error accumulation), must SURFACE the unparsed bytes as a
// visible svPdu.raw field (so a capture analyst sees the malformed region instead of a
// deceptively-empty PDU), and must reproduce the original bytes on re-encode via that raw.
test('SV baseline: unparseable Sampled Values frame decodes without throwing', async (): Promise<void> => {
    await assert.doesNotReject(async (): Promise<void> => {
        void await codec.decode(LoadPacket('sv/baseline').buffer)
    })
})

test('SV baseline: unparsed savPdu is surfaced as a visible raw field', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await codec.decode(LoadPacket('sv/baseline').buffer)
    const sv: any = Layer(decoded, 'sv')
    assert.ok(sv.data.svPdu.raw, 'the un-parseable savPdu bytes must be visible as svPdu.raw')
    assert.ok(sv.errors.some((e: any): boolean => e.path === 'svPdu'), 'the parse failure must be recorded as an error')
})

test('SV baseline: raw fallback reproduces the original bytes on re-encode', async (): Promise<void> => {
    await AssertRoundTrip(LoadPacket('sv/baseline').buffer)
})

// BUG 5 (REAL): smpMod decode reads the WRONG tag.
//   IEC61850SampledValues.ts:274 decode looks up tag 0x86 for smpMod, but 0x86 is smpRate's
//   tag; smpMod's tag is 0x88 (which the encoder at :335 correctly writes). As a result the
//   decoded smpMod always equals the decoded smpRate and the true smpMod (0x88) is ignored.
// The fixture is a synthesized, self-consistent SV frame (so it decodes past the SV
// "Invalid length" bug) carrying smpRate(0x86)=4096 and smpMod(0x88)=2. Correct behaviour:
// decoded smpMod must be 2, not 4096.
test('BUG5 SV smpMod must be decoded from tag 0x88, not smpRate tag 0x86', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await codec.decode(LoadPacket('sv/smpmod').buffer)
    const asdu: any = (Layer(decoded, 'sv').data as any).svPdu.seqASDU[0]
    assert.strictEqual(asdu.smpRate, 4096, 'smpRate (tag 0x86) sanity')
    assert.strictEqual(asdu.smpMod, 2, 'smpMod must come from tag 0x88 (=2), not mirror smpRate (=4096)')
})

test('SV: a savPdu cut short by Length stays raw instead of decoding with a shortened field', async (): Promise<void> => {
    //noASDU 200 takes 2 octets: the savPdu outgrows the Length given and ends past it.
    const decoded: CodecDecodeResult[] = await codec.decode(LoadPacket('sv/smpmod').buffer)
    const sv: any = Layer(decoded, 'sv').data
    sv.svPdu.noASDU = 200
    const encoded: Buffer = (await codec.encode(decoded)).packet
    const cut: CodecDecodeResult = Layer(await AssertRoundTrip(encoded), 'sv')
    assert.deepStrictEqual((cut.data as any).svPdu, {raw: encoded.subarray(14 + 8, 14 + sv.length).toString('hex'), seqASDU: []})
    assert.ok(cut.errors.some((e: any): boolean => e.path === 'svPdu' && e.message.includes('runs past the octets available')), JSON.stringify(cut.errors))
})

test('SV: bytes past Length are kept whole as a trailer', async (): Promise<void> => {
    const fixture: Buffer = LoadPacket('sv/trailer').buffer
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(fixture)
    AssertLayers(decoded, ['eth', 'sv', 'trailer'])
    const sv: any = Layer(decoded, 'sv')
    assert.strictEqual(sv.data.length, 243)
    assert.deepStrictEqual(sv.errors, [])
    assert.strictEqual(sv.data.svPdu.seqASDU[0].svID, 'ML1101AMU/LLN0.smvcb0')
    assert.deepStrictEqual(Layer(decoded, 'trailer').data, {data: fixture.subarray(14 + 243).toString('hex')})
    //A savPdu that outgrows the Length given (noASDU 200 takes 2 octets) stays raw up to Length, and the
    //octet it spills past Length joins the trailer.
    const grown: CodecDecodeResult[] = JSON.parse(JSON.stringify(decoded))
    const grownSv: any = grown[1].data
    grownSv.svPdu.noASDU = 200
    const encoded: Buffer = (await codec.encode(grown)).packet
    const cut: CodecDecodeResult[] = await AssertRoundTrip(encoded)
    AssertLayers(cut, ['eth', 'sv', 'trailer'])
    assert.strictEqual((Layer(cut, 'sv').data as any).svPdu.raw, encoded.subarray(14 + 8, 14 + 243).toString('hex'))
    assert.strictEqual(Layer(cut, 'trailer').data.data, encoded.subarray(14 + 243).toString('hex'))
    //A Length below the 8-octet header sets no bound.
    const shortLength: Buffer = Buffer.from(fixture)
    shortLength.writeUInt16BE(7, 14 + 2)
    assert.ok(!(await codec.decode(shortLength)).some((layer: CodecDecodeResult): boolean => layer.id === 'trailer'))
})

// A long-form length where the short form would do is legal BER: the length forms of the savPdu, noASDU,
// seqASDU, each ASDU and each attribute are kept (hidden), so the savPdu re-encodes as captured.
test('SV: non-minimal lengths are kept and re-encode as captured', async (): Promise<void> => {
    const frame: Buffer = LoadPacket('sv/smpmod').buffer
    assert.strictEqual(frame.subarray(22, 24).toString('hex'), '6027')
    const longForm: Buffer = Buffer.concat([frame.subarray(0, 23), Buffer.from([0x81]), frame.subarray(23)])
    longForm.writeUInt16BE(frame.readUInt16BE(16) + 1, 16)
    const sv: CodecDecodeResult = Layer(await AssertRoundTrip(longForm), 'sv')
    const svPdu: any = (sv.data as any).svPdu
    assert.deepStrictEqual(svPdu.encoding, {lengthOctets: 2})
    assert.strictEqual(svPdu.raw, undefined)
    assert.strictEqual(svPdu.seqASDU.length, 1)
    assert.deepStrictEqual(sv.errors, [])
    //A minimal savPdu records none
    assert.strictEqual((Layer(await AssertRoundTrip(frame), 'sv').data as any).svPdu.encoding, undefined)
})

// The ASDU fields IEC 61850-9-2 requires, left out, are not written and are reported at the field (the
// path used to be the ASDU's); a savPdu of no ASDU, which decode reads as an error, is reported too.
test('SV reports a required ASDU field left out at its path, and a savPdu of no ASDU', async (): Promise<void> => {
    const asdu: any = {svID: 'MU01', smpCnt: 0, confRev: 1, smpSynch: 0, sample: '00'.repeat(64)}
    const labels: {[field: string]: string} = {svID: 'SvID', smpCnt: 'SmpCnt', confRev: 'ConfRev', smpSynch: 'SmpSynch', sample: 'Sample'}
    for (const field of Object.keys(labels)) {
        const item: any = {...asdu}
        delete item[field]
        const result: any = await codec.encode([{id: 'eth', data: {}}, {id: 'sv', data: {appid: 0x4000, svPdu: {seqASDU: [item]}}}])
        assert.deepStrictEqual(result.errors.filter((error: any): boolean => error.severity !== 'info').map((error: any): string => `${error.code} ${error.path}: ${error.message}`),
            [`REQUIRED_LEFT_OUT svPdu.seqASDU[0].${field}: ${labels[field]} left out: not written, though the ASDU (IEC 61850-9-2) requires it`])
    }
    for (const svPdu of [{seqASDU: []}, {}] as any[]) {
        const result: any = await codec.encode([{id: 'eth', data: {}}, {id: 'sv', data: {appid: 0x4000, svPdu: svPdu}}])
        assert.deepStrictEqual(result.errors.filter((error: any): boolean => error.severity !== 'info').map((error: any): string => `${error.path}: ${error.message}`),
            ['svPdu.seqASDU: No ASDU written: a savPdu carries 1 or more (noASDU 1 to 65535)'], JSON.stringify(svPdu))
        const sv: CodecDecodeResult = Layer(await codec.decode(result.packet), 'sv')
        assert.ok(sv.errors.some((error: any): boolean => error.path === 'svPdu.noASDU'), 'decode reports it too')
    }
})
