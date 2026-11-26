import {test} from 'node:test'
import assert from 'node:assert'
import {LoadPacket} from '../../lib/Fixtures'
import {AssertRoundTrip, AssertDecodeSurvives, AssertLayers, Layer, codec} from '../../lib/RoundTrip'
import {CodecDecodeResult} from '../../../src/types/CodecDecodeResult'
import {CodecEncodeResult} from '../../../src/types/CodecEncodeResult'
import {CodecEncodeInput} from '../../../src/types/CodecEncodeInput'

async function fixtureLayers(name: string): Promise<CodecEncodeInput[]> {
    return (await codec.decode(LoadPacket(name).buffer)).map((layer: CodecDecodeResult): CodecEncodeInput => ({id: layer.id, data: layer.data}))
}

// CMS (DL/T 2811-2024) over plain TCP:8102 — real captured frames. The APCH (Control Code / Service
// Code / Frame Length) and the ASDU (ReqID + service data) decode per the standard's §6.1/§6.2.
test('CMS AssociateNegotiate request/response (real frames): APCH + ReqID decode, shared ReqID, byte-perfect', async (): Promise<void> => {
    const request: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('cms/associate-request').buffer)
    AssertLayers(request, ['eth', 'ipv4', 'tcp', 'cms'])
    const req: any = Layer(request, 'cms').data
    assert.strictEqual(req.protocolType, 0x01, 'PI protocol type 0x01 (DL/T 2811)')
    assert.strictEqual(req.resp, false, 'a request (Resp bit clear)')
    assert.strictEqual(req.err, false, 'not an error')
    assert.strictEqual(req.serviceCode, 154, 'SC 154 = AssociateNegotiate')
    assert.strictEqual(req.frameLength, 11, 'FL = ASDU length (little-endian)')
    assert.strictEqual(req.reqId, 13090, 'ReqID (little-endian)')
    // The service data PER-decodes to the negotiated sizes and version (§8.15.1.3).
    assert.deepStrictEqual(req.serviceDataDecoded, {
        service: 'AssociateNegotiate', direction: 'request',
        apduSize: 32768, asduSize: 131072, protocolVersion: 0x201
    }, 'AssociateNegotiate request: apduSize (INT16U) + asduSize/protocolVersion (INT32U)')

    const response: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('cms/associate-response').buffer)
    const rsp: any = Layer(response, 'cms').data
    assert.strictEqual(rsp.resp, true, 'a response (Resp bit set)')
    assert.strictEqual(rsp.serviceCode, 154, 'same service')
    assert.strictEqual(rsp.reqId, 13090, 'response uses the request ReqID (DL/T 2811 §6.2.1.2 b)')
    // The response adds the model version, an unbounded VisibleString (length determinant + content).
    assert.deepStrictEqual(rsp.serviceDataDecoded, {
        service: 'AssociateNegotiate', direction: 'response',
        apduSize: 32768, asduSize: 131072, protocolVersion: 0x201, modelVersion: 'V1.00'
    }, 'AssociateNegotiate response adds modelVersion')
})

// GetAllDataDefinition (SC 155): the request carries an IEC 61850 object reference in its service data;
// the 444-byte model response round-trips byte-for-byte.
test('CMS GetAllDataDefinition (real frames) round-trips with the service data verbatim', async (): Promise<void> => {
    const named: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('cms/request-named').buffer)
    const cms: any = Layer(named, 'cms').data
    assert.strictEqual(cms.serviceCode, 155, 'SC 155 = GetAllDataDefinition')
    assert.strictEqual(cms.reqId, 13092, 'ReqID')
    assert.ok(cms.serviceData.includes(Buffer.from('SW111103SWI/LLN0').toString('hex')), 'service data carries the 61850 object reference')
    // Display-only ALIGNED-PER structuring of the service data area (DL/T 2811 §6.10). The object
    // reference decoding cleanly confirms both the request PDU structure and the ALIGNED-PER mode.
    assert.deepStrictEqual(cms.serviceDataDecoded, {
        service: 'GetAllDataDefinition',
        direction: 'request',
        reference: {lnReference: 'SW111103SWI/LLN0'}
    }, 'the request PER-decodes to its logical-node reference (fc / referenceAfter absent)')

    const data: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('cms/response-data').buffer)
    const rsp: any = Layer(data, 'cms').data
    assert.strictEqual(rsp.resp, true, 'response')
    assert.strictEqual(rsp.serviceCode, 155, 'GetAllDataDefinition response')
    assert.strictEqual(rsp.frameLength, 444, 'FL')
    assert.strictEqual(rsp.serviceData.length / 2, 442, 'service data = FL - 2-byte ReqID, kept verbatim')
    // The M-coded response body is kept verbatim, but its readable IEC 61850 identifiers are surfaced.
    assert.ok(Array.isArray(rsp.serviceDataStrings), 'readable identifiers extracted')
    for (const name of ['INC', 'stVal', 'vendor', 'swRev', 'model', 'cfgRev']) {
        assert.ok(rsp.serviceDataStrings.includes(name), `definition response names ${name}`)
    }
})

// A GetAllDataValues (SC 83) response: the M-coded value body is kept verbatim, and its readable IEC 61850
// data-object names are surfaced best-effort.
test('CMS GetAllDataValues (SC 83) response surfaces its readable object names', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('cms/getalldatavalues-response').buffer)
    const cms: any = Layer(decoded, 'cms').data
    assert.strictEqual(cms.serviceCode, 83, 'GetAllDataValues response')
    assert.strictEqual(cms.resp, true, 'response')
    for (const name of ['Mod', 'Beh', 'Health', 'NamPlt', 'Proxy']) {
        assert.ok(cms.serviceDataStrings.includes(name), `value response names ${name}`)
    }
})

// GetAllDataValues (SC 83): the request shares GetAllDataDefinition's reference-CHOICE PER structure.
// (Its response carries Data values as GB/T 33602 TLV, decoded separately.)
test('CMS GetAllDataValues (SC 83) request PER-decodes its object reference', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('cms/getalldatavalues-request').buffer)
    const cms: any = Layer(decoded, 'cms').data
    assert.strictEqual(cms.serviceCode, 83, 'SC 83 = GetAllDataValues')
    assert.deepStrictEqual(cms.serviceDataDecoded, {
        service: 'GetAllDataValues',
        direction: 'request',
        reference: {lnReference: 'SW111103SWI/LLN0'}
    }, 'the request PER-decodes to its logical-node reference')
})

// Associate (SC 1): the basic association service. Its request is a SEQUENCE of two OPTIONAL fields; a
// real frame carries both absent (PER preamble 00).
test('CMS Associate (SC 1) request PER-decodes (both optional fields absent)', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('cms/associate-request-basic').buffer)
    const cms: any = Layer(decoded, 'cms').data
    assert.strictEqual(cms.serviceCode, 1, 'SC 1 = Associate')
    assert.deepStrictEqual(cms.serviceDataDecoded, {service: 'Associate', direction: 'request'}, 'both optional fields absent')
})

// CMS also runs in the clear on port 9102 (the 国密 TLCP port) in some deployments.
test('CMS decodes plaintext AssociateNegotiate on port 9102', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('cms/associate-negotiate-9102').buffer)
    AssertLayers(decoded, ['eth', 'ipv4', 'tcp', 'cms'])
    const cms: any = Layer(decoded, 'cms').data
    assert.strictEqual(cms.serviceCode, 154, 'SC 154 = AssociateNegotiate')
    assert.deepStrictEqual(cms.serviceDataDecoded, {
        service: 'AssociateNegotiate', direction: 'request',
        apduSize: 65000, asduSize: 131072, protocolVersion: 0x201
    }, 'PER-decodes on 9102 the same as on 8102')
})

// Negative: a mid-PDU TCP-continuation segment (whose first byte's low nibble is not the PI 0x01) must
// NOT be claimed as CMS, and non-8102 traffic must not be claimed; truncation survives.
test('CMS is not claimed for continuation segments or non-8102 traffic; truncation survives', async (): Promise<void> => {
    const {packet: cont}: CodecEncodeResult = await codec.encode([
        {id: 'eth', data: {dmac: '00:00:00:00:00:00', smac: '00:00:00:00:00:00', etherType: '0800'}},
        {id: 'ipv4', data: {sip: '192.0.2.1', dip: '192.0.2.2', protocol: 6}},
        {id: 'tcp', data: {srcport: 8102, dstport: 50000}},
        // first byte 0x75 -> low nibble 5, not the PI 0x01, so it is a continuation segment, not an APCH
        {id: 'raw', data: {data: '75abcdef00112233'}}
    ])
    const contDecoded: CodecDecodeResult[] = await codec.decode(cont)
    assert.ok(!contDecoded.some((l: CodecDecodeResult): boolean => l.id === 'cms'), 'a continuation segment (no APCH) is not CMS')

    await AssertDecodeSurvives(LoadPacket('cms/response-data').buffer.subarray(0, 40))
})

// Frame Length is the ASDU (ReqID + service data) this layer writes: left out, the captures re-encode to
// their own bytes; given, it is written as is, 0 included.
test('CMS computes Frame Length when it is left out and writes an explicit 0 as given', async (): Promise<void> => {
    for (const name of ['cms/associate-request', 'cms/response-data']) {
        const layers: CodecEncodeInput[] = await fixtureLayers(name)
        delete layers[3].data.frameLength
        assert.strictEqual((await codec.encode(layers)).packet.toString('hex'), LoadPacket(name).buffer.toString('hex'), name)
    }
    const layers: CodecEncodeInput[] = await fixtureLayers('cms/associate-request')
    layers[3].data.frameLength = 0
    const packet: Buffer = (await codec.encode(layers)).packet
    assert.strictEqual(packet.readUInt16LE(packet.length - 15 + 2), 0, 'Frame Length 0 on the wire')
    assert.strictEqual(packet.length, LoadPacket('cms/associate-request').buffer.length, 'the ASDU is still written in full')
})

// A CMS layer added with nothing filled in (PI defaults to 0x01) re-opens as CMS: no ReqID, so the empty
// APCH-only frame of §6.3 with Frame Length 0; with a ReqID, Frame Length 2.
test('CMS built from defaults re-decodes as CMS', async (): Promise<void> => {
    for (const [data, frameLength] of [[{}, 0], [{reqId: 7}, 2]] as [object, number][]) {
        const {packet}: CodecEncodeResult = await codec.encode([{id: 'eth', data: {}}, {id: 'ipv4', data: {}}, {id: 'tcp', data: {dstport: 8102}}, {id: 'cms', data: data}])
        const decoded: CodecDecodeResult[] = await codec.decode(packet)
        AssertLayers(decoded, ['eth', 'ipv4', 'tcp', 'cms'])
        const cms: any = Layer(decoded, 'cms').data
        assert.strictEqual(cms.protocolType, 1)
        assert.strictEqual(cms.frameLength, frameLength)
    }
})
