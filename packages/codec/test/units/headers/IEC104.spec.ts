import {test} from 'node:test'
import assert from 'node:assert'
import {LoadPacket} from '../../lib/Fixtures'
import {AssertRoundTrip, AssertDecodeSurvives, Decode, Layer, codec} from '../../lib/RoundTrip'
import {CodecDecodeResult} from '../../../src/types/CodecDecodeResult'
import {CodecEncodeInput} from '../../../src/types/CodecEncodeInput'
import {CodecEncodeResult} from '../../../src/types/CodecEncodeResult'
import {CodecErrorInfo} from '../../../src/types/CodecErrorInfo'
import {HeaderTreeNode} from '../../../src/types/HeaderTreeNode'
import {tsharkAvailable, tsharkFields} from '../../lib/Tshark'

async function fixtureLayers(name: string): Promise<CodecEncodeInput[]> {
    return (await codec.decode(LoadPacket(name).buffer)).map((layer: CodecDecodeResult): CodecEncodeInput => ({id: layer.id, data: layer.data}))
}

test('IEC104 I-format frame with ASDU: decode + round-trip', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('iec104/i-frame').buffer)
    const frame: any = Layer(decoded, 'IEC104_I_Frame').data
    assert.strictEqual(frame.startByte, 104)
    assert.strictEqual(frame.apduLength, 14)
    assert.strictEqual(frame.apciType, 'I-Format')
})

test('IEC104 S-format frame: decode + round-trip', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('iec104/s-frame').buffer)
    const frame: any = Layer(decoded, 'IEC104_S_Frame').data
    assert.strictEqual(frame.apduLength, 4)
    assert.strictEqual(frame.apciType, 'S-Format')
    assert.strictEqual(frame.controlField, '01001a00')
})

test('IEC104 U-format TESTFR act frame: decode + round-trip', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('iec104/u-frame').buffer)
    const frame: any = Layer(decoded, 'IEC104_U_Frame').data
    assert.strictEqual(frame.apciType, 'U-Format Type:Test Frame Activation')
    assert.strictEqual(frame.controlField, '43000000')
})

// KNOWN BUG: decode compares uppercase '0B000000' against lowercase hex output,
// so the STARTDT con branch is unreachable - apciType falls back to the raw hex
// string and an "Illegal acpiType!" error is recorded.
test('IEC104 U-format STARTDT con frame: apciType decodes correctly', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('iec104/u-frame-startdt-con').buffer)
    const layer: CodecDecodeResult = Layer(decoded, 'IEC104_U_Frame')
    assert.strictEqual(layer.errors.length, 0, 'a legal STARTDT con frame must not record errors')
    assert.notStrictEqual((layer.data as any).apciType, '0b000000', 'apciType must not fall back to raw hex')
})

test('IEC104 truncated before APCI: decode survives (falls back to TCP payload)', async (): Promise<void> => {
    await AssertDecodeSurvives(LoadPacket('iec104/i-frame').buffer.subarray(0, 40))
})

// ---------------------------------------------------------------------------
// Header-audit report: 5 suspected bugs, one executable test each.
// ---------------------------------------------------------------------------

// BUG 1 (REAL) - apciType reads the wrong control octet.
// IEC104_I_Frame.ts:59 decode does readBits(5, 1, 7, 1) and :77/:81 encode does
// writeBits(5, 1, 7, 1, ...): byte offset 5 is control-field octet 4 = the HIGH
// 8 bits of the receive sequence number N(R), not the I/S/U format selector.
// The I-format bit is bit0 of control-field octet 1 (byte offset 2), so the read
// should be readBits(2, 1, 7, 1). A perfectly legal I-frame whose N(R) >= 128
// sets the LSB of octet 4 (N(R) high byte), so decode takes the default branch,
// records "Illegal acpiType!" and stores a numeric apciType instead of 'I-Format'.
// Fixture i-frame-nr-200 is a legal I-frame with Tx=0, Rx(N(R))=200 (tshark: "<- I (0,200)").
test('IEC104 I-frame with N(R)=200 must decode as I-Format without error', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await Decode(LoadPacket('iec104/i-frame-nr-200').buffer)
    const layer: CodecDecodeResult = Layer(decoded, 'IEC104_I_Frame')
    const illegal: boolean = layer.errors.some((e): boolean => e.message.includes('Illegal acpiType'))
    assert.strictEqual(illegal, false, 'a legal I-frame with N(R)=200 must not be flagged as an illegal APCI type')
    assert.strictEqual((layer.data as any).apciType, 'I-Format', 'apciType must be I-Format regardless of N(R) value')
})

// BUG 2 (REAL) - sqBit encode writes the SQ bit into the APDU Length octet.
// IEC104_I_Frame.ts:108 decode reads the SQ bit correctly from byte offset 7
// (the VSQ octet) via readBits(7, 1, 0, 1), but :116 encode does
// writeBits(1, 1, 0, 1, bit): byte offset 1 is the APDU Length field. When SQ=1
// the length octet gets OR'd with 0x80 (+128) and the real SQ bit in the VSQ
// octet is never written, so a decode->encode round-trip cannot reproduce a
// legal SQ=1 frame. Correct encode target is byte offset 7: writeBits(7, 1, 0, 1, bit).
// Fixture i-frame-sq1 has VSQ=0x81 (tshark: "SQ: True", NumIx=1).
test('IEC104 SQ=1 frame must round-trip without corrupting the APDU Length octet', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('iec104/i-frame-sq1').buffer)
    const frame: any = Layer(decoded, 'IEC104_I_Frame').data
    assert.strictEqual(frame.sqBit, 1, 'SQ bit must decode as 1')
    assert.strictEqual(frame.apduLength, 14, 'APDU length must stay 14 and not absorb the SQ bit (+128)')
})

// BUG 3 (REAL) - a 3-octet Information Object Address is decoded with readUInt16LE.
// IEC104_I_Frame.ts:3544 reads readBytes(..., 3).readUInt16LE(): it fetches 3
// bytes but decodes only the low 2, dropping octet 3 (bits 16-23). encode
// (:5872 etc.) correctly writes all 3 with writeUIntLE(addr, 0, 3), so any IOA
// > 65535 is truncated on decode and the round-trip is asymmetric. Correct decode
// is readUIntLE(0, 3). Fixture i-frame-ioa-65536 has IOA octets 00 00 01
// (LE = 0x010000 = 65536) (tshark: "IOA=65536").
test('IEC104 3-octet IOA of 65536 must decode fully (all 3 address octets)', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await Decode(LoadPacket('iec104/i-frame-ioa-65536').buffer)
    const frame: any = Layer(decoded, 'IEC104_I_Frame').data
    assert.strictEqual(frame.IOA[0].address, 65536, 'IOA must be 65536, not the low 16 bits (0)')
})

// BUG 4 (REAL) - M_DP_NA_1 (DIQ) quality flags are decoded one bit too high.
// IEC104_I_Frame.ts decode (:3585-3588) reads BL/SB/NT/IV from readBits indices
// 4/3/2/1, but encode (:5896-5899) and SIQ decode (:3554-3557) use indices
// 3/2/1/0. The decode is shifted one bit toward the MSB, so IV is read from the
// NT bit and the true IV bit (index 0) is ignored; a round-trip therefore drifts
// the quality bits. Fixture i-frame-mdp-iv is an M_DP_NA_1 with DIQ=0x80, i.e.
// IV=1 and DPI=BL=SB=NT=0 (tshark: "IV: Invalid", "DPI: 0").
test('IEC104 M_DP_NA_1 DIQ=0x80 must decode as IV=1 with all other flags 0', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await Decode(LoadPacket('iec104/i-frame-mdp-iv').buffer)
    const dp: any = (Layer(decoded, 'IEC104_I_Frame').data as any).IOA[0]
    assert.strictEqual(dp.IV, 1, 'IV (DIQ bit7) must be 1')
    assert.strictEqual(dp.DPI, 0, 'DPI (DIQ bits0-1) must be 0')
    assert.strictEqual(dp.BL, 0, 'BL must be 0')
    assert.strictEqual(dp.SB, 0, 'SB must be 0')
    assert.strictEqual(dp.NT, 0, 'NT must be 0')
})

// BUG 5 (REAL) - the IEC104 heuristic match is too permissive.
// IEC104_I_Frame.ts:7357 match() only checks that the first payload byte is 0x68
// and two control bits; it never verifies the frame rides on TCP port 2404. As a
// registered content-heuristic codec (no MATCH_KEYS), it is offered every TCP
// payload, so any payload starting with 0x68 ('h') and an even control octet is
// misclassified as an IEC104 I-frame. Fixture tcp-0x68-not-iec104 is ordinary TCP
// on port 80 carrying ASCII "http-not-iec104." (tshark dissects it as plain TCP,
// not iec60870_104).
test('IEC104 must not claim a non-2404 TCP payload that merely starts with 0x68', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await Decode(LoadPacket('iec104/tcp-0x68-not-iec104').buffer)
    const ids: string[] = decoded.map((r: CodecDecodeResult): string => r.id)
    assert.ok(ids.includes('tcp'), 'the packet must still decode its TCP layer')
    assert.ok(!ids.includes('IEC104_I_Frame'), 'a port-80 0x68 payload must not be decoded as IEC104')
})

// An unknown/unsupported ASDU type id cannot be structured. The raw-fallback must surface the
// unparsed ASDU bytes as a visible `raw` field (empty IOA + recorded errors) and reproduce the
// original bytes on re-encode. Previously decode pushed a bare hex string into IOA, which then
// failed Ajv validation on encode ("must be object") - i.e. the frame could not be re-encoded.
test('IEC104 unknown ASDU type id: unparsed ASDU surfaced as raw and round-trips', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('iec104/i-frame-unknown-typeid').buffer)
    const frame: any = Layer(decoded, 'IEC104_I_Frame')
    assert.ok(frame.data.raw, 'the un-parseable ASDU bytes must be visible as raw')
    assert.deepStrictEqual(frame.data.IOA, [], 'IOA must be empty (no structured objects) for an unknown type id')
    assert.ok(frame.errors.some((e: any): boolean => e.message === 'Illegal Type Id'), 'the unknown type id must be recorded as an error')
})

// Type 31 (M_DP_TB_1) DIQ quality bits must use the same positions as SIQ/type-3 DIQ
// (BL=bit4, SB=bit5, NT=bit6, IV=bit7). Previously they were read one bit too high AND the
// decoder/encoder disagreed, corrupting SB/NT/IV across a round-trip.
test('IEC104 M_DP_TB_1 (type 31) DIQ=0x80 decodes IV=1, others 0, and round-trips', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('iec104/i-frame-mdp-tb').buffer)
    const dp: any = (Layer(decoded, 'IEC104_I_Frame').data as any).IOA[0]
    assert.strictEqual(dp.IV, 1, 'IV (DIQ bit7) must be 1')
    assert.strictEqual(dp.DPI, 0)
    assert.strictEqual(dp.BL, 0)
    assert.strictEqual(dp.SB, 0)
    assert.strictEqual(dp.NT, 0)
})

// SQ=1 (sequence of information elements): a single base IOA followed by N addressless elements
// whose addresses increment from the base. Previously only the SQ=0 layout (address per element)
// was produced, so SQ=1 frames decoded with wrong addresses and misaligned element data.
test('IEC104 SQ=1 multi-object frame: incrementing addresses + aligned elements + round-trip', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('iec104/i-frame-sq1-multi').buffer)
    const frame: any = Layer(decoded, 'IEC104_I_Frame').data
    assert.strictEqual(frame.sqBit, 1)
    assert.strictEqual(frame.numberOfObject, 3)
    assert.deepStrictEqual(frame.IOA.map((o: any): number => o.address), [1, 2, 3], 'addresses must increment from the base')
    assert.deepStrictEqual(frame.IOA.map((o: any): number => o.SPI), [1, 0, 0])
    assert.deepStrictEqual(frame.IOA.map((o: any): number => o.IV), [0, 0, 1])
})

// The send/receive sequence numbers N(S)/N(R) (15-bit, little-endian, <<1) are exposed for
// analysis. S-frames exist specifically to acknowledge N(R).
test('IEC104 I-frame exposes N(S)/N(R) sequence numbers', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await Decode(LoadPacket('iec104/i-frame-nr-200').buffer)
    const frame: any = Layer(decoded, 'IEC104_I_Frame').data
    assert.strictEqual(frame.rxSequence, 200, 'N(R) must decode to 200')
    assert.strictEqual(frame.txSequence, 0, 'N(S) must decode to 0')
})

test('IEC104 S-frame exposes the acknowledged N(R)', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await Decode(LoadPacket('iec104/s-frame').buffer)
    const frame: any = Layer(decoded, 'IEC104_S_Frame').data
    assert.strictEqual(frame.rxSequence, 13, 'N(R) from control 01001a00 must be 13')
})

// SCO/DCO/RCO command qualifier QU is a 5-bit field (IEC bits 2-6); it was read as a single bit.
test('IEC104 single command (type 45): QU decodes as a 5-bit qualifier and round-trips', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('iec104/i-frame-sco-qu').buffer)
    assert.strictEqual((Layer(decoded, 'IEC104_I_Frame').data as any).IOA[0].QU, 5, 'QU (SCO octet 0x14) must be 5')
})

// BSI (32-bit binary state information) is a little-endian information element.
test('IEC104 bitstring (type 7): BSI decodes little-endian and round-trips', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('iec104/i-frame-bsi').buffer)
    assert.strictEqual((Layer(decoded, 'IEC104_I_Frame').data as any).IOA[0].BSI, 0x04030201, 'BSI octets 01020304 LE = 0x04030201')
})

// Double / regulating-step commands (46/47, and their CP56Time2a forms 59/60) dropped the 5-bit QU
// qualifier on decode, so the decoded item matched no schema variant (and Double Command required
// SCS instead of DCS) — re-encode was rejected and QU was lost.
test('IEC 104 double / regulating-step commands keep their QU qualifier through decode and encode', async (): Promise<void> => {
    for (const [typeId, item] of [[46, {address: 5, DCS: 2, QU: 7, S_OR_E: 1}], [47, {address: 6, RCS: 1, QU: 3, S_OR_E: 0}]] as [number, any][]) {
        const encoded = await codec.encode([{id: 'eth', data: {}}, {id: 'ipv4', data: {}}, {id: 'tcp', data: {dstport: 2404}}, {id: 'IEC104_I_Frame', data: {startByte: 104, messageTypeId: typeId, numberOfObject: 1, causeOfTransmission: 6, asduAddressField: 1, IOA: [item]}}])
        const decoded: CodecDecodeResult[] = await AssertRoundTrip(encoded.packet)
        assert.deepStrictEqual(Layer(decoded, 'IEC104_I_Frame').data.IOA, [item])
    }
})

// APDU Length left out is the octet count after it, computed once the APDU is written: every frame
// format re-encodes to its capture, the SQ=1 multi-object frame included (its objects are then spaced
// by what the first one takes, not by the length).
test('IEC104 computes the APDU length when it is left out, reproducing the captures', async (): Promise<void> => {
    for (const name of ['iec104/i-frame', 'iec104/i-frame-sq1-multi', 'iec104/i-frame-mdp-tb', 'iec104/i-frame-unknown-typeid', 'iec104/s-frame', 'iec104/u-frame']) {
        const layers: CodecEncodeInput[] = await fixtureLayers(name)
        delete layers[3].data.apduLength
        assert.strictEqual((await codec.encode(layers)).packet.toString('hex'), LoadPacket(name).buffer.toString('hex'), name)
    }
})

// SQ=0 with several objects and no APDU length: each object carries its own address, and the frame
// re-opens with the same objects.
test('IEC104 SQ=0 multi-object frame built without an APDU length re-decodes to the same objects', async (): Promise<void> => {
    const IOA: HeaderTreeNode[] = [
        {address: 1, NVA: 100, OV: 0, BL: 0, SB: 0, NT: 0, IV: 0},
        {address: 2, NVA: 200, OV: 1, BL: 0, SB: 0, NT: 0, IV: 0},
        {address: 300, NVA: 0, OV: 0, BL: 0, SB: 0, NT: 0, IV: 1}
    ]
    const {packet}: CodecEncodeResult = await codec.encode([{id: 'eth', data: {}}, {id: 'ipv4', data: {}}, {id: 'tcp', data: {dstport: 2404}}, {id: 'IEC104_I_Frame', data: {
        messageTypeId: 9, numberOfObject: 3, causeOfTransmission: 3, asduAddressField: 1, IOA: IOA
    }}])
    const frame: any = Layer(await AssertRoundTrip(packet), 'IEC104_I_Frame').data
    assert.strictEqual(frame.apduLength, 10 + 3 * 6, 'control field + ASDU header + 3 × (address 3 + NVA 2 + QDS 1)')
    assert.deepStrictEqual(frame.IOA, IOA)
})

// Any given APDU length, 0 included, is written as given.
test('IEC104 writes an explicit APDU length as given, zero included', async (): Promise<void> => {
    for (const name of ['iec104/i-frame', 'iec104/s-frame']) {
        const layers: CodecEncodeInput[] = await fixtureLayers(name)
        layers[3].data.apduLength = 0
        const packet: Buffer = (await codec.encode(layers)).packet
        const apdu: number = LoadPacket(name).buffer.length - (Layer(await Decode(LoadPacket(name).buffer), layers[3].id).data as any).apduLength - 2
        assert.strictEqual(packet[apdu + 1], 0, `${name}: APDU length 0 on the wire`)
    }
})

// An I-frame added with nothing filled in (start byte defaults to 0x68) re-opens as an I-frame with
// APDU length 10 (control field + ASDU header, no objects).
test('IEC104 I-frame built from defaults re-decodes as an I-frame', async (): Promise<void> => {
    const {packet}: CodecEncodeResult = await codec.encode([{id: 'eth', data: {}}, {id: 'ipv4', data: {}}, {id: 'tcp', data: {dstport: 2404}}, {id: 'IEC104_I_Frame', data: {}}])
    const decoded: CodecDecodeResult[] = await codec.decode(packet)
    assert.deepStrictEqual(decoded.map((layer: CodecDecodeResult): string => layer.id), ['eth', 'ipv4', 'tcp', 'IEC104_I_Frame'])
    const frame: any = Layer(decoded, 'IEC104_I_Frame').data
    assert.strictEqual(frame.startByte, 104)
    //A general interrogation (C_IC_NA_1, activation, QOI 20): control field 4 + ASDU header 6 + IOA 3 + QOI 1
    assert.strictEqual(frame.apduLength, 14)
    assert.strictEqual(frame.messageTypeId, 100)
})

// A U-frame or S-frame added with nothing filled in must re-open as that frame. The U-frame defaults to
// STARTDT act (control 07000000), the S-frame to an acknowledgement of N(R) 0 (control 01000000). Only
// controlField carries the default: a lone controlField survives, and a given apciType overrides it.
test('IEC104 U-frame and S-frame built from defaults re-decode as themselves', async (): Promise<void> => {
    const cases: [string, HeaderTreeNode, string, string][] = [
        ['IEC104_U_Frame', {}, '680407000000', 'U-Format Type:Start Data Transfer Activation'],
        ['IEC104_U_Frame', {controlField: '43000000'}, '680443000000', 'U-Format Type:Test Frame Activation'],
        ['IEC104_U_Frame', {apciType: 'U-Format Type:Test Frame Confirmation'}, '680483000000', 'U-Format Type:Test Frame Confirmation'],
        ['IEC104_S_Frame', {}, '680401000000', 'S-Format']
    ]
    for (const [id, data, apdu, apciType] of cases) {
        const {packet}: CodecEncodeResult = await codec.encode([{id: 'eth', data: {}}, {id: 'ipv4', data: {}}, {id: 'tcp', data: {dstport: 2404}}, {id: id, data: data}])
        assert.strictEqual(packet.subarray(54).toString('hex'), apdu, `${id} ${JSON.stringify(data)}`)
        const decoded: CodecDecodeResult[] = await codec.decode(packet)
        assert.deepStrictEqual(decoded.map((layer: CodecDecodeResult): string => layer.id), ['eth', 'ipv4', 'tcp', id])
        assert.strictEqual((Layer(decoded, id).data as any).apciType, apciType)
        assert.deepStrictEqual(Layer(decoded, id).errors, [])
    }
})

async function encodeIFrame(data: HeaderTreeNode): Promise<CodecEncodeResult> {
    return codec.encode([{id: 'eth', data: {}}, {id: 'ipv4', data: {}}, {id: 'tcp', data: {dstport: 2404}}, {id: 'IEC104_I_Frame', data: {
        messageTypeId: 1, causeOfTransmission: 3, asduAddressField: 1, ...data
    }}])
}

function singlePoint(address: number, SPI: number): HeaderTreeNode {
    return {address: address, SPI: SPI, BL: 0, SB: 0, NT: 0, IV: 0}
}

function apduOf(result: CodecEncodeResult): string {
    return result.packet.subarray(54).toString('hex')
}

//The IEC 104 layer's own warnings: some captured fixtures carry a TCP checksum that does not match
//their bytes, which TCP reports on its own layer.
function warnings(result: CodecEncodeResult): string[] {
    return result.errors.filter((error: any): boolean => error.severity !== 'info' && error.id.startsWith('IEC104')).map((error: any): string => `${error.path}: ${error.message}`)
}

// The object count left out is the number of IOA items: one per object for SQ=0, one per element for
// SQ=1 (the single base address is not an item of its own). Whether the APDU length is given or not,
// the objects are spaced the same way.
test('IEC104 computes the number of objects from the IOA items when it is left out', async (): Promise<void> => {
    const sq0: CodecEncodeResult = await encodeIFrame({IOA: [singlePoint(1, 1), singlePoint(2, 1)]})
    assert.strictEqual(apduOf(sq0), '6812000000000102030001000100000102000001', 'VSQ 0x02, two SIQ objects each with an address')
    assert.deepStrictEqual(warnings(sq0), [])
    const sq1: HeaderTreeNode = {sqBit: 1, IOA: [singlePoint(5, 1), singlePoint(6, 0), singlePoint(7, 1)]}
    for (const apduLength of [undefined, 16]) {
        const result: CodecEncodeResult = await encodeIFrame(apduLength === undefined ? sq1 : {...sq1, apduLength: apduLength})
        assert.strictEqual(apduOf(result), '681000000000018303000100050000010001', `VSQ 0x83, base address 5 and three elements (apduLength ${apduLength})`)
        assert.deepStrictEqual(warnings(result), [])
        assert.deepStrictEqual((Layer(await codec.decode(result.packet), 'IEC104_I_Frame').data as any).IOA, sq1.IOA)
    }
})

test('IEC104 recomputes the number of objects of every captured I-frame when it is left out', async (): Promise<void> => {
    for (const name of ['iec104/i-frame', 'iec104/i-frame-sq1', 'iec104/i-frame-sq1-multi', 'iec104/i-frame-mdp-tb', 'iec104/i-frame-bsi', 'iec104/i-frame-sco-qu', 'iec104/i-frame-unknown-typeid']) {
        for (const leaveOut of [['numberOfObject'], ['numberOfObject', 'apduLength']]) {
            const layers: CodecEncodeInput[] = await fixtureLayers(name)
            for (const field of leaveOut) delete layers[3].data[field]
            const result: CodecEncodeResult = await codec.encode(layers)
            assert.strictEqual(result.packet.toString('hex'), LoadPacket(name).buffer.toString('hex'), `${name} without ${leaveOut.join(', ')}`)
            assert.deepStrictEqual(warnings(result), [], name)
        }
    }
})

// A given count is written as given, but it never drops or invents objects: every IOA item is written
// and the mismatch is reported like any given autoCalculated field. A count above the items used to
// index past the end of IOA.
test('IEC104 writes a given number of objects as given and still writes every IOA item', async (): Promise<void> => {
    const IOA: HeaderTreeNode[] = [singlePoint(1, 1), singlePoint(2, 1)]
    for (const [numberOfObject, vsq] of [[0, '00'], [3, '03'], [2, '02']] as [number, string][]) {
        for (const apduLength of [undefined, 18]) {
            const data: HeaderTreeNode = apduLength === undefined ? {numberOfObject: numberOfObject, IOA: IOA} : {numberOfObject: numberOfObject, apduLength: apduLength, IOA: IOA}
            const result: CodecEncodeResult = await encodeIFrame(data)
            assert.strictEqual(apduOf(result), `68120000000001${vsq}030001000100000102000001`, `numberOfObject ${numberOfObject}, apduLength ${apduLength}`)
            //Over TCP a count above the items may be an APDU that goes on in the next segment
            const continued: string = numberOfObject > 2 ? ' (over TCP, the rest may follow in the next segment)' : ''
            assert.deepStrictEqual(warnings(result), numberOfObject === 2 ? [] : [`numberOfObject: Number Of Object ${numberOfObject} differs from 2, the value encode calculates for what is written; written as given${continued}`])
            const warning: CodecErrorInfo | undefined = result.errors.find((error: CodecErrorInfo): boolean => error.path === 'numberOfObject')
            if (numberOfObject !== 2) assert.deepStrictEqual([warning?.code, warning?.given, warning?.calculated, warning?.tcpContinuation], ['GIVEN_DIFFERS', numberOfObject, 2, numberOfObject > 2])
        }
    }
})

// The count is a 7-bit field: more than 127 items are all written, the count is clamped and reported.
test('IEC104 clamps a computed number of objects above 127 and reports it', async (): Promise<void> => {
    const IOA: HeaderTreeNode[] = Array.from({length: 130}, (_: unknown, i: number): HeaderTreeNode => singlePoint(i + 1, 1))
    const result: CodecEncodeResult = await encodeIFrame({IOA: IOA})
    const apdu: Buffer = result.packet.subarray(54)
    assert.strictEqual(apdu[7], 127, 'VSQ: SQ=0, count 127')
    assert.strictEqual(apdu.length, 12 + 130 * 4, 'all 130 objects are written')
    assert.deepStrictEqual(warnings(result), ['numberOfObject: Maximum value is 127', 'apduLength: Maximum value is 255'])
})

// A fuzzed I-frame (from iec104/i-frame-mdp-tb): type id 40 (M_EP_TF_1) with the CP56Time2a day and month
// at 0. Its decoded tree failed encode validation ("IOA[0].SPI must have required property 'SPI'": no IOA
// variant matched) because the type-40 variant required SPE bits (SIE/SIF) decode never fills, and the
// time fields rejected day and month 0. Types 38, 70 and 101 had the same mismatch between the variant's
// field names and the ones decode fills; 39, 103, 107 and 126 only the day/month range.
test('IEC104 decoded I-frame trees pass encode validation', async (): Promise<void> => {
    const frame: string = 'ffffa5ffffff00112265445508004500003f00d64000400626b70a0055010a0000023039096400000001004100015018ffffd57d00006815000000002801030001007200008000000000002500'
    for (const typeId of [40, 38, 39, 70, 101, 103, 107, 126]) {
        const hex: string = frame.replace('6815000000002801', `681500000000${typeId.toString(16).padStart(2, '0')}01`)
        const decoded: CodecDecodeResult[] = await codec.decode(Buffer.from(hex, 'hex'))
        const item: any = (Layer(decoded, 'IEC104_I_Frame').data as any).IOA[0]
        const {packet}: CodecEncodeResult = await codec.encode(decoded.map((layer: CodecDecodeResult): CodecEncodeInput => ({id: layer.id, data: layer.data})))
        assert.deepStrictEqual((Layer(await codec.decode(packet), 'IEC104_I_Frame').data as any).IOA[0], item, `type ${typeId}`)
    }
})

type Leaf = {path: string[], value: unknown}

function leaves(node: any, path: string[] = []): Leaf[] {
    return Object.entries(node).flatMap(([key, value]: [string, unknown]): Leaf[] => value !== null && typeof value === 'object' ? leaves(value, [...path, key]) : [{path: [...path, key], value: value}])
}

function getPath(node: any, path: string[]): unknown {
    return path.reduce((cursor: any, key: string): any => (cursor === undefined || cursor === null ? undefined : cursor[key]), node)
}

// The IOA item decode makes of a zero-filled object of type `typeId`: every field of its element layout.
async function zeroItem(typeId: number): Promise<HeaderTreeNode | undefined> {
    const asdu: Buffer = Buffer.concat([Buffer.from([typeId, 1, 3, 0, 1, 0]), Buffer.alloc(3 + 40)])
    const apdu: Buffer = Buffer.concat([Buffer.from([0x68, 4 + asdu.length, 0, 0, 0, 0]), asdu])
    const {packet}: CodecEncodeResult = await codec.encode([{id: 'eth', data: {}}, {id: 'ipv4', data: {}}, {id: 'tcp', data: {dstport: 2404}}, {id: 'raw', data: {data: apdu.toString('hex')}}])
    const ioa: HeaderTreeNode[] | undefined = (Layer(await codec.decode(packet), 'IEC104_I_Frame').data as any).IOA
    return ioa && ioa.length ? ioa[0] : undefined
}

// Each element field must be written where decode reads it: set one field to 1, and the re-decoded item
// differs from the zero item in that field only. A field written to the wrong octet lands in a
// neighbour, e.g. M_ST_TB_1's minute IV flag in the milliseconds, or F_SC_NB_1's qualifier over NOF.
test('IEC104 every IOA element field is written where decode reads it', async (): Promise<void> => {
    const failures: string[] = []
    let checked: number = 0
    for (let typeId: number = 1; typeId <= 127; typeId++) {
        const zero: HeaderTreeNode | undefined = await zeroItem(typeId)
        if (!zero) continue
        for (const leaf of leaves(zero)) {
            if (typeof leaf.value !== 'number' || leaf.path[0] === 'address') continue
            //F_SG_NA_1's LOS is the length of its Segment: set alone, the object no longer fits (see below).
            if (typeId === 125 && leaf.path[0] === 'LOS') continue
            const item: any = JSON.parse(JSON.stringify(zero))
            leaf.path.slice(0, -1).reduce((cursor: any, key: string): any => cursor[key], item)[leaf.path[leaf.path.length - 1]] = 1
            const result: CodecEncodeResult = await encodeIFrame({messageTypeId: typeId, IOA: [item]})
            const back: any = (Layer(await codec.decode(result.packet), 'IEC104_I_Frame').data as any).IOA[0]
            const changed: string[] = leaves(item).filter((expected: Leaf): boolean => getPath(back, expected.path) !== expected.value)
                .map((expected: Leaf): string => `${expected.path.join('.')}=${JSON.stringify(getPath(back, expected.path))}`)
            if (changed.length) failures.push(`type ${typeId} ${leaf.path.join('.')}=1 re-decodes ${changed.join(', ')}`)
            checked++
        }
    }
    assert.ok(checked > 400, `expected many field checks, ran ${checked}`)
    assert.deepStrictEqual(failures, [])
})

// Element sizes after the 3-octet address, per IEC 60870-5-101 (and Wireshark's asdu_length table) for the
// layouts this codec had wrong: M_EP_TF_1 has a QDP octet after OCI, C_TS_TA_1 a 16-bit TSC, the file
// transfer objects a 1-octet NOS and a 3-octet LOF, and F_SC_NB_1 two CP56Time2a range times.
test('IEC104 element sizes follow IEC 60870-5-101', async (): Promise<void> => {
    //Wireshark's asdu_length for every type this codec lays out (104 C_TS_NA_1 is -101's 2-octet FBP;
    //125 F_SG_NA_1 is 4 plus its segment, empty here).
    const sizes: [number, number][] = [[1, 1], [3, 1], [5, 2], [7, 5], [9, 3], [11, 3], [13, 5], [15, 5], [20, 5], [21, 2],
        [30, 8], [31, 8], [32, 9], [33, 12], [34, 10], [35, 10], [36, 12], [37, 12], [38, 10], [39, 11], [40, 11],
        [45, 1], [46, 1], [47, 1], [48, 3], [49, 3], [50, 5], [51, 4], [58, 8], [59, 8], [60, 8], [61, 10], [62, 10], [63, 12], [64, 11],
        [70, 1], [100, 1], [101, 1], [102, 0], [103, 7], [104, 2], [105, 1], [107, 9], [110, 3], [111, 3], [112, 5], [113, 1],
        [120, 6], [121, 7], [122, 4], [123, 5], [124, 4], [125, 4], [126, 13], [127, 16]]
    for (const [typeId, size] of sizes) {
        const result: CodecEncodeResult = await encodeIFrame({messageTypeId: typeId, IOA: [(await zeroItem(typeId))!]})
        assert.strictEqual(result.packet.length - 54 - 12 - 3, size, `type ${typeId}`)
    }
})

// A real M_ST_TB_1 whose CP56Time2a milliseconds is 36708: encode wrote the minute IV flag into the high
// bit of the milliseconds and lost it from the minutes octet, so the capture re-encoded as 3940 ms.
test('IEC104 M_ST_TB_1 with CP56Time2a milliseconds above 32767 (real capture) round-trips', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('iec104/i-frame-st-tb-cp56').buffer)
    const frames: CodecDecodeResult[] = decoded.filter((layer: CodecDecodeResult): boolean => layer.id === 'IEC104_I_Frame')
    assert.deepStrictEqual(frames.map((frame: CodecDecodeResult): number => (frame.data as any).messageTypeId), [47, 47, 32])
    const item: any = (frames[2].data as any).IOA[0]
    assert.deepStrictEqual([item.Milliseconds, item.Minutes, item.MIN_IV, item.Hours, item.Day, item.DOW, item.Month, item.Year], [36708, 23, 0, 8, 4, 4, 7, 13])
    //The flag the capture has clear, set: it lands in the minutes octet only (17 -> 97).
    const result: CodecEncodeResult = await encodeIFrame({messageTypeId: 32, IOA: [{...item, MIN_IV: 1}]})
    assert.strictEqual(apduOf(result).slice(-18), '7f00648f970884070d')
})

// F_SC_NB_1 (QueryLog, request archive file) is NOF + range start + range stop, each a CP56Time2a. It was
// modelled as NOF + SCQ, and encode wrote SCQ over the low octet of NOF.
test('IEC104 F_SC_NB_1 carries NOF and the two CP56Time2a range times', async (): Promise<void> => {
    const start: HeaderTreeNode = {Milliseconds: 36708, Minutes: 23, GEN: 0, MIN_IV: 0, Hours: 8, SU: 0, Day: 4, DOW: 4, Month: 7, Year: 13}
    const stop: HeaderTreeNode = {Milliseconds: 0, Minutes: 24, GEN: 0, MIN_IV: 1, Hours: 9, SU: 1, Day: 5, DOW: 5, Month: 7, Year: 13}
    const item: HeaderTreeNode = {address: 1, NOF: 0x0201, RangeStartTime: start, RangeStopTime: stop}
    const result: CodecEncodeResult = await encodeIFrame({messageTypeId: 127, causeOfTransmission: 6, IOA: [item]})
    assert.strictEqual(apduOf(result), '681d000000007f01060001000100000102' + '648f170884070d' + '00009889a5070d')
    assert.deepStrictEqual(warnings(result), [])
    const layer: CodecDecodeResult = Layer(await AssertRoundTrip(result.packet), 'IEC104_I_Frame')
    assert.deepStrictEqual((layer.data as any).IOA, [item])
    assert.deepStrictEqual(layer.errors, [])
})

// Two objects of `typeId`, each the zero item with `fields` laid over it, as an Ethernet frame.
async function twoObjects(typeId: number, fields: HeaderTreeNode): Promise<Buffer> {
    const zero: HeaderTreeNode = (await zeroItem(typeId))!
    const items: HeaderTreeNode[] = [1, 2].map((address: number): HeaderTreeNode => ({...zero, ...fields, address: address}))
    return (await codec.encode([{id: 'eth', data: {}}, {id: 'ipv4', data: {sip: '10.0.0.1', dip: '10.0.0.2'}}, {id: 'tcp', data: {srcport: 40000 + typeId, dstport: 2404}}, {
        id: 'IEC104_I_Frame', data: {messageTypeId: typeId, causeOfTransmission: 3, asduAddressField: 1, IOA: items}
    }])).packet
}

// tshark dissects the CP56Time2a of these types: what encode writes must read back there as given, with the
// milliseconds' high bit and every flag set, in both objects (a wrong element size misplaces the second),
// and C_TS_TA_1's 16-bit TSC with both octets set. The types tshark keeps as raw data (38-40, 120-127) must
// still dissect without malformed packets.
test('IEC104 CP56Time2a fields encode where tshark reads them', {skip: !tsharkAvailable() && 'tshark not available'}, async (): Promise<void> => {
    const time: {[field: string]: number} = {Milliseconds: 36708, Minutes: 23, GEN: 1, MIN_IV: 1, Hours: 8, SU: 1, Day: 4, DOW: 4, Month: 7, Year: 13}
    const dissected: number[] = [30, 31, 32, 33, 34, 35, 36, 37, 58, 59, 60, 61, 62, 63, 64, 103, 107]
    const rawData: number[] = [38, 39, 40, 120, 121, 122, 123, 124, 125, 126, 127]
    const packets: Buffer[] = []
    for (const typeId of [...dissected, ...rawData]) packets.push(await twoObjects(typeId, typeId === 107 ? {...time, TSC: 0x0102} : time))
    const names: string[] = ['ms', 'min', 'gen', 'iv', 'hour', 'su', 'day', 'dow', 'month', 'year']
    const rows: {[field: string]: string[]}[] = tsharkFields(packets, ['iec60870_asdu.typeid', '_ws.malformed', 'iec60870_asdu.tsc', ...names.map((name: string): string => `iec60870_asdu.cp56time.${name}`)])
    assert.deepStrictEqual(rows[dissected.indexOf(107)]['iec60870_asdu.tsc'], ['258', '258'], 'C_TS_TA_1 TSC 0x0102, little-endian')
    //tshark prints a flag as True/False (older releases 1/0).
    const number: (value: string) => number = (value: string): number => value === 'True' ? 1 : value === 'False' ? 0 : Number(value)
    const expected: number[] = [time.Milliseconds, time.Minutes, time.GEN, time.MIN_IV, time.Hours, time.SU, time.Day, time.DOW, time.Month, time.Year]
    rows.forEach((row: {[field: string]: string[]}, i: number): void => {
        const typeId: number = [...dissected, ...rawData][i]
        assert.deepStrictEqual(row['iec60870_asdu.typeid'], [String(typeId)], `type ${typeId}`)
        assert.deepStrictEqual(row['_ws.malformed'], [], `type ${typeId} malformed`)
        if (!dissected.includes(typeId)) return
        names.forEach((name: string, k: number): void => {
            assert.deepStrictEqual(row[`iec60870_asdu.cp56time.${name}`].map(number), [expected[k], expected[k]], `type ${typeId} cp56time.${name}`)
        })
    })
})

// An unknown type id has no element layout, so IOA items cannot be written. Its decoded tree carries the
// unparsed ASDU (raw) and no items. Items added to it are not written, raw still is; without raw nothing
// after the ASDU header is. Either way an error says so (it used to be "hex.padStart is not a function").
test('IEC104 unknown type id with IOA items reports the items instead of failing', async (): Promise<void> => {
    const name: string = 'iec104/i-frame-unknown-typeid'
    const layers: CodecEncodeInput[] = await fixtureLayers(name)
    const plain: CodecEncodeResult = await codec.encode(JSON.parse(JSON.stringify(layers)))
    assert.strictEqual(plain.packet.toString('hex'), LoadPacket(name).buffer.toString('hex'))
    assert.deepStrictEqual(warnings(plain), [])
    const withItems: CodecEncodeInput[] = JSON.parse(JSON.stringify(layers))
    withItems[3].data.IOA = [singlePoint(1, 1)]
    delete withItems[3].data.numberOfObject
    const raw: CodecEncodeResult = await codec.encode(withItems)
    assert.strictEqual(raw.packet.toString('hex'), LoadPacket(name).buffer.toString('hex'), 'the unparsed ASDU is written as before')
    assert.deepStrictEqual(warnings(raw), ['IOA: Type id 200 has no element layout: the IOA items are not written, the unparsed ASDU (raw) is'])
    const bare: CodecEncodeResult = await encodeIFrame({messageTypeId: 200, IOA: [singlePoint(1, 1)]})
    assert.strictEqual(apduOf(bare), '680a00000000c80103000100')
    assert.deepStrictEqual(warnings(bare), ['IOA: Type id 200 has no element layout: the IOA items are not written'])
    assert.ok(bare.errors.every((error: any): boolean => !error.message.startsWith('Encode error')))
})

// C_RD_NA_1 (read command): the information object is its address alone, no information element
// (IEC 60870-5-101 7.3.4.1; Wireshark's asdu_length is 0). Decode used to read a READ octet after each
// address — past the end of a one-object frame, the next address's first octet otherwise — and encode
// wrote one, so a read command grew by an octet per object.
test('a C_RD_NA_1 read command carries no element after the address', async (): Promise<void> => {
    const result: CodecEncodeResult = await encodeIFrame({messageTypeId: 102, causeOfTransmission: 6, IOA: [(await zeroItem(102))!]})
    assert.strictEqual(apduOf(result), '680d00000000660106000100000000')
    assert.deepStrictEqual(await zeroItem(102), {address: 0})
})

test('C_RD_NA_1 frames with one and two objects decode to their addresses and re-encode byte-exact', async (): Promise<void> => {
    const head: Buffer = (await codec.encode([{id: 'eth', data: {}}, {id: 'ipv4', data: {}}, {id: 'tcp', data: {srcport: 40000, dstport: 2404}}])).packet
    for (const [apdu, addresses] of [['680d00000000660105000100010000', [1]], ['681000000000660205000100010000020000', [1, 2]]] as [string, number[]][]) {
        const frame: Buffer = Buffer.concat([head, Buffer.from(apdu, 'hex')])
        frame.writeUInt16BE(frame.length - 14, 16)
        const decoded: CodecDecodeResult[] = await codec.decode(frame)
        const iFrame: any = Layer(decoded, 'IEC104_I_Frame')
        assert.deepStrictEqual(iFrame.data.IOA, addresses.map((address: number): any => ({address: address})))
        assert.deepStrictEqual(iFrame.errors, [])
        //Lengths left out: the APDU is recomputed from three octets per object.
        const reencoded: CodecEncodeResult = await codec.encode(decoded.map((layer: CodecDecodeResult): any => {
            const data: any = structuredClone(layer.data)
            if (layer.id === 'IEC104_I_Frame') delete data.apduLength
            if (layer.id === 'ipv4') { delete data.length; delete data.checksum }
            if (layer.id === 'tcp') delete data.checksum
            return {id: layer.id, data: data}
        }))
        assert.strictEqual(apduOf(reencoded), apdu)
    }
})

test('a C_RD_NA_1 item is its address alone; a READ given is not written, with a warning', async (): Promise<void> => {
    const bare: CodecEncodeResult = await encodeIFrame({messageTypeId: 102, causeOfTransmission: 5, IOA: [{address: 1}]})
    assert.strictEqual(apduOf(bare), '680d00000000660105000100010000')
    assert.deepStrictEqual(warnings(bare), [])
    const withRead: CodecEncodeResult = await encodeIFrame({messageTypeId: 102, causeOfTransmission: 5, IOA: [{address: 1, READ: 0}, {address: 2}]})
    assert.strictEqual(apduOf(withRead), '681000000000660205000100010000020000')
    assert.deepStrictEqual(warnings(withRead), ['IOA[0].READ: A read command (C_RD_NA_1) carries no information element after the address: READ is not written'])
})

// An APDU length that does not match NumIx objects of the type (a malformed frame): objects are read one
// after another at the type's element size from the start of the object area, as tshark reads them; the
// octets after the last whole object are kept as `trailing`, reported with both lengths, so the frame
// re-encodes as captured. Before, the object area was split evenly by NumIx, so addresses and values were
// misread and the octets between objects were lost on re-encode.
async function DecodeAPDU(apdu: string): Promise<{decoded: CodecDecodeResult[], iFrame: any, reencoded: string}> {
    const head: Buffer = (await codec.encode([{id: 'eth', data: {}}, {id: 'ipv4', data: {}}, {id: 'tcp', data: {srcport: 40000, dstport: 2404}}])).packet
    const frame: Buffer = Buffer.concat([head, Buffer.from(apdu, 'hex')])
    frame.writeUInt16BE(frame.length - 14, 16)
    const decoded: CodecDecodeResult[] = await codec.decode(frame)
    const result: CodecEncodeResult = await codec.encode(decoded.map((layer: CodecDecodeResult): CodecEncodeInput => {
        const data: any = structuredClone(layer.data)
        if (layer.id === 'IEC104_I_Frame') delete data.apduLength
        if (layer.id === 'ipv4') { delete data.length; delete data.checksum }
        if (layer.id === 'tcp') delete data.checksum
        return {id: layer.id, data: data}
    }))
    return {decoded: decoded, iFrame: Layer(decoded, 'IEC104_I_Frame'), reencoded: apduOf(result)}
}

test('IEC104 objects are read at the element size, and octets past them are kept as trailing and reported', async (): Promise<void> => {
    const cases: [string, any[], string, RegExp][] = [
        //C_IC_NA_1, 2 objects, 2 octets too many: tshark reads IOA 1 / QOI 20, IOA 2 / QOI 20
        ['681400000000640205000100010000140200001400aa', [{address: 1, QOI: 20}, {address: 2, QOI: 20}], '00aa', /Invalid APDU length: APDU length 20, but 2 information object\(s\) of type 100 take APDU length 18/],
        //C_RD_NA_1, 2 objects, 2 octets too many
        ['681200000000660205000100010000020000aabb', [{address: 1}, {address: 2}], 'aabb', /APDU length 18, but 2 .* take APDU length 16/],
        //M_SP_NA_1, an extra octet after each object: tshark reads IOA 1 / SIQ a1, IOA 513 / SIQ 00
        ['681400000000010205000100010000a101020000bb01', [{address: 1, SPI: 1, BL: 0, SB: 1, NT: 0, IV: 1}, {address: 513, SPI: 0, BL: 0, SB: 0, NT: 0, IV: 0}], 'bb01', /take APDU length 18/],
        //M_SP_NA_1 SQ=1, 3 elements, 2 octets too many: tshark reads SIQ 01, 00, 01
        ['6812000000000183050001000a0000010001aabb', [{address: 10, SPI: 1, BL: 0, SB: 0, NT: 0, IV: 0}, {address: 11, SPI: 0, BL: 0, SB: 0, NT: 0, IV: 0}, {address: 12, SPI: 1, BL: 0, SB: 0, NT: 0, IV: 0}], 'aabb', /3 information object\(s\) of type 1 take APDU length 16/],
        //C_IC_NA_1, 2 objects, 2 octets short: tshark Short Asdu
        ['681000000000640205000100010000140200', [{address: 1, QOI: 20}], '0200', /Short ASDU: APDU length 16, but 2 information object\(s\) of type 100 need APDU length 18: 1 decoded/],
        //C_IC_NA_1, 2 objects, only 1 present
        ['680e00000000640205000100010000 14'.replace(' ', ''), [{address: 1, QOI: 20}], '', /Short ASDU: APDU length 14, but 2 .* need APDU length 18: 1 decoded$/],
        //A read command written by 2.3.0 and earlier, 4 octets per object: the second address reads as 682
        ['681200000000660205000100010000aa020000bb', [{address: 1}, {address: 682}], '00bb', /take APDU length 16/]
    ]
    for (const [apdu, ioa, trailing, message] of cases) {
        const {iFrame, reencoded}: {iFrame: any, reencoded: string} = await DecodeAPDU(apdu)
        assert.deepStrictEqual(iFrame.data.IOA, ioa, apdu)
        assert.strictEqual(iFrame.data.trailing, trailing || undefined, apdu)
        assert.strictEqual(iFrame.errors.length, 1, `${apdu}: ${JSON.stringify(iFrame.errors)}`)
        assert.match(iFrame.errors[0].message, message)
        assert.deepStrictEqual([iFrame.errors[0].path, iFrame.errors[0].severity], ['trailing', 'error'])
        assert.strictEqual(reencoded, apdu, 'byte-exact with the APDU length left out')
    }
})

test('IEC104 two objects of every type are laid out back to back and decode as written', async (): Promise<void> => {
    const failures: string[] = []
    for (let typeId: number = 1; typeId <= 127; typeId++) {
        const zero: any = await zeroItem(typeId)
        if (!zero) continue
        const items: any[] = [{...zero, address: 1}, {...zero, address: 2}]
        const result: CodecEncodeResult = await encodeIFrame({messageTypeId: typeId, IOA: items})
        const iFrame: any = Layer(await codec.decode(result.packet), 'IEC104_I_Frame')
        if (JSON.stringify(iFrame.data.IOA) !== JSON.stringify(items) || iFrame.errors.length || iFrame.data.trailing !== undefined) {
            failures.push(`type ${typeId}: ${JSON.stringify(iFrame.data.IOA)} ${JSON.stringify(iFrame.errors)}`)
        }
    }
    assert.deepStrictEqual(failures, [])
})

test('IEC104 F_SG_NA_1 objects are sized by their LOS', async (): Promise<void> => {
    const segment = (address: number, data: string): any => ({address: address, NOF: 1, NOS: 1, LOS: data.length / 2, Segment: data})
    const items: any[] = [segment(1, 'aabbcc'), segment(2, 'dd')]
    const result: CodecEncodeResult = await encodeIFrame({messageTypeId: 125, IOA: items})
    assert.strictEqual(result.packet.length - 54, 12 + (3 + 4 + 3) + (3 + 4 + 1))
    const iFrame: any = Layer(await codec.decode(result.packet), 'IEC104_I_Frame')
    assert.deepStrictEqual([iFrame.data.IOA, iFrame.errors], [items, []])
    //A LOS longer than the segment that follows: that object does not fit, so it is kept as trailing.
    //IOA 1, NOF 1, NOS 1, LOS 5, but only 2 segment octets
    const {iFrame: short, reencoded}: {iFrame: any, reencoded: string} = await DecodeAPDU('681300000000' + '7d0105000100' + '01000001000105aabb')
    assert.deepStrictEqual(short.data.IOA, [])
    assert.strictEqual(short.data.trailing, '01000001000105aabb')
    assert.match(short.errors[0].message, /^Short ASDU: APDU length 19, but 1 information object\(s\) of type 125 need more: 0 decoded/)
    assert.strictEqual(reencoded, '681300000000' + '7d0105000100' + '01000001000105aabb')
})

test('IEC104 trailing octets given on encode follow the objects and count in a left-out APDU length', async (): Promise<void> => {
    const result: CodecEncodeResult = await encodeIFrame({messageTypeId: 100, causeOfTransmission: 6, IOA: [{address: 1, QOI: 20}], trailing: 'ffee'})
    assert.strictEqual(apduOf(result), '681000000000640106000100010000 14ffee'.replace(' ', ''))
})

// VTI is a 7-bit two's complement value, −64 to 63 (IEC 60870-5-101 7.2.6.5), as the schema says and
// Wireshark shows: 0x7f is −1. Decode used to read it unsigned (0x7f as 127, outside its own schema).
test('IEC 104 VTI decodes signed and re-encodes as captured', async (): Promise<void> => {
    const {buffer}: {buffer: Buffer} = LoadPacket('iec104/i-frame-st-tb-cp56')
    const decoded: CodecDecodeResult[] = await codec.decode(buffer)
    const step: CodecDecodeResult = decoded.find((layer: CodecDecodeResult): boolean => layer.id === 'IEC104_I_Frame' && layer.data.messageTypeId === 32)!
    assert.strictEqual(step.data.IOA[0].VTI, -1)
    assert.strictEqual((await codec.encode(decoded)).packet.toString('hex'), buffer.toString('hex'))
    const tcp: CodecEncodeInput[] = [{id: 'eth', data: {}}, {id: 'ipv4', data: {protocol: 6}}, {id: 'tcp', data: {dstport: 2404}}]
    for (const [value, octet] of [[-64, '40'], [-1, '7f'], [0, '00'], [63, '3f']] as [number, string][]) {
        const {packet}: {packet: Buffer} = await codec.encode([...tcp, {id: 'IEC104_I_Frame', data: {messageTypeId: 5, causeOfTransmission: 3, asduAddressField: 1, IOA: [{address: 1, VTI: value, T: 0, OV: 0, BL: 0, SB: 0, NT: 0, IV: 0}]}}])
        assert.strictEqual(packet.subarray(packet.length - 2, packet.length - 1).toString('hex'), octet, `VTI ${value}`)
        const again: CodecDecodeResult = (await codec.decode(packet)).find((layer: CodecDecodeResult): boolean => layer.id === 'IEC104_I_Frame')!
        assert.strictEqual(again.data.IOA[0].VTI, value)
    }
})

// The reserved bits (RES of SIQ, DIQ, QDS, SEP, SCO, SPE, OCI and QDP; RES2–RES4 of CP56Time2a) are kept as
// hidden fields of the object when they are not 0, and written back, so a frame that sets one re-encodes as
// captured. Decode used to drop them and encode wrote 0. Left out, they are 0, so normal traffic decodes as
// before.
test('IEC 104 reserved bits survive decode → encode, as hidden fields present only when set', async (): Promise<void> => {
    const tcp: CodecEncodeInput[] = [{id: 'eth', data: {}}, {id: 'ipv4', data: {protocol: 6}}, {id: 'tcp', data: {dstport: 2404}}]
    const time: any = {Milliseconds: 0, Minutes: 0, GEN: 0, MIN_IV: 0, Hours: 0, SU: 0, Day: 1, DOW: 0, Month: 1, Year: 0}
    const {packet}: CodecEncodeResult = await codec.encode([...tcp, {id: 'IEC104_I_Frame', data: {messageTypeId: 30, causeOfTransmission: 3, asduAddressField: 1, IOA: [{address: 1, SPI: 1, BL: 0, SB: 0, NT: 0, IV: 0, ...time}]}}])
    const plain: CodecDecodeResult = (await codec.decode(packet)).find((layer: CodecDecodeResult): boolean => layer.id === 'IEC104_I_Frame')!
    assert.deepStrictEqual(Object.keys(plain.data.IOA[0]).filter((key: string): boolean => key.startsWith('RES')), [], 'no field while the bits are 0')
    //SIQ RES (bits 2-4), RES2 (hours bits 6-7), RES3 (month bits 5-8), RES4 (year bit 8)
    const captured: Buffer = Buffer.from(packet)
    const element: number = captured.length - 8
    captured[element] |= 0x0e
    captured[element + 4] |= 0x60
    captured[element + 6] |= 0xf0
    captured[element + 7] |= 0x80
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(captured)
    const object: any = Layer(decoded, 'IEC104_I_Frame').data.IOA[0]
    assert.deepStrictEqual([object.RES, object.RES2, object.RES3, object.RES4, object.SPI, object.Hours, object.Month, object.Year], [7, 3, 15, 1, 1, 0, 1, 0])
    const schema: any = codec.CODEC_SCHEMAS.find((codecSchema: {id: string}): boolean => codecSchema.id === 'IEC104_I_Frame')!.schema
    const variant: any = schema.properties.IOA.items.anyOf[10]
    assert.deepStrictEqual([variant.properties.RES, variant.required.includes('RES')], [{type: 'integer', label: 'Reserved (RES)', minimum: 0, maximum: 7, hidden: true}, false])
})

// Every bit of every type's information element comes back: one bit set at a time in a one-object frame of
// each of the 55 types, decoded and re-encoded.
test('every bit of every IEC 104 information element survives decode → encode', async (): Promise<void> => {
    const schema: any = codec.CODEC_SCHEMAS.find((codecSchema: {id: string}): boolean => codecSchema.id === 'IEC104_I_Frame')!.schema
    const variants: any[] = schema.properties.IOA.items.anyOf
    const minimal: (node: any) => any = (node: any): any => {
        if (node.type === 'object') return Object.fromEntries(Object.entries(node.properties).filter(([, child]: [string, any]): boolean => !child.hidden).map(([key, child]: [string, any]): [string, any] => [key, minimal(child)]))
        return node.type === 'string' ? '00' : (node.minimum ?? 0)
    }
    const tcp: CodecEncodeInput[] = [{id: 'eth', data: {}}, {id: 'ipv4', data: {sip: '10.0.0.1', dip: '10.0.0.2', protocol: 6}}, {id: 'tcp', data: {srcport: 2404, dstport: 40000}}]
    const lost: string[] = []
    let bits: number = 0
    for (const condition of schema.allOf as any[]) {
        const typeId: number = condition.if.properties.messageTypeId.const
        const object: any = minimal(variants[Number(condition.then.properties.IOA.items.$ref.split('/').pop())])
        if (object.Segment !== undefined) object.LOS = object.Segment.length / 2
        const {packet}: CodecEncodeResult = await codec.encode([...tcp, {id: 'IEC104_I_Frame', data: {messageTypeId: typeId, causeOfTransmission: 3, asduAddressField: 1, IOA: [object]}}])
        for (let octet: number = 54 + 12 + 3; octet < packet.length; octet++) {
            for (let bit: number = 0; bit < 8; bit++) {
                const captured: Buffer = Buffer.from(packet)
                captured[octet] |= 1 << bit
                if (captured[octet] === packet[octet]) continue
                bits++
                const decoded: CodecDecodeResult[] = await codec.decode(captured)
                const again: CodecEncodeResult = await codec.encode(decoded.map((layer: CodecDecodeResult): CodecEncodeInput => ({id: layer.id, data: layer.data})))
                if (!Buffer.from(again.packet).equals(captured)) lost.push(`type ${typeId} element octet ${octet - 69} bit ${bit}`)
            }
        }
    }
    assert.ok(bits > 2000, `only ${bits} bits tried`)
    assert.deepStrictEqual(lost, [])
})

// Each object keeps its own reserved bits, in an SQ=1 frame (addressless elements) and in a frame of
// several time-tagged objects.
test('IEC 104 reserved bits stay with their own object in SQ=1 and multi-object frames', async (): Promise<void> => {
    const sequence: Buffer = Buffer.from(LoadPacket('iec104/i-frame-sq1-multi').buffer)
    sequence[sequence.length - 2] |= 0x02
    sequence[sequence.length - 1] |= 0x0c
    const objects: any[] = (Layer(await AssertRoundTrip(sequence), 'IEC104_I_Frame').data as any).IOA
    assert.deepStrictEqual(objects.map((object: any): number | undefined => object.RES), [undefined, 1, 6])
    const time: any = {Milliseconds: 0, Minutes: 0, GEN: 0, MIN_IV: 0, Hours: 0, SU: 0, Day: 1, DOW: 0, Month: 1, Year: 0}
    const tcp: CodecEncodeInput[] = [{id: 'eth', data: {}}, {id: 'ipv4', data: {sip: '10.0.0.1', dip: '10.0.0.2', protocol: 6}}, {id: 'tcp', data: {srcport: 2404, dstport: 40000}}]
    const {packet}: CodecEncodeResult = await codec.encode([...tcp, {id: 'IEC104_I_Frame', data: {messageTypeId: 30, causeOfTransmission: 3, asduAddressField: 1, IOA: [1, 2, 3].map((address: number): any => ({address: address, SPI: 1, BL: 0, SB: 0, NT: 0, IV: 0, ...time}))}}])
    const captured: Buffer = Buffer.from(packet)
    const element: (index: number) => number = (index: number): number => 54 + 12 + index * 11 + 3
    captured[element(1)] |= 0x08
    captured[element(1) + 6] |= 0x30
    captured[element(2) + 4] |= 0x20
    captured[element(2) + 7] |= 0x80
    const timed: any[] = (Layer(await AssertRoundTrip(captured), 'IEC104_I_Frame').data as any).IOA
    assert.deepStrictEqual(timed.map((object: any): number[] => [object.RES, object.RES2, object.RES3, object.RES4].map((value: number | undefined): number => value ?? 0)), [[0, 0, 0, 0], [4, 0, 3, 0], [0, 1, 0, 1]])
})
