import {test} from 'node:test'
import assert from 'node:assert'
import {LoadPacket} from '../../lib/Fixtures'
import {AssertRoundTrip, AssertDecodeSurvives, AssertLayers, Layer, codec} from '../../lib/RoundTrip'
import {CodecDecodeResult} from '../../../src/types/CodecDecodeResult'
import {CodecEncodeResult} from '../../../src/types/CodecEncodeResult'
import {CodecErrorInfo} from '../../../src/types/CodecErrorInfo'
import {tsharkAvailable, tsharkFields} from '../../lib/Tshark'

test('GOOSE baseline: PDU field decode + byte-perfect round-trip', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('goose/baseline').buffer)
    AssertLayers(decoded, ['eth', 'goose'])
    const goose: any = Layer(decoded, 'goose').data
    assert.strictEqual(goose.appid, 1)
    assert.strictEqual(goose.length, 145)
    assert.strictEqual(goose.reserved1.simulated, false)
    assert.strictEqual(goose.goosePdu.gocbRef, 'GEDeviceF650/LLN0$GO$gcb01')
    assert.strictEqual(goose.goosePdu.goID, 'F650_GOOSE1')
    assert.strictEqual(goose.goosePdu.datSet, 'GEDeviceF650/LLN0$GOOSE1')
    assert.strictEqual(goose.goosePdu.timeAllowedtoLive, 40000)
    assert.strictEqual(goose.goosePdu.t, '4066394167022397450', '8-byte timestamp keeps BigInt-string precision')
    assert.strictEqual(goose.goosePdu.stNum, 1)
    assert.strictEqual(goose.goosePdu.sqNum, 10)
    assert.strictEqual(goose.goosePdu.confRev, 1)
    assert.strictEqual(goose.goosePdu.numDatSetEntries, 8)
    assert.ok(Array.isArray(goose.goosePdu.allData) && goose.goosePdu.allData.length > 0)
    assert.deepStrictEqual(goose.goosePdu.allData[0], {dataType: 'Boolean', value: false})
})

test('GOOSE additional real frames: byte-perfect round-trip', async (): Promise<void> => {
    await AssertRoundTrip(LoadPacket('goose/baseline-2').buffer)
    await AssertRoundTrip(LoadPacket('goose/baseline-3').buffer)
})

test('VLAN-tagged GOOSE with Structure entries: layers + round-trip', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('goose/vlan-structure').buffer)
    AssertLayers(decoded, ['eth', 'vlan', 'goose'])
})

test('GOOSE truncated PDU: decode survives and accumulates field errors', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertDecodeSurvives(LoadPacket('goose/baseline').buffer.subarray(0, 30))
    const goose: CodecDecodeResult = Layer(decoded, 'goose')
    assert.ok(goose.errors.length > 0, 'truncated PDU must be reported via error accumulation')
})

// KNOWN BUG: reserved2 encode uses byte offset 4 (reserved1's offset) instead of 6,
// so encoding overwrites the whole reserved1 word - including the Simulated flag.
test('GOOSE edit workflow: set simulated=true must survive encode', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await codec.decode(LoadPacket('goose/baseline').buffer)
    const goose: any = Layer(decoded, 'goose').data
    goose.reserved1.simulated = true
    const encoded = await codec.encode(decoded)
    const redecoded: CodecDecodeResult[] = await codec.decode(encoded.packet)
    assert.strictEqual((Layer(redecoded, 'goose').data as any).reserved1.simulated, true)
})

// BUG 1 (REAL): VISIBLE-STRING encode at Goose.ts:995 uses
//   Buffer.from(asciiText,'ascii').toString('hex').padStart(35*2)
// padStart's default fill char is a SPACE. For any string shorter than 35 chars the
// hex is left-padded with spaces, and Buffer.from(<space-prefixed>,'hex') stops at the
// first invalid nibble -> empty buffer. The emitted TLV value is therefore empty.
// Correct behaviour: a short VISIBLE-STRING data item must survive a decode round-trip.
test('BUG1 GOOSE VISIBLE-STRING data item shorter than 35 chars must survive encode', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await codec.decode(LoadPacket('goose/baseline').buffer)
    const goose: any = Layer(decoded, 'goose').data
    delete goose.length
    goose.goosePdu.numDatSetEntries = 1
    goose.goosePdu.allData = [{dataType: 'VISIBLE-STRING', value: 'AnIn1'}]
    const encoded = await codec.encode(decoded)
    const redecoded: CodecDecodeResult[] = await codec.decode(encoded.packet)
    const items: any[] = (Layer(redecoded, 'goose').data as any).goosePdu.allData
    assert.deepStrictEqual(items[0], {dataType: 'VISIBLE-STRING', value: 'AnIn1'})
})

// BUG 2 (REAL): allData TimeStamp loses precision and can emit odd-length bytes.
//   decode Goose.ts:889  parseInt(hex,16).toString()  -> Number, loses >2^53 precision
//   encode Goose.ts:1002 Buffer.from(timestamp.toString(16),'hex') -> no pad to 8 bytes,
//                         odd-length hex is truncated (e.g. value 5 -> '5' -> empty buffer)
// Contrast with the top-level goosePdu.t field (Goose.ts:344/350) which correctly uses
// BigInt + padStart(16,'0'). A full 8-byte TimeStamp must round-trip exactly as a string.
test('BUG2 GOOSE allData TimeStamp must keep 8-byte precision through round-trip', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await codec.decode(LoadPacket('goose/baseline').buffer)
    const goose: any = Layer(decoded, 'goose').data
    delete goose.length
    goose.goosePdu.numDatSetEntries = 1
    // Same magnitude as the baseline top-level timestamp; well beyond Number.MAX_SAFE_INTEGER.
    goose.goosePdu.allData = [{dataType: 'TimeStamp', value: '4066394167022397450'}]
    const encoded = await codec.encode(decoded)
    const redecoded: CodecDecodeResult[] = await codec.decode(encoded.packet)
    const items: any[] = (Layer(redecoded, 'goose').data as any).goosePdu.allData
    assert.deepStrictEqual(items[0], {dataType: 'TimeStamp', value: '4066394167022397450'})
})

// BUG 3 (REAL): OCTET-STRING length check mixes units at Goose.ts:985.
//   if (hexText.length > 20)  -> hexText is a HEX string, so length is in hex chars.
// A legal 11..20 byte OCTET-STRING (22..40 hex chars) is wrongly flagged "OCTET-STRING
// too long" even though subarray(0,20) then keeps all bytes (the threshold should be
// the byte length, i.e. Buffer.from(hexText,'hex').length > 20). Here a 12-byte value
// must NOT produce a "too long" error.
test('BUG3 GOOSE 12-byte OCTET-STRING must not be flagged too long', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await codec.decode(LoadPacket('goose/baseline').buffer)
    const goose: any = Layer(decoded, 'goose').data
    delete goose.length
    goose.goosePdu.numDatSetEntries = 1
    goose.goosePdu.allData = [{dataType: 'OCTET-STRING', value: '0102030405060708090a0b0c'}] // 12 bytes
    const encoded = await codec.encode(decoded)
    const tooLong = encoded.errors.filter((e): boolean => e.message.includes('OCTET-STRING too long'))
    assert.strictEqual(tooLong.length, 0, '12-byte OCTET-STRING is within the 20-byte limit and must not be flagged too long')
    // The bytes themselves are preserved (subarray(0,20) keeps 12 bytes) - sanity check.
    const redecoded: CodecDecodeResult[] = await codec.decode(encoded.packet)
    const items: any[] = (Layer(redecoded, 'goose').data as any).goosePdu.allData
    assert.strictEqual(items[0].value, '0102030405060708090a0b0c')
})

// BUG 4 (REAL): reserved1.reserved encode uses bitLength 16 where it should be 15
// (Goose.ts:195, writeBits(4,2,1,16,value)). The reserved1 word is 16 bits: bit0 =
// Simulated, bits 1..15 = reserved (15 bits). writeBits pads the value to 16 bits and
// writes its HIGH 15 bits into positions 1..15, i.e. it drops the LSB (value >> 1):
// 0x7FFF is written as 0x3FFF, and 0x0001 is written as 0x0000 (verified in isolation).
// NOTE: the symptom is additionally masked by the already-known reserved2-offset bug -
// reserved2 encode also writes byte offset 4 (should be 6) and overwrites the whole
// word last - so reserved1.reserved cannot survive a round-trip either way. Correct
// behaviour: a reserved1.reserved value set by the caller must survive encode.
test('BUG4 GOOSE reserved1.reserved must survive encode without dropping its low bit', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await codec.decode(LoadPacket('goose/baseline').buffer)
    const goose: any = Layer(decoded, 'goose').data
    goose.reserved1.reserved = 0x7FFF
    const encoded = await codec.encode(decoded)
    const redecoded: CodecDecodeResult[] = await codec.decode(encoded.packet)
    assert.strictEqual((Layer(redecoded, 'goose').data as any).reserved1.reserved, 0x7FFF)
})

// BUG 5 (REAL): allData INTEGER (0x85 signed / 0x86 unsigned) decode stripped any leading 00
// byte and only accepted content lengths 1/2/4/8, silently dropping everything else. A BER
// INTEGER is two's complement, so 00 c8 is +200 (was decoded as INT8 -56), a zero value is the
// single byte 00 (was dropped), and 3/5-byte minimal encodings (e.g. 100000) were dropped too.
// The declared width is not on the wire, so the type is inferred from the content length.
async function RoundTripAllData(allData: any[]): Promise<CodecDecodeResult> {
    const decoded: CodecDecodeResult[] = await codec.decode(LoadPacket('goose/baseline').buffer)
    const goose: any = Layer(decoded, 'goose').data
    delete goose.length
    goose.goosePdu.numDatSetEntries = allData.length
    goose.goosePdu.allData = allData
    const encoded = await codec.encode(decoded)
    return Layer(await codec.decode(encoded.packet), 'goose')
}

function SignedTypeFor(value: bigint): string {
    if (value >= -128n && value <= 127n) return 'INT8'
    if (value >= -32768n && value <= 32767n) return 'INT16'
    if (value >= -2147483648n && value <= 2147483647n) return 'INT32'
    return 'INT64'
}

function UnsignedTypeFor(value: number): string {
    if (value <= 0xFF) return 'INT8U'
    if (value <= 0xFFFF) return 'INT16U'
    return 'INT32U'
}

test('BUG5 GOOSE allData signed INTEGER values must decode exactly without dropping items', async (): Promise<void> => {
    const values: bigint[] = [0n, -1n, 127n, -128n, 128n, 200n, -200n, 32767n, -32768n, 32768n, 40000n, 100000n, -100000n, 2147483647n, -2147483648n, 5000000000n]
    for (const value of values) {
        const inputType: string = value >= -2147483648n && value <= 2147483647n ? 'INT32' : 'INT64'
        const inputValue: number | string = inputType === 'INT64' ? value.toString() : Number(value)
        const goose: CodecDecodeResult = await RoundTripAllData([{dataType: inputType, value: inputValue}, {dataType: 'Boolean', value: true}])
        const items: any[] = (goose.data as any).goosePdu.allData
        assert.strictEqual(items.length, 2, `INT ${value}: no item may be dropped`)
        const expectedType: string = SignedTypeFor(value)
        assert.deepStrictEqual(items[0], {dataType: expectedType, value: expectedType === 'INT64' ? value.toString() : Number(value)}, `INT ${value}`)
        assert.deepStrictEqual(goose.errors, [], `INT ${value}: no errors`)
    }
    //INT64 -1 is minimally encoded as the single byte ff.
    const int64Minus1: CodecDecodeResult = await RoundTripAllData([{dataType: 'INT64', value: '-1'}])
    assert.deepStrictEqual((int64Minus1.data as any).goosePdu.allData, [{dataType: 'INT8', value: -1}])
})

test('BUG5 GOOSE allData unsigned INTEGER values must decode exactly without dropping items', async (): Promise<void> => {
    const values: number[] = [0, 127, 128, 200, 255, 256, 65535, 65536, 70000, 4294967295]
    for (const value of values) {
        const goose: CodecDecodeResult = await RoundTripAllData([{dataType: 'INT32U', value: value}, {dataType: 'Boolean', value: true}])
        const items: any[] = (goose.data as any).goosePdu.allData
        assert.strictEqual(items.length, 2, `INT32U ${value}: no item may be dropped`)
        assert.deepStrictEqual(items[0], {dataType: UnsignedTypeFor(value), value: value}, `INT32U ${value}`)
        assert.deepStrictEqual(goose.errors, [], `INT32U ${value}: no errors`)
    }
})

test('BUG5 GOOSE allData with a single zero-valued item must keep the allData field', async (): Promise<void> => {
    for (const [dataType, expectedType] of [['INT8', 'INT8'], ['INT8U', 'INT8U'], ['INT32U', 'INT8U']]) {
        const goose: CodecDecodeResult = await RoundTripAllData([{dataType: dataType, value: 0}])
        assert.deepStrictEqual((goose.data as any).goosePdu.allData, [{dataType: expectedType, value: 0}], dataType)
    }
})

//allData items (hex) wrapped into a goosePdu behind the baseline frame's eth + GOOSE header.
function GooseFrameWithAllData(itemsHex: string): Buffer {
    const allData: string = `ab${(itemsHex.length / 2).toString(16).padStart(2, '0')}${itemsHex}`
    const pdu: string = `61${(allData.length / 2).toString(16).padStart(2, '0')}${allData}`
    const frame: Buffer = Buffer.concat([LoadPacket('goose/baseline').buffer.subarray(0, 14 + 8), Buffer.from(pdu, 'hex')])
    frame.writeUInt16BE(8 + pdu.length / 2, 14 + 2)
    return frame
}

test('BUG5 GOOSE allData wire INTEGER encodings: sign byte kept, fixed width preserved', async (): Promise<void> => {
    const goose: CodecDecodeResult = Layer(await codec.decode(GooseFrameWithAllData(
        '850200c8' + '860100' + '860200c8' + '8603010000' + '8503fe7960' + '86020005' + '850500000000c8' + '850400000002'
    )), 'goose')
    assert.deepStrictEqual((goose.data as any).goosePdu.allData, [
        {dataType: 'INT16', value: 200},
        {dataType: 'INT8U', value: 0},
        {dataType: 'INT8U', value: 200},
        {dataType: 'INT32U', value: 65536},
        {dataType: 'INT32', value: -100000},
        //Wider than the minimal form: the width is recorded so the item re-encodes as captured.
        {dataType: 'INT16U', value: 5, encoding: {width: 2}},
        {dataType: 'INT64', value: '200', encoding: {width: 5}},
        //Fixed-width INT32 as sent by a real IED (PMS-PCS capture); previously dropped.
        {dataType: 'INT32', value: 2, encoding: {width: 4}}
    ])
    assert.deepStrictEqual(goose.errors.filter((e): boolean => e.path.startsWith('goosePdu.allData')), [])
    //Minimal and fixed-width items alike are byte-perfect through decode -> encode.
    await AssertRoundTrip(GooseFrameWithAllData('850200c8' + '860100' + '860200c8' + '8603010000' + '8503fe7960' + '86020005' + '850500000000c8' + '850400000002'))
})

test('BUG5 GOOSE allData empty / over-wide INTEGERs are kept, reported and re-encoded as captured', async (): Promise<void> => {
    const goose: CodecDecodeResult = Layer(await AssertRoundTrip(GooseFrameWithAllData('8500' + '86050100000000')), 'goose')
    assert.deepStrictEqual((goose.data as any).goosePdu.allData, [
        //The empty content is kept (hidden) and written back while the value stays 0
        {dataType: 'INT8', value: 0, encoding: {content: ''}},
        {dataType: 'INT32U', value: 4294967296}
    ])
    assert.ok(goose.errors.some((e): boolean => e.path === 'goosePdu.allData[0]' && e.message.includes('Empty INTEGER')), JSON.stringify(goose.errors))
    assert.ok(goose.errors.some((e): boolean => e.path === 'goosePdu.allData[1]' && e.message.includes('exceeds 32 bits')), JSON.stringify(goose.errors))
})

// BUG 6 (REAL): allData BIT STRING (0x84) only decoded 2-octet CODED-ENUM / 3-octet Quality
// contents and silently dropped every other length. On top of that the CODED-ENUM encoder used
// the INTEGER minimal form (1 octet below 0x100, a 00 sign pad at or above 0x8000), so small
// values were dropped and high values re-decoded as Quality; the Quality encoder emitted
// odd-length hex for bit strings wider than 24 bits, which Buffer.from(...,'hex') truncated.
test('BUG6 GOOSE allData CODED-ENUM values must survive encode -> decode', async (): Promise<void> => {
    for (const value of [0, 5, 0xFF, 0x0340, 0x7FFF, 0x8000, 0xFFFF]) {
        const goose: CodecDecodeResult = await RoundTripAllData([{dataType: 'CODED-ENUM', value: value}, {dataType: 'Boolean', value: true}])
        const items: any[] = (goose.data as any).goosePdu.allData
        assert.deepStrictEqual(items, [{dataType: 'CODED-ENUM', value: value}, {dataType: 'Boolean', value: true}], `CODED-ENUM ${value}`)
        assert.deepStrictEqual(goose.errors, [], `CODED-ENUM ${value}: no errors`)
    }
})

test('BUG6 GOOSE allData Quality bit strings must keep every bit through encode -> decode', async (): Promise<void> => {
    const bitStrings: string[] = ['0'.repeat(24), '000000000010000000000000', '1'.repeat(24), '1' + '0'.repeat(31), '0'.repeat(39) + '1', '1'.repeat(64)]
    for (const bitString of bitStrings) {
        const goose: CodecDecodeResult = await RoundTripAllData([{dataType: 'Quality', value: bitString}, {dataType: 'Boolean', value: true}])
        const items: any[] = (goose.data as any).goosePdu.allData
        assert.deepStrictEqual(items, [{dataType: 'Quality', value: bitString}, {dataType: 'Boolean', value: true}], `Quality ${bitString}`)
        assert.deepStrictEqual(goose.errors, [], `Quality ${bitString}: no errors`)
    }
})

test('BUG6 GOOSE allData wire BIT STRINGs of any length are kept and re-encoded as captured, empty is reported', async (): Promise<void> => {
    const goose: CodecDecodeResult = Layer(await AssertRoundTrip(GooseFrameWithAllData(
        '840103' + '84020340' + '8403030000' + '840400000001' + '8400'
    )), 'goose')
    assert.deepStrictEqual((goose.data as any).goosePdu.allData, [
        //Encode writes a CODED-ENUM in 2 octets: the 1-octet and empty contents are kept (hidden)
        {dataType: 'CODED-ENUM', value: 3, encoding: {content: '03'}},
        {dataType: 'CODED-ENUM', value: 0x0340},
        {dataType: 'Quality', value: '000000110000000000000000'},
        {dataType: 'Quality', value: '0'.repeat(31) + '1'},
        {dataType: 'CODED-ENUM', value: 0, encoding: {content: ''}}
    ])
    const allDataErrors = goose.errors.filter((e): boolean => e.path.startsWith('goosePdu.allData'))
    assert.deepStrictEqual(allDataErrors.map((e): string => e.path), ['goosePdu.allData[0]', 'goosePdu.allData[4]'], JSON.stringify(allDataErrors))
    assert.ok(allDataErrors[0].message.includes('1 octet'))
    assert.ok(allDataErrors[1].message.includes('Empty BIT STRING'))
    //Canonical-width items are byte-perfect through decode -> encode.
    await AssertRoundTrip(GooseFrameWithAllData('84020340' + '8403030000' + '840400000001' + '84028000'))
})

test('GOOSE: bytes past Length are kept whole as a trailer, not partly swallowed by the goosePdu', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('goose/trailing-bytes').buffer)
    AssertLayers(decoded, ['eth', 'goose', 'trailer'])
    assert.strictEqual(Layer(decoded, 'goose').data.length, 109)
    assert.deepStrictEqual(Layer(decoded, 'trailer').data, {data: '00000000'})
})

test('GOOSE: Length bounds the goosePdu; a Length past the frame or below the header sets no bound', async (): Promise<void> => {
    //A goosePdu claiming more octets than Length leaves is cut at Length, so it is malformed and stays
    //raw; the rest is the trailer.
    const frame: Buffer = Buffer.concat([LoadPacket('goose/baseline').buffer, Buffer.from('a5a5a5a5', 'hex')])
    frame.writeUInt16BE(145 - 1, 14 + 2)
    const bounded: CodecDecodeResult[] = await AssertRoundTrip(frame)
    AssertLayers(bounded, ['eth', 'goose', 'trailer'])
    assert.strictEqual((Layer(bounded, 'goose').data as any).goosePdu.raw, frame.subarray(14 + 8, 14 + 144).toString('hex'))
    assert.strictEqual(Layer(bounded, 'trailer').data.data, frame.subarray(14 + 144).toString('hex'))
    //vlan/goose: Length 116 but the frame holds 46 octets of GOOSE.
    AssertLayers(await AssertRoundTrip(LoadPacket('vlan/goose').buffer), ['eth', 'vlan', 'goose'])
    const shortLength: Buffer = Buffer.from(frame)
    shortLength.writeUInt16BE(7, 14 + 2)
    AssertLayers(await AssertRoundTrip(shortLength), ['eth', 'goose', 'raw'])
})

test('GOOSE real captures with long-form lengths and fixed-width INTEGERs round-trip byte-for-byte', async (): Promise<void> => {
    const longForm: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('goose/pms-long-form-lengths').buffer)
    //The goosePdu span is read from its own length field: no octet is left over as a raw layer.
    AssertLayers(longForm, ['eth', 'goose'])
    const goosePdu: any = (Layer(longForm, 'goose').data as any).goosePdu
    assert.deepStrictEqual(goosePdu.encoding, {
        lengthOctets: 3,
        timeAllowedtoLive: {width: 4},
        stNum: {width: 4},
        sqNum: {width: 4},
        confRev: {width: 4},
        numDatSetEntries: {width: 4},
        allData: {lengthOctets: 3}
    })
    assert.deepStrictEqual([goosePdu.timeAllowedtoLive, goosePdu.stNum, goosePdu.sqNum, goosePdu.confRev, goosePdu.numDatSetEntries], [10000, 3, 258087, 1, 8])
    assert.deepStrictEqual(goosePdu.allData, [
        ...[2, 0, 0, 0, 0, 1].map((value: number): any => ({dataType: 'INT32', value: value, encoding: {width: 4}})),
        {dataType: 'FLOAT32', value: 0},
        {dataType: 'FLOAT32', value: 0}
    ])
    assert.deepStrictEqual(Layer(longForm, 'goose').errors, [])
    const fixedWidth: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('goose/pms-fixed-width').buffer)
    AssertLayers(fixedWidth, ['eth', 'goose'])
    assert.deepStrictEqual((Layer(fixedWidth, 'goose').data as any).goosePdu.encoding, {
        timeAllowedtoLive: {width: 4},
        stNum: {width: 4},
        sqNum: {width: 4},
        confRev: {width: 4},
        numDatSetEntries: {width: 4}
    })
    //A device writing minimal BER gets no hints at all.
    const minimal: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('goose/pms-minimal').buffer)
    assert.ok(!JSON.stringify(Layer(minimal, 'goose').data).includes('"encoding"'), 'a minimally-encoded goosePdu records no encoding hints')
})

const FLOAT32_FIXTURES: {[fixture: string]: number[]} = {
    'goose/pms-long-form-lengths': [0, 0],
    'goose/pms-fixed-width': [...Array(20).fill(-1250), ...Array(44).fill(0)],
    //3ed0e561 is the float32 just above 0.408 (tshark: 0.408000022), 424d3333 is 51.3 (51.2999992).
    'goose/pms-minimal': [1250, 0.40800002217292786, 0, 51.29999923706055, 1500, 1500, 1250, 0.40800002217292786, 0, 49.5, 1500, 1500]
}

async function Float32Values(fixture: string): Promise<number[]> {
    const allData: any[] = (Layer(await codec.decode(LoadPacket(fixture).buffer), 'goose').data as any).goosePdu.allData
    return allData.filter((item: any): boolean => item.dataType === 'FLOAT32').map((item: any): number => item.value)
}

test('GOOSE FLOAT32 items decode the 4 octets after the exponent-width octet', async (): Promise<void> => {
    //pms-long-form-lengths closes with two identical 87 05 08 00000000 items; the second used to lose
    //its last octet with the goosePdu span and decoded as 3.85e-34 (08 000000 read as a float).
    for (const [fixture, expected] of Object.entries(FLOAT32_FIXTURES)) assert.deepStrictEqual(await Float32Values(fixture), expected, fixture)
})

test('GOOSE FLOAT32 values agree with tshark goose.float_value', {skip: !tsharkAvailable() && 'tshark not installed'}, async (): Promise<void> => {
    const fixtures: string[] = Object.keys(FLOAT32_FIXTURES)
    const rows: {[field: string]: string[]}[] = tsharkFields(fixtures.map((fixture: string): Buffer => LoadPacket(fixture).buffer), ['goose.float_value'])
    for (let i: number = 0; i < fixtures.length; i++) {
        //tshark prints floats to 9 significant digits, which identifies a float32 exactly.
        assert.deepStrictEqual(await Float32Values(fixtures[i]), rows[i]['goose.float_value'].map((value: string): number => Math.fround(parseFloat(value))), fixtures[i])
    }
})

test('GOOSE encoding hints are hidden, every node of them, in the published schema', (): void => {
    const schema: any = codec.CODEC_SCHEMAS.find((entry: {id: string}): boolean => entry.id === 'goose')!.schema
    const goosePdu: any = schema.properties.goosePdu.properties
    const hints: any[] = [goosePdu.encoding, ...goosePdu.allData.items.anyOf.map((item: any): any => item.properties.encoding)]
    const shown: string[] = []
    const walk: (node: any, path: string) => void = (node: any, path: string): void => {
        if (node.hidden !== true) shown.push(path)
        for (const [key, child] of Object.entries(node.properties ?? {})) walk(child, `${path}.${key}`)
    }
    hints.forEach((hint: any, i: number): void => walk(hint, i ? `allData item ${i - 1} encoding` : 'goosePdu.encoding'))
    assert.deepStrictEqual(shown, [])
})

function StripEncoding(value: any): any {
    if (Array.isArray(value)) return value.map(StripEncoding)
    if (!value || typeof value !== 'object') return value
    return Object.fromEntries(Object.entries(value).filter(([key]): boolean => key !== 'encoding').map(([key, item]): [string, any] => [key, StripEncoding(item)]))
}

test('GOOSE without encoding hints encodes the minimal form, as before', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await codec.decode(LoadPacket('goose/pms-long-form-lengths').buffer)
    const goose: any = Layer(decoded, 'goose').data
    goose.goosePdu = StripEncoding(goose.goosePdu)
    delete goose.length
    const hex: string = (await codec.encode(decoded)).packet.toString('hex')
    for (const minimal of ['618192', '81022710', '850103', '860303f027', '880101', '8a0108', 'ab20850102850100']) assert.ok(hex.includes(minimal), `minimal ${minimal} in ${hex}`)
    //33 octets shorter: 1 + 2 + 3 + 1 + 3 + 3 in the PDU length and counters, 2 in allData's length, 6 x 3 in the INT32 items.
    assert.strictEqual(hex.length / 2, 204 - 33)
    //The same values given from scratch encode to the same bytes.
    const fromScratch: Buffer = (await codec.encode([{id: 'eth', data: decoded[0].data}, {id: 'goose', data: {appid: goose.appid, reserved1: goose.reserved1, reserved2: goose.reserved2, goosePdu: JSON.parse(JSON.stringify(goose.goosePdu))}}])).packet
    assert.strictEqual(fromScratch.toString('hex'), hex)
    //Re-decoding the minimal form records no hints.
    assert.ok(!JSON.stringify(Layer(await codec.decode(fromScratch), 'goose').data).includes('"encoding"'))
})

test('GOOSE edits keep the recorded width while the value fits, else write the minimal form that fits', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await codec.decode(LoadPacket('goose/pms-long-form-lengths').buffer)
    const goosePdu: any = (Layer(decoded, 'goose').data as any).goosePdu
    goosePdu.stNum = 300
    goosePdu.allData[0].value = -2
    //Recorded width 4 cannot hold 5000000000: the minimal 5-octet form is written instead.
    goosePdu.allData[1] = {dataType: 'INT64', value: '5000000000', encoding: {width: 4}}
    //A 2-octet length field (81 xx) holds the 50-octet allData but not one grown past 255 octets.
    goosePdu.encoding.allData = {lengthOctets: 2}
    const encoded = await codec.encode(decoded)
    const hex: string = encoded.packet.toString('hex')
    assert.ok(hex.includes('85040000012c'), 'stNum 300 in the recorded 4 octets')
    assert.ok(hex.includes('ab8133' + '8504fffffffe' + '8505012a05f200'), `allData in ${hex}`)
    assert.deepStrictEqual(encoded.errors, [])
    const redecoded: any = (Layer(await codec.decode(encoded.packet), 'goose').data as any).goosePdu
    assert.strictEqual(redecoded.stNum, 300)
    assert.deepStrictEqual(redecoded.allData.slice(0, 2), [{dataType: 'INT32', value: -2, encoding: {width: 4}}, {dataType: 'INT64', value: '5000000000'}])
    goosePdu.allData.push(...Array(60).fill({dataType: 'FLOAT32', value: 1}))
    goosePdu.numDatSetEntries = goosePdu.allData.length
    const grown: string = (await codec.encode(decoded)).packet.toString('hex')
    assert.ok(grown.includes('ab8201d7'), `allData of 471 octets takes a 3-octet length field in ${grown.slice(0, 400)}`)
    assert.ok(grown.includes('6182'), 'the goosePdu keeps its recorded 3-octet length field')
})

test('GOOSE FLOATING-POINT forms other than FLOAT32 re-encode as captured until the value changes', async (): Promise<void> => {
    //FLOAT64 (exponent width 11, 8 octets) 1.5, an unknown 3-octet form, FLOAT32 -0.0 and a NaN
    //(which encode would write as 0, and JSON cannot carry).
    const items: string = '87090b3ff8000000000000' + '8703080000' + '87050880000000' + '8705087fc00001'
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(GooseFrameWithAllData(items))
    const goose: CodecDecodeResult = Layer(decoded, 'goose')
    const allData: any[] = (goose.data as any).goosePdu.allData
    assert.deepStrictEqual(allData.slice(0, 2), [
        {dataType: 'FLOAT32', value: 1.5, encoding: {content: '0b3ff8000000000000'}},
        {dataType: 'FLOAT32', value: 0, encoding: {content: '080000'}}
    ])
    assert.ok(Object.is(allData[2].value, -0) && allData[2].encoding === undefined, 'FLOAT32 -0.0 needs no hint')
    assert.deepStrictEqual(allData[3].encoding, {content: '087fc00001'})
    assert.ok(goose.errors.some((e): boolean => e.path === 'goosePdu.allData[0]' && e.severity === 'warning'), JSON.stringify(goose.errors))
    assert.ok(goose.errors.some((e): boolean => e.path === 'goosePdu.allData[1]' && e.message.includes('not a FLOAT32')), JSON.stringify(goose.errors))
    allData[0].value = 2.5
    const edited: string = (await codec.encode(decoded)).packet.toString('hex')
    assert.ok(edited.includes('87050840200000' + '8703080000'), `an edited value is written as FLOAT32 in ${edited}`)
})

//A goosePdu with the given child elements (hex) behind the baseline frame's eth + GOOSE header.
function GooseFrameWithPduElements(elementsHex: string): Buffer {
    const pdu: string = `61${(elementsHex.length / 2).toString(16).padStart(2, '0')}${elementsHex}`
    const frame: Buffer = Buffer.concat([LoadPacket('goose/baseline').buffer.subarray(0, 14 + 8), Buffer.from(pdu, 'hex')])
    frame.writeUInt16BE(8 + pdu.length / 2, 14 + 2)
    return frame
}

test('GOOSE with malformed goosePdu BER stays raw and re-encodes as captured', async (): Promise<void> => {
    //An allData item claiming more octets than allData holds.
    const truncated: CodecDecodeResult = Layer(await AssertRoundTrip(GooseFrameWithAllData('830101' + '8705080000')), 'goose')
    assert.deepStrictEqual(Object.keys((truncated.data as any).goosePdu), ['raw'])
    assert.ok(truncated.errors.some((e): boolean => e.path === 'goosePdu' && e.message.includes('runs past the octets available')), JSON.stringify(truncated.errors))
})

test('GOOSE: a malformed goosePdu stays raw up to Length, and the octets past Length are the trailer', async (): Promise<void> => {
    //Random goosePdu content (a traffic generator's) whose Length ends 692 octets before the frame.
    const fixture: Buffer = LoadPacket('goose/malformed-trailer').buffer
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(fixture)
    AssertLayers(decoded, ['eth', 'goose', 'trailer'])
    const goose: CodecDecodeResult = Layer(decoded, 'goose')
    //Raw holds the whole region up to Length, not just the span the malformed goosePdu claims.
    assert.deepStrictEqual((goose.data as any).goosePdu, {raw: fixture.subarray(14 + 8, 14 + 258).toString('hex')})
    assert.ok(goose.errors.some((e): boolean => e.path === 'goosePdu' && e.message.startsWith('Malformed goosePdu, kept as raw')), JSON.stringify(goose.errors))
    assert.strictEqual(Layer(decoded, 'trailer').data.data, fixture.subarray(14 + 258).toString('hex'))
})

test('GOOSE whose elements are not the goosePdu fields in order, once each, stays raw', async (): Promise<void> => {
    //Well-formed BER the fields cannot rebuild: an unknown [12] element, a repeated field, two fields swapped.
    for (const elements of ['80016a' + '8c0100', '80016a' + '81023a98' + '81023a98', '80016a' + '820161' + '81016a']) {
        const frame: Buffer = GooseFrameWithPduElements(elements)
        const goose: CodecDecodeResult = Layer(await AssertRoundTrip(frame), 'goose')
        assert.deepStrictEqual((goose.data as any).goosePdu, {raw: frame.subarray(14 + 8).toString('hex')}, elements)
        assert.ok(goose.errors.some((e): boolean => e.path === 'goosePdu' && e.message.includes('not a goosePdu field')), JSON.stringify(goose.errors))
    }
    //Fields in order (goID and allData left out) still decode field by field. numDatSetEntries is absent
    //too, which the encoding hint records so that it is not calculated when the goosePdu is re-encoded.
    const inOrder: CodecDecodeResult = Layer(await AssertRoundTrip(GooseFrameWithPduElements('80016a' + '81023a98' + '820161')), 'goose')
    assert.deepStrictEqual((inOrder.data as any).goosePdu, {gocbRef: 'j', timeAllowedtoLive: 15000, datSet: 'a', encoding: {numDatSetEntries: {absent: true}}})
})

// allData items of a type this codec does not decode by field (binary-time [12], bcd [13], mMSString
// [16], array [1], a high-tag-number form, …) used to be dropped without a word, leaving fewer items than
// numDatSetEntries and a shorter frame on re-encode. They are kept as {dataType: 'Unknown', tag, value}.
test('GOOSE allData items of an unsupported type are kept as Unknown and re-encode as captured', async (): Promise<void> => {
    const frame: Buffer = LoadPacket('goose/pms-minimal').buffer
    const allData: number = frame.indexOf(0xab, 30)
    const first: number = allData + 1 + ((frame[allData + 1] & 0x80) ? 1 + (frame[allData + 1] & 0x7f) : 1)
    assert.strictEqual(frame[first], 0x87, 'the first item is a FLOAT32')
    for (const tag of [0x8c, 0x8d, 0x90]) {
        const patched: Buffer = Buffer.from(frame)
        patched[first] = tag
        const decoded: CodecDecodeResult[] = await AssertRoundTrip(patched)
        const goose: any = Layer(decoded, 'goose')
        assert.deepStrictEqual(goose.errors, [])
        assert.strictEqual(goose.data.goosePdu.allData.length, goose.data.goosePdu.numDatSetEntries)
        assert.deepStrictEqual(goose.data.goosePdu.allData[0], {dataType: 'Unknown', tag: tag.toString(16), value: frame.subarray(first + 2, first + 7).toString('hex')})
        //With the GOOSE length left out the frame keeps its size.
        const {packet}: {packet: Buffer} = await codec.encode(decoded.map((layer: CodecDecodeResult): any => {
            const data: any = structuredClone(layer.data)
            if (layer.id === 'goose') delete data.length
            return {id: layer.id, data: data}
        }))
        assert.strictEqual(packet.toString('hex'), patched.toString('hex'))
    }
})

test('GOOSE keeps constructed, high-tag-number and nested unsupported items, and a long-form length', async (): Promise<void> => {
    //array [1] holding two booleans; a [33] primitive (9f21); a Structure whose second member is bcd [13];
    //a binary-time [12] with a long-form length.
    const items: string = 'a106' + '830101' + '830100' + '9f2102abcd' + 'a207' + '830101' + '8d020102' + '8c820002' + 'beef'
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(GooseFrameWithAllData(items))
    const goose: any = Layer(decoded, 'goose')
    //The frame carries allData only, so the other goosePdu fields are reported missing; allData itself is clean.
    assert.deepStrictEqual(goose.errors.filter((error: any): boolean => error.path.startsWith('goosePdu.allData')), [])
    assert.deepStrictEqual(goose.data.goosePdu.allData, [
        {dataType: 'Unknown', tag: 'a1', value: '830101830100'},
        {dataType: 'Unknown', tag: '9f21', value: 'abcd'},
        {dataType: 'Structure', value: [{dataType: 'Boolean', value: true}, {dataType: 'Unknown', tag: '8d', value: '0102'}]},
        {dataType: 'Unknown', tag: '8c', value: 'beef', encoding: {lengthOctets: 3}}
    ])
})

test('GOOSE Unknown items can be edited as hex; an invalid tag or value fails validation at its path', async (): Promise<void> => {
    const edited: CodecDecodeResult = await RoundTripAllData([{dataType: 'Unknown', tag: '8c', value: '0102030405'}, {dataType: 'Boolean', value: true}])
    assert.deepStrictEqual((edited.data as any).goosePdu.allData, [{dataType: 'Unknown', tag: '8c', value: '0102030405'}, {dataType: 'Boolean', value: true}])
    const decoded: CodecDecodeResult[] = await codec.decode(LoadPacket('goose/baseline').buffer)
    const goose: any = Layer(decoded, 'goose').data
    delete goose.length
    //The value is a hex field like any other, so an odd digit count is rejected before anything is written.
    goose.goosePdu.allData = [{dataType: 'Unknown', tag: '8c', value: 'abc'}, {dataType: 'Boolean', value: false}]
    await assert.rejects(codec.encode(decoded), (error: any): boolean => error.path === 'goosePdu.allData[0].value' && /format "hex"/.test(error.message))
    goose.goosePdu.allData = [{dataType: 'Unknown', tag: 'zz', value: '00'}]
    await assert.rejects(codec.encode(decoded), /pattern/, 'a malformed tag fails the schema pattern')
})

// BER TRUE is any non-zero octet (DER writes FF): simulation and ndsCom sent as FF decode as true and
// re-encode as captured; edited to false they write 00.
test('GOOSE simulation / ndsCom TRUE as FF decode as true and re-encode as captured', async (): Promise<void> => {
    const hex: string = LoadPacket('goose/baseline').buffer.toString('hex')
    assert.strictEqual(hex.split('870100').length, 2)
    assert.strictEqual(hex.split('890100').length, 2)
    const frame: Buffer = Buffer.from(hex.replace('870100', '8701ff').replace('890100', '8901ff'), 'hex')
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(frame)
    const goosePdu: any = (Layer(decoded, 'goose').data as any).goosePdu
    assert.strictEqual(goosePdu.simulation, true)
    assert.strictEqual(goosePdu.ndsCom, true)
    assert.deepStrictEqual(Layer(decoded, 'goose').errors, [])
    goosePdu.simulation = false
    const edited: string = Buffer.from((await codec.encode(decoded)).packet).toString('hex')
    assert.ok(edited.includes('870100') && edited.includes('8901ff'), edited)
})

// Items are written as given: an OCTET STRING over 20 octets, a VisibleString over 35 characters (Ed2
// VisString255), empty ones and an empty allData all re-encode as captured instead of being cut or dropped.
test('GOOSE long, empty and absent-content items re-encode as captured', async (): Promise<void> => {
    const octets: string = 'ab'.repeat(30)
    const visible: string = Buffer.from('v'.repeat(80), 'latin1').toString('hex')
    const goose: CodecDecodeResult = Layer(await AssertRoundTrip(GooseFrameWithAllData(`891e${octets}8a50${visible}89008a00`)), 'goose')
    assert.deepStrictEqual((goose.data as any).goosePdu.allData, [
        {dataType: 'OCTET-STRING', value: octets},
        {dataType: 'VISIBLE-STRING', value: 'v'.repeat(80)},
        {dataType: 'OCTET-STRING', value: ''},
        {dataType: 'VISIBLE-STRING', value: ''}
    ])
    assert.deepStrictEqual((Layer(await AssertRoundTrip(GooseFrameWithAllData('')), 'goose').data as any).goosePdu.allData, [])
})

// Encode writes the goosePdu tag [APPLICATION 1] (61): a goosePdu under another tag is kept raw.
test('GOOSE whose goosePdu tag is not 61 keeps it raw and re-encodes as captured', async (): Promise<void> => {
    const frame: Buffer = Buffer.from(LoadPacket('goose/baseline').buffer)
    assert.strictEqual(frame[22], 0x61)
    frame[22] = 0x62
    const goose: CodecDecodeResult = Layer(await AssertRoundTrip(frame), 'goose')
    assert.strictEqual((goose.data as any).goosePdu.raw, frame.subarray(22).toString('hex'))
    assert.ok(goose.errors.some((error): boolean => error.message.includes('the goosePdu tag is 62, not 61')), JSON.stringify(goose.errors))
})

const PDU_TWO_ITEMS = (): any => ({
    gocbRef: 'IED1LD0/LLN0$GO$gcb01', timeAllowedtoLive: 2000, datSet: 'IED1LD0/LLN0$DataSet01', goID: 'gcb01', t: '0', stNum: 1, sqNum: 0,
    simulation: false, confRev: 1, ndsCom: false, allData: [{dataType: 'Boolean', value: true}, {dataType: 'INT8', value: 5}]
})

function gooseWarnings(errors: CodecErrorInfo[]): string[] {
    return errors.filter((error: CodecErrorInfo): boolean => error.id === 'goose' && error.severity !== 'info').map((error: CodecErrorInfo): string => `${error.code} ${error.path}: ${error.message}`)
}

// numDatSetEntries counts the allData items. Left out, encode writes the number of items written (it was
// not written at all, a goosePdu IEC 61850-8-1 does not allow, with only an info); given, it is written as
// given and a count that differs is reported like any given autoCalculated value.
test('GOOSE numDatSetEntries left out is the number of allData items written', async (): Promise<void> => {
    const unknown: any = {dataType: 'Unknown', tag: '8c', value: '0102'}
    for (const allData of [[], [{dataType: 'Boolean', value: true}, {dataType: 'INT8', value: 5}], [unknown, {dataType: 'Structure', value: [{dataType: 'Boolean', value: false}, unknown]}]]) {
        const pdu: any = {...PDU_TWO_ITEMS(), allData: allData}
        const result: CodecEncodeResult = await codec.encode([{id: 'eth', data: {}}, {id: 'goose', data: {appid: 1, goosePdu: pdu}}])
        assert.deepStrictEqual(gooseWarnings(result.errors), [], JSON.stringify(allData))
        const goose: CodecDecodeResult = Layer(await AssertRoundTrip(result.packet), 'goose')
        assert.strictEqual((goose.data as any).goosePdu.numDatSetEntries, allData.length)
        assert.deepStrictEqual(goose.errors, [])
    }
    const given: CodecEncodeResult = await codec.encode([{id: 'eth', data: {}}, {id: 'goose', data: {appid: 1, goosePdu: {...PDU_TWO_ITEMS(), numDatSetEntries: 0}}}])
    assert.deepStrictEqual(gooseWarnings(given.errors), ['GIVEN_DIFFERS goosePdu.numDatSetEntries: NumDatSetEntries 0 differs from 2, the value encode calculates for what is written; written as given'])
    assert.strictEqual((Layer(await codec.decode(given.packet), 'goose').data as any).goosePdu.numDatSetEntries, 0, 'written as given')
    //A layer added with defaults: one allData item, counted
    const built: CodecDecodeResult = Layer(await codec.decode((await codec.encode([{id: 'eth', data: {}}, {id: 'goose', data: {}}])).packet), 'goose')
    assert.strictEqual((built.data as any).goosePdu.numDatSetEntries, 1)
})

test('GOOSE numDatSetEntries left out passes tshark', {skip: !tsharkAvailable()}, async (): Promise<void> => {
    const result: CodecEncodeResult = await codec.encode([{id: 'eth', data: {}}, {id: 'goose', data: {appid: 1, goosePdu: PDU_TWO_ITEMS()}}])
    assert.deepStrictEqual(tsharkFields([result.packet], ['goose.numDatSetEntries', '_ws.malformed'])[0], {'goose.numDatSetEntries': ['2'], '_ws.malformed': []})
})

// A captured goosePdu without numDatSetEntries keeps it out on re-encode while it is left out (the
// hint records the capture had none), reported since IEC 61850-8-1 requires it; given, it is written.
test('GOOSE captured without numDatSetEntries re-encodes without it, with a warning', async (): Promise<void> => {
    const frame: Buffer = LoadPacket('goose/no-entries').buffer
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(frame)
    const goose: CodecDecodeResult = Layer(decoded, 'goose')
    assert.deepStrictEqual(goose.errors.map((error: CodecErrorInfo): string => `${error.code} ${error.path}: ${error.message}`), ['NOT_FOUND goosePdu.numDatSetEntries: Not Found'])
    assert.deepStrictEqual((goose.data as any).goosePdu.encoding, {numDatSetEntries: {absent: true}})
    const layers: any[] = decoded.map((layer: CodecDecodeResult): any => ({id: layer.id, data: structuredClone(layer.data)}))
    const unchanged: CodecEncodeResult = await codec.encode(layers)
    assert.ok(unchanged.packet.equals(frame))
    assert.deepStrictEqual(gooseWarnings(unchanged.errors), ['REQUIRED_LEFT_OUT goosePdu.numDatSetEntries: NumDatSetEntries left out: not written, though the goosePdu (IEC 61850-8-1) requires it'])
    layers[1].data.goosePdu.numDatSetEntries = 2
    delete layers[1].data.length
    const set: CodecEncodeResult = await codec.encode(layers)
    assert.deepStrictEqual(gooseWarnings(set.errors), [])
    assert.deepStrictEqual(Layer(await codec.decode(set.packet), 'goose').errors, [], 'numDatSetEntries given is written')
})

// The goosePdu fields IEC 61850-8-1 requires are written when given; one left out is not written (a
// captured goosePdu without it re-encodes as captured) and is reported. goID (OPTIONAL), simulation and
// ndsCom (DEFAULT FALSE) may be absent: left out they are not written and nothing is reported, and decode
// reads a goosePdu without them with no error, as tshark does.
test('GOOSE goosePdu fields left out: the required ones are reported, the optional ones are not', async (): Promise<void> => {
    const required: {[field: string]: string} = {
        gocbRef: 'GoCBReference', timeAllowedtoLive: 'TimeAllowedtoLive', datSet: 'DatSet', t: 'TimeStamp', stNum: 'StNum', sqNum: 'SqNum', confRev: 'ConfRev', allData: 'AllData'
    }
    for (const field of [...Object.keys(required), 'goID', 'simulation', 'ndsCom']) {
        const pdu: any = PDU_TWO_ITEMS()
        delete pdu[field]
        const result: CodecEncodeResult = await codec.encode([{id: 'eth', data: {}}, {id: 'goose', data: {appid: 1, goosePdu: pdu}}])
        const goose: CodecDecodeResult = Layer(await codec.decode(result.packet), 'goose')
        if (required[field]) {
            assert.deepStrictEqual(gooseWarnings(result.errors), [`REQUIRED_LEFT_OUT goosePdu.${field}: ${required[field]} left out: not written, though the goosePdu (IEC 61850-8-1) requires it`], field)
            assert.deepStrictEqual(goose.errors.map((error: CodecErrorInfo): string => `${error.path}: ${error.message}`), [`goosePdu.${field}: Not Found`], field)
        } else {
            assert.deepStrictEqual(gooseWarnings(result.errors), [], field)
            assert.deepStrictEqual(goose.errors, [], field)
            assert.strictEqual((goose.data as any).goosePdu[field], undefined, `${field} not written`)
        }
    }
    //A malformed goosePdu kept raw goes out as its raw bytes: no field of it is reported as left out
    const decoded: CodecDecodeResult[] = await codec.decode(LoadPacket('goose/malformed-trailer').buffer)
    const reencoded: CodecEncodeResult = await codec.encode(decoded.map((layer: CodecDecodeResult): any => ({id: layer.id, data: layer.data})))
    assert.ok(!reencoded.errors.some((error: CodecErrorInfo): boolean => error.code === 'REQUIRED_LEFT_OUT'), JSON.stringify(reencoded.errors))
})

test('GOOSE without its optional goosePdu fields passes tshark', {skip: !tsharkAvailable()}, async (): Promise<void> => {
    const pdu: any = PDU_TWO_ITEMS()
    for (const field of ['goID', 'simulation', 'ndsCom']) delete pdu[field]
    const result: CodecEncodeResult = await codec.encode([{id: 'eth', data: {}}, {id: 'goose', data: {appid: 1, goosePdu: pdu}}])
    assert.deepStrictEqual(tsharkFields([result.packet], ['goose.numDatSetEntries', '_ws.malformed'])[0], {'goose.numDatSetEntries': ['2'], '_ws.malformed': []})
})
