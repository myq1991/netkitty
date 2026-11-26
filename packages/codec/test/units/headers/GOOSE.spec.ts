import {test} from 'node:test'
import assert from 'node:assert'
import {LoadPacket} from '../../lib/Fixtures'
import {AssertRoundTrip, AssertDecodeSurvives, AssertLayers, Layer, codec} from '../../lib/RoundTrip'
import {CodecDecodeResult} from '../../../src/types/CodecDecodeResult'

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
    goose.length = 0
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
    goose.length = 0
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
    goose.length = 0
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
    goose.length = 0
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
        {dataType: 'INT16U', value: 5},
        {dataType: 'INT64', value: '200'},
        //Fixed-width INT32 as sent by a real IED (PMS-PCS capture); previously dropped.
        {dataType: 'INT32', value: 2}
    ])
    assert.deepStrictEqual(goose.errors.filter((e): boolean => e.path.startsWith('goosePdu.allData')), [])
    //Minimally-encoded items are byte-perfect through decode -> encode.
    await AssertRoundTrip(GooseFrameWithAllData('850200c8' + '860100' + '860200c8' + '8603010000' + '8503fe7960'))
})

test('BUG5 GOOSE allData empty / over-wide INTEGERs are kept and reported, not dropped', async (): Promise<void> => {
    const goose: CodecDecodeResult = Layer(await AssertDecodeSurvives(GooseFrameWithAllData('8500' + '86050100000000')), 'goose')
    assert.deepStrictEqual((goose.data as any).goosePdu.allData, [
        {dataType: 'INT8', value: 0},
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

test('BUG6 GOOSE allData wire BIT STRINGs of any length are kept, empty is reported', async (): Promise<void> => {
    const goose: CodecDecodeResult = Layer(await AssertDecodeSurvives(GooseFrameWithAllData(
        '840103' + '84020340' + '8403030000' + '840400000001' + '8400'
    )), 'goose')
    assert.deepStrictEqual((goose.data as any).goosePdu.allData, [
        {dataType: 'CODED-ENUM', value: 3},
        {dataType: 'CODED-ENUM', value: 0x0340},
        {dataType: 'Quality', value: '000000110000000000000000'},
        {dataType: 'Quality', value: '0'.repeat(31) + '1'},
        {dataType: 'CODED-ENUM', value: 0}
    ])
    const allDataErrors = goose.errors.filter((e): boolean => e.path.startsWith('goosePdu.allData'))
    assert.strictEqual(allDataErrors.length, 1, JSON.stringify(allDataErrors))
    assert.strictEqual(allDataErrors[0].path, 'goosePdu.allData[4]')
    assert.ok(allDataErrors[0].message.includes('Empty BIT STRING'))
    //Canonical-width items are byte-perfect through decode -> encode.
    await AssertRoundTrip(GooseFrameWithAllData('84020340' + '8403030000' + '840400000001' + '84028000'))
})

test('GOOSE: bytes trailing the goosePdu are left whole to raw, not partly swallowed', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('goose/trailing-bytes').buffer)
    AssertLayers(decoded, ['eth', 'goose', 'raw'])
    assert.strictEqual(Layer(decoded, 'goose').data.length, 109)
    assert.deepStrictEqual(Layer(decoded, 'raw').data, {data: '00000000'})
})
