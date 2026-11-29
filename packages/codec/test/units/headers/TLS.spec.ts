import {test} from 'node:test'
import assert from 'node:assert'
import {LoadPacket} from '../../lib/Fixtures'
import {AssertRoundTrip, AssertLayers, Layer, Decode, codec} from '../../lib/RoundTrip'
import {CodecDecodeResult} from '../../../src/types/CodecDecodeResult'
import {CodecEncodeInput} from '../../../src/types/CodecEncodeInput'
import {CodecEncodeResult} from '../../../src/types/CodecEncodeResult'

async function fixtureLayers(name: string): Promise<CodecEncodeInput[]> {
    return (await codec.decode(LoadPacket(name).buffer)).map((layer: CodecDecodeResult): CodecEncodeInput => ({id: layer.id, data: layer.data}))
}

test('TLS 1.2 application data record: field decode + round-trip', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('tls/tls12-record').buffer)
    const tls: any = Layer(decoded, 'tls-appdata').data
    assert.strictEqual(tls.contentType, 23)
    assert.strictEqual(tls.version, 'TLS1.2')
    assert.strictEqual(tls.length, 86)
})

test('TLS record (second sample): decode + round-trip', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('tls/record-2').buffer)
    Layer(decoded, 'tls-appdata')
})

// BUG #3 (REAL) — TLS_Alert.ts:47-48 defines both code_120 and code_255 with the identical
// string 'No application protocol'. Alert 255 is unassigned by RFC 8446 §6 (the last defined
// alert is 120, no_application_protocol; tshark reports "Unknown (255)"). Decoding description
// 255 yields 'No application protocol'; the encode switch reaches `case code_120` first (same
// enum value), leaving `case code_255` unreachable, so the octet is rewritten 255 -> 120.
// Correct behavior: the description octet must round-trip unchanged (and 255 should not share a
// label with 120). The description is the final octet of this record.
test('TLS Alert description 255: round-trip must preserve the description octet', async (): Promise<void> => {
    const buffer: Buffer = LoadPacket('tls/alert-no-app-protocol').buffer
    const decoded: CodecDecodeResult[] = await Decode(buffer)
    const alert: any = Layer(decoded, 'tls-alert').data
    assert.strictEqual(alert.contentType, 21)
    assert.strictEqual(alert.levelType, 'Fatal')
    const encoded = await codec.encode(decoded)
    // Fails today: 255 collapses to 120 because code_255 duplicates code_120.
    assert.strictEqual(encoded.packet[encoded.packet.length - 1], 0xff,
        'alert description octet 255 must be preserved, not collapsed to 120')
})

// BUG #4 (REAL) — TLS_Handshake.ts:288-290 reads the message body using the 3-byte
// handshakeLength (up to 16 MB) instead of bounding it by the record-layer `length` (2 bytes).
// When a handshake message is fragmented across TLS records, decode reads past the current
// record boundary. This fixture: record 1 is a Client Hello *fragment* (record length 8, but
// handshakeLength claims 16) followed by a separate Application Data record. tshark ground
// truth: "[Client Hello Fragment], Application Data" (two records). Correct behavior: the
// handshake body must stop at the record boundary (length-4 = 4 bytes) and the following
// Application Data record must decode as its own layer.
test('TLS fragmented handshake: message body must not cross the TLS record boundary', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await Decode(LoadPacket('tls/handshake-fragment').buffer)
    const hs: any = Layer(decoded, 'tls-handshake').data
    assert.strictEqual(hs.contentType, 22)
    assert.strictEqual(hs.length, 8, 'TLS record-layer length')
    // The 4-byte fragment 'aabbccdd' is not a structurable ClientHello, so it is preserved as
    // messagedata.raw (not extended past the record boundary into the next record's bytes).
    assert.strictEqual(hs.messagedata.raw.toLowerCase(), 'aabbccdd',
        'handshake body must stop at the record boundary, not read handshakeLength bytes')
    Layer(decoded, 'tls-appdata') // the trailing record must decode as its own layer
})

// TLS handshake bodies are structurally decoded for ClientHello/ServerHello and preserved as
// messagedata.raw otherwise (or on parse failure). Both paths must round-trip byte-for-byte.
test('TLS ClientHello: structured decode + byte-perfect round-trip', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('tls/clienthello').buffer)
    const hs: any = Layer(decoded, 'tls-handshake').data
    assert.strictEqual(hs.handshakeType, 'ClientHello')
    assert.strictEqual(hs.messagedata.version, 'TLS1.2', 'ClientHello version must be structured')
    assert.deepStrictEqual(hs.messagedata.cipherSuites, ['002f', '0035'], 'cipher suites must be structured into a list')
    assert.deepStrictEqual(hs.messagedata.compressionMethods, ['00'])
    assert.strictEqual(hs.messagedata.raw, undefined, 'a structured ClientHello must not carry a raw fallback')
    // extensions must be split into individual entries, each structurally decoded per its spec
    const extensions: any[] = hs.messagedata.extensions
    const byName: (n: string) => any = (n: string): any => extensions.find((e: any): boolean => e.name === n)
    // server_name → readable hostname (not a hex blob)
    assert.deepStrictEqual(byName('server_name').serverNames, [{nameType: 'host_name', hostName: 'example.com'}])
    // ALPN → ascii protocol list
    assert.deepStrictEqual(byName('application_layer_protocol_negotiation').protocols, ['h2', 'http/1.1'])
    // supported_versions → friendly version names
    assert.deepStrictEqual(byName('supported_versions').versions, ['TLS1.3', 'TLS1.2'])
    assert.deepStrictEqual(byName('supported_groups').groups, ['001d', '0017'])
    assert.strictEqual(byName('key_share').keyShares[0].group, '001d')
    // an unknown extension type must be preserved as hex, not dropped
    const unknown: any = extensions.find((e: any): boolean => e.type === '1234')
    assert.strictEqual(unknown.data, 'deadbeef', 'unknown extension must keep its raw hex data')
    assert.strictEqual(unknown.serverNames, undefined)
})

test('TLS unstructured handshake body is preserved as raw and round-trips', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('tls/handshake-fragment').buffer)
    const hs: any = Layer(decoded, 'tls-handshake').data
    assert.ok(hs.messagedata.raw, 'an unstructurable handshake body must be surfaced as messagedata.raw')
    assert.strictEqual(hs.messagedata.version, undefined, 'no structured fields for an unstructurable body')
})

// RFC 6520 §4: a HeartbeatMessage carries mandatory padding (>= 16 octets) after the payload;
// it must be decoded into a visible field and reproduced on re-encode (previously dropped).
test('TLS Heartbeat: mandatory padding is preserved and round-trips', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('tls/heartbeat').buffer)
    const hb: any = Layer(decoded, 'tls-heartbeat').data
    assert.strictEqual(hb.heartbeatType, 'HeartbeatRequest')
    assert.strictEqual(hb.payloadMessage, 'deadbeef')
    assert.strictEqual(hb.padding, 'abababababababababababababababab', 'the >=16-byte padding must be preserved')
})

// A real ChangeCipherSpec record on its own (SMTP STARTTLS): 14 0303 0001 01.
test('TLS ChangeCipherSpec record (real capture): decode + round-trip', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('tls/change-cipher-spec').buffer)
    const ccs: any = Layer(decoded, 'tls-ccsp').data
    assert.strictEqual(ccs.contentType, 20)
    assert.strictEqual(ccs.length, 1)
    assert.strictEqual(ccs.change_cipher_spec_message, '01')
})

// A real ServerHelloDone on its own: its body is empty (RFC 5246 7.4.5). The decoded tree carries an
// empty raw body, which re-encoded as a 6-octet Hello skeleton instead.
test('TLS ServerHelloDone record (real capture): empty body decodes and round-trips', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('tls/server-hello-done').buffer)
    const hs: any = Layer(decoded, 'tls-handshake').data
    assert.strictEqual(hs.handshakeType, 'ServerHelloDone')
    assert.strictEqual(hs.length, 4)
    assert.strictEqual(hs.handshakeLength, 0)
    assert.deepStrictEqual(hs.messagedata, {raw: ''})
})

// Only a ClientHello or ServerHello body is built from fields; any other handshake type writes its raw
// body, empty when left out. A handshake built from nothing is a HelloRequest, whose body is empty
// (RFC 5246 7.4.1.1): 16 0303 0004 | 00 000000.
test('TLS handshake body follows the handshake type when messagedata is left out', async (): Promise<void> => {
    const encode: (data: any) => Promise<CodecEncodeResult> = (data: any): Promise<CodecEncodeResult> => codec.encode([{id: 'eth', data: {}}, {id: 'ipv4', data: {}}, {id: 'tcp', data: {dstport: 443}}, {id: 'tls-handshake', data: data}])
    assert.strictEqual((await encode({})).packet.subarray(54).toString('hex'), '160303000400000000')
    const types: [string, string][] = [
        ['HelloRequest', '00'], ['NewSessionTicket', '04'], ['EncryptedExtensions', '08'], ['Certificate', '0b'], ['ServerKeyExchange', '0c'],
        ['CertificateRequest', '0d'], ['ServerHelloDone', '0e'], ['CertificateVerify', '0f'], ['ClientKeyExchange', '10'], ['Finished', '14'], ['3', '03']
    ]
    for (const [handshakeType, code] of types) {
        const result: CodecEncodeResult = await encode({handshakeType: handshakeType})
        assert.strictEqual(result.packet.subarray(54).toString('hex'), `1603030004${code}000000`, handshakeType)
        assert.deepStrictEqual(result.errors.filter((error: any): boolean => error.severity !== 'info'), [], handshakeType)
    }
    //A raw body is written as given.
    assert.strictEqual((await encode({handshakeType: 'Finished', messagedata: {raw: 'aabbcc'}})).packet.subarray(54).toString('hex'), '160303000714000003aabbcc')
    //Hello fields given for another type are not written, and reported.
    const misplaced: CodecEncodeResult = await encode({handshakeType: 'ServerHelloDone', messagedata: {version: 'TLS1.2', random: '00'.repeat(32)}})
    assert.strictEqual(misplaced.packet.subarray(54).toString('hex'), '16030300040e000000')
    assert.deepStrictEqual(misplaced.errors.filter((error: any): boolean => error.severity === 'warning').map((error: any): string => error.path), ['messagedata.version', 'messagedata.random'])
})

// A Hello built from its type alone fills the fixed-width fields left out with zeros of their size (a
// 32-octet random, the null cipher suite and compression method), so it re-opens as a structured Hello.
test('TLS ClientHello and ServerHello built from their type alone re-decode as structured Hellos', async (): Promise<void> => {
    for (const [handshakeType, tail] of [['ClientHello', '00000000'], ['ServerHello', '00000000']]) {
        const {packet}: CodecEncodeResult = await codec.encode([{id: 'eth', data: {}}, {id: 'ipv4', data: {}}, {id: 'tcp', data: {dstport: 443}}, {id: 'tls-handshake', data: {handshakeType: handshakeType}}])
        const code: string = handshakeType === 'ClientHello' ? '01' : '02'
        assert.strictEqual(packet.subarray(54).toString('hex'), `160303002a${code}000026` + '0000' + '00'.repeat(32) + tail, handshakeType)
        const layer: CodecDecodeResult = Layer(await codec.decode(packet), 'tls-handshake')
        assert.deepStrictEqual(layer.errors, [], handshakeType)
        assert.strictEqual((layer.data as any).messagedata.random, '00'.repeat(32), handshakeType)
        assert.strictEqual((layer.data as any).messagedata.raw, undefined, `${handshakeType} must decode structured`)
    }
})

// A ClientHello record split across TCP segments (real capture): this frame ends right after the key_share
// extension, so the extensions block is cut short at an extension boundary and parsed. Structured, it
// re-encoded with the extensions length computed from what was captured (0x0512 instead of the 0x06ab on
// the wire). A Hello whose body runs past the captured bytes is now kept raw, as when the cut falls inside
// an extension.
test('TLS ClientHello cut short by TCP segmentation (real capture) keeps its body raw and round-trips', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('tls/clienthello-segment').buffer)
    const hs: CodecDecodeResult = Layer(decoded, 'tls-handshake')
    const data: any = hs.data
    assert.deepStrictEqual([data.handshakeType, data.length, data.handshakeLength], ['ClientHello', 1816, 1812])
    assert.strictEqual(data.messagedata.version, undefined, 'not structured')
    assert.strictEqual(data.messagedata.raw.length / 2, 1412 - 9, 'the captured body: TCP payload minus the record and handshake headers')
    assert.deepStrictEqual(hs.errors.map((error: any): string => error.message), ['Failed to parse handshake body: the body continues past the captured bytes'])
})

// Every record Length (and the handshake / heartbeat inner lengths) left out is computed from what the
// layer writes, so each capture re-encodes to its own bytes. Two records in one segment
// (handshake-fragment) each count only their own body, not the record that follows.
test('TLS computes record lengths left out, reproducing the captures', async (): Promise<void> => {
    const cases: [string, string[]][] = [
        ['tls/alert-no-app-protocol', ['length']],
        ['tls/change-cipher-spec', ['length']],
        ['tls/record-2', ['length']],
        ['tls/clienthello', ['length', 'handshakeLength']],
        ['tls/heartbeat', ['length', 'payloadLength']],
        ['tls/handshake-fragment', ['length']],
        ['tls/server-hello-done', ['length', 'handshakeLength']]
    ]
    for (const [name, fields] of cases) {
        const layers: CodecEncodeInput[] = await fixtureLayers(name)
        for (const layer of layers.slice(3)) for (const field of fields) delete layer.data[field]
        assert.strictEqual((await codec.encode(layers)).packet.toString('hex'), LoadPacket(name).buffer.toString('hex'), `${name}: ${fields.join(', ')}`)
    }
})

// Any given length, 0 included, is written as given — and so is a fragment's handshake length, which
// announces more than this record carries.
test('TLS writes explicit lengths as given, zero included', async (): Promise<void> => {
    const fragment: CodecEncodeInput[] = await fixtureLayers('tls/handshake-fragment')
    assert.strictEqual(fragment[3].data.handshakeLength, 16)
    assert.strictEqual((await codec.encode(fragment)).packet.toString('hex'), LoadPacket('tls/handshake-fragment').buffer.toString('hex'))
    for (const [name, field, offset, size] of [['tls/record-2', 'length', 3, 2], ['tls/clienthello', 'handshakeLength', 6, 3]] as [string, string, number, number][]) {
        const layers: CodecEncodeInput[] = await fixtureLayers(name)
        const record: number = LoadPacket(name).buffer.length - (layers[3].data.length as number) - 5
        layers[3].data[field] = 0
        const packet: Buffer = (await codec.encode(layers)).packet
        assert.strictEqual(packet.length, LoadPacket(name).buffer.length, `${name}: the record body is still written in full`)
        assert.strictEqual(packet.subarray(record + offset, record + offset + size).toString('hex'), '00'.repeat(size), `${name}: ${field} 0 on the wire`)
    }
})

// A TLS record added with nothing filled in (content type and TLS 1.2 version default) re-opens as the
// same record type with its computed length. Left-out bodies are empty, except the one-octet
// ChangeCipherSpec message (default 0x01) and the 28-octet application data (an AES-GCM record: explicit
// nonce, ciphertext, tag).
test('TLS records built from defaults re-decode as themselves', async (): Promise<void> => {
    const expected: [string, {[field: string]: number}][] = [
        ['tls-alert', {length: 2}],
        ['tls-appdata', {length: 28}],
        ['tls-ccsp', {length: 1}],
        ['tls-handshake', {length: 4, handshakeLength: 0}],
        ['tls-heartbeat', {length: 3, payloadLength: 0}]
    ]
    for (const [id, lengths] of expected) {
        const {packet}: CodecEncodeResult = await codec.encode([{id: 'eth', data: {}}, {id: 'ipv4', data: {}}, {id: 'tcp', data: {dstport: 443}}, {id: id, data: {}}])
        const decoded: CodecDecodeResult[] = await codec.decode(packet)
        assert.deepStrictEqual(decoded.map((layer: CodecDecodeResult): string => layer.id), ['eth', 'ipv4', 'tcp', id])
        const record: any = Layer(decoded, id).data
        assert.strictEqual(record.version, 'TLS1.2', id)
        for (const [field, value] of Object.entries(lengths)) assert.strictEqual(record[field], value, `${id}.${field}`)
    }
})

// A host name / ALPN protocol octet above 0x7f is kept (latin1), not stripped of its top bit.
test('TLS server name with a non-ASCII octet re-encodes as captured', async (): Promise<void> => {
    const frame: Buffer = Buffer.from(LoadPacket('tls/clienthello').buffer)
    const at: number = frame.indexOf(Buffer.from('example'))
    assert.ok(at > 0)
    frame[at] = 0xe5
    const handshake: any = Layer(await AssertRoundTrip(frame), 'tls-handshake').data
    const serverName: any = handshake.messagedata.extensions.find((extension: any): boolean => extension.name === 'server_name')
    assert.strictEqual(serverName.serverNames[0].hostName, 'åxample.com')
})

// Content a record carries in ciphertext is kept whole: an Alert record of other than 2 octets (sent after
// ChangeCipherSpec) as encryptedAlert, and a Handshake record after a ChangeCipherSpec in the same segment
// (the Finished) as encryptedMessage. Their lengths then match what is written, so re-encoding warns of none.
test('TLS encrypted alerts and handshake messages are kept whole, with no length warning', async (): Promise<void> => {
    const alert: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('tls/encrypted-alert').buffer)
    AssertLayers(alert, ['eth', 'ipv4', 'tcp', 'tls-alert'])
    const alertData: any = Layer(alert, 'tls-alert').data
    assert.strictEqual(alertData.encryptedAlert.length, 26 * 2)
    assert.strictEqual(alertData.levelType, undefined)
    assert.strictEqual(alertData.descriptionType, undefined)
    const flight: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('tls/encrypted-finished').buffer)
    AssertLayers(flight, ['eth', 'ipv4', 'tcp', 'tls-handshake', 'tls-ccsp', 'tls-handshake'])
    const finished: any = flight[5].data
    assert.strictEqual(finished.length, 40)
    assert.strictEqual(finished.encryptedMessage.length, 40 * 2)
    assert.strictEqual(finished.handshakeType, undefined)
    for (const decoded of [alert, flight]) {
        const result: CodecEncodeResult = await codec.encode(decoded)
        assert.deepStrictEqual(result.errors.filter((error: any): boolean => error.id.startsWith('tls') && error.severity === 'warning'), [])
    }
    //Given in place of the fields, the encrypted content is written as given
    const built: CodecEncodeResult = await codec.encode([
        {id: 'eth', data: {}}, {id: 'ipv4', data: {sip: '10.0.0.1', dip: '10.0.0.2'}}, {id: 'tcp', data: {srcport: 443, dstport: 40000}},
        {id: 'tls-alert', data: {version: 'TLS1.2', encryptedAlert: 'aa'.repeat(26)}}
    ])
    assert.strictEqual(built.packet.subarray(54).toString('hex'), '150303001a' + 'aa'.repeat(26))
})
