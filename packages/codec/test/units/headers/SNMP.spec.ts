import {test} from 'node:test'
import assert from 'node:assert'
import {LoadPacket} from '../../lib/Fixtures'
import {AssertRoundTrip, AssertDecodeSurvives, AssertLayers, Layer, codec} from '../../lib/RoundTrip'
import {CodecDecodeResult} from '../../../src/types/CodecDecodeResult'

// Real SNMP v2c get-request (sysName.0) captured from net-snmp snmpget. RFC 1157 / RFC 3416, ASN.1 BER.
test('SNMP get-request: BER decode + byte-perfect round-trip', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('snmp/get-request').buffer)
    AssertLayers(decoded, ['eth', 'ipv4', 'udp', 'snmp'])
    const snmp: any = Layer(decoded, 'snmp').data
    assert.strictEqual(snmp.version, 1, 'v2c')
    assert.strictEqual(snmp.community, 'public')
    assert.strictEqual(snmp.pduType, 0xa0, 'get-request context tag')
    assert.strictEqual(snmp.requestId, 1137294592)
    assert.strictEqual(snmp.errorStatus, 0)
    assert.strictEqual(snmp.variableBindings.length, 1)
    assert.strictEqual(snmp.variableBindings[0].oid, '1.3.6.1.2.1.1.5.0', 'sysName.0')
    assert.strictEqual(snmp.variableBindings[0].valueType, 0x05, 'NULL value in a request')
    assert.strictEqual(snmp.variableBindings[0].value, '')
})

// Real SNMP v2c get-response (sysUpTime.0 = TimeTicks). Exercises a non-OctetString BER value type.
test('SNMP get-response: TimeTicks value kept verbatim + byte-perfect round-trip', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('snmp/get-response').buffer)
    const snmp: any = Layer(decoded, 'snmp').data
    assert.strictEqual(snmp.pduType, 0xa2, 'get-response context tag')
    assert.strictEqual(snmp.requestId, 1064999220)
    assert.strictEqual(snmp.variableBindings[0].oid, '1.3.6.1.2.1.1.3.0', 'sysUpTime.0')
    assert.strictEqual(snmp.variableBindings[0].valueType, 0x43, 'TimeTicks')
    assert.strictEqual(snmp.variableBindings[0].value, '012d', 'raw value bytes = 301 ticks')
})

// Negative / crafting: encode is a faithful executor. Craft a set-request with an INTEGER value and an
// enterprise OID whose arcs exceed 127 (311 → base-128 multi-byte) — exercises the OID encoder and a
// non-trivial request-id, and must round-trip byte-for-byte through decode→encode.
test('SNMP faithfully encodes a crafted set-request with a large-arc OID and an integer value', async (): Promise<void> => {
    const {packet}: {packet: Buffer} = await codec.encode([
        {id: 'eth', data: {dmac: '00:00:00:00:00:00', smac: '00:00:00:00:00:00', etherType: '0800'}},
        {id: 'ipv4', data: {sip: '127.0.0.1', dip: '127.0.0.1', protocol: 17}},
        {id: 'udp', data: {srcport: 40000, dstport: 161}},
        {id: 'snmp', data: {
            version: 1, community: 'private', pduType: 0xa3, requestId: 305419896, errorStatus: 0, errorIndex: 0,
            variableBindings: [{oid: '1.3.6.1.4.1.311.1.1', valueType: 0x02, value: '2a'}]
        }}
    ])
    const decoded: CodecDecodeResult[] = await codec.decode(packet)
    const snmp: any = Layer(decoded, 'snmp').data
    assert.strictEqual(snmp.community, 'private')
    assert.strictEqual(snmp.pduType, 0xa3, 'set-request')
    assert.strictEqual(snmp.requestId, 305419896)
    assert.strictEqual(snmp.variableBindings[0].oid, '1.3.6.1.4.1.311.1.1', 'large arc 311 survives base-128 round-trip')
    assert.strictEqual(snmp.variableBindings[0].valueType, 0x02)
    assert.strictEqual(snmp.variableBindings[0].value, '2a')
    // Re-encode reproduces the exact same bytes.
    const {packet: reencoded}: {packet: Buffer} = await codec.encode(decoded)
    assert.strictEqual(reencoded.toString('hex'), packet.toString('hex'))
})

// SNMPv1 Trap-PDU (0xa4) has a body shape (enterprise/agent-addr/generic/specific/timestamp/varbinds)
// that differs from the RFC 3416 request/response PDUs. It must NOT be misparsed as the standard shape;
// its body is kept verbatim (pduRaw) so it round-trips byte-for-byte. Regression for a critic finding.
test('SNMPv1 trap: non-RFC-3416 PDU kept verbatim + byte-perfect round-trip', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await AssertRoundTrip(LoadPacket('snmp/v1-trap').buffer)
    AssertLayers(decoded, ['eth', 'ipv4', 'udp', 'snmp'])
    const snmp: any = Layer(decoded, 'snmp').data
    assert.strictEqual(snmp.version, 0, 'SNMPv1')
    assert.strictEqual(snmp.community, 'public')
    assert.strictEqual(snmp.pduType, 0xa4, 'v1 Trap-PDU')
    assert.ok(snmp.pduRaw && snmp.pduRaw.length > 0, 'the trap body is preserved verbatim, not misparsed')
    // The structured request/response fields are absent for a trap (not fabricated from the wrong bytes).
    assert.strictEqual(snmp.requestId, undefined)
})

test('SNMP truncated mid-message: decode survives without throwing', async (): Promise<void> => {
    const full: Buffer = LoadPacket('snmp/get-response').buffer
    await AssertDecodeSurvives(full.subarray(0, full.length - 6))
})

/** A BER TLV with its length in `octets` length octets (1: the short form). */
function SnmpTLV(tag: string, content: string, octets: number): string {
    const length: number = content.length / 2
    return `${tag}${octets === 1 ? length.toString(16).padStart(2, '0') : (0x80 | (octets - 1)).toString(16) + length.toString(16).padStart((octets - 1) * 2, '0')}${content}`
}

/** An Ethernet/IPv4/UDP packet to the SNMP agent port carrying `message`. */
async function SnmpPacket(message: string): Promise<Buffer> {
    return (await codec.encode([{id: 'eth', data: {}}, {id: 'ipv4', data: {}}, {id: 'udp', data: {srcport: 40000, dstport: 161}}, {id: 'raw', data: {data: message}}])).packet
}

// RFC 3417 permits a long-form length where the short form would do: every TLV's length form is kept
// (hidden, per binding too), so such a message re-encodes as captured.
test('SNMP long-form lengths re-encode as captured', async (): Promise<void> => {
    for (const octets of [2, 3, 5]) {
        const binding: string = SnmpTLV('30', SnmpTLV('06', '2b06010201010100', octets) + SnmpTLV('05', '', octets), octets)
        const pdu: string = SnmpTLV('a0', SnmpTLV('02', '01', octets) + SnmpTLV('02', '00', octets) + SnmpTLV('02', '00', octets) + SnmpTLV('30', binding, octets), octets)
        const message: string = SnmpTLV('30', SnmpTLV('02', '01', octets) + SnmpTLV('04', Buffer.from('public').toString('hex'), octets) + pdu, octets)
        const snmp: CodecDecodeResult = Layer(await AssertRoundTrip(await SnmpPacket(message)), 'snmp')
        const data: any = snmp.data
        assert.strictEqual(data.community, 'public', `${octets} octets`)
        assert.strictEqual(data.variableBindings[0].oid, '1.3.6.1.2.1.1.1.0')
        assert.deepStrictEqual(data.variableBindings[0].encoding, {binding: octets, oid: octets, value: octets})
        assert.strictEqual(data.encoding.message, octets)
        assert.deepStrictEqual(snmp.errors, [])
    }
})

// SNMPv3 (RFC 3412): msgGlobalData, msgSecurityParameters and msgData follow msgVersion and are kept
// verbatim, so a v3 message (a discovery request here) is SNMP and re-encodes as captured.
test('SNMPv3 keeps the message after msgVersion verbatim and round-trips', async (): Promise<void> => {
    const globalData: string = SnmpTLV('30', SnmpTLV('02', '22e7a3b0', 1) + SnmpTLV('02', '00ffe3', 1) + SnmpTLV('04', '04', 1) + SnmpTLV('02', '03', 1), 1)
    const usm: string = SnmpTLV('04', SnmpTLV('30', SnmpTLV('04', '', 1) + SnmpTLV('02', '00', 1) + SnmpTLV('02', '00', 1) + SnmpTLV('04', '', 1) + SnmpTLV('04', '', 1) + SnmpTLV('04', '', 1), 1), 1)
    const scopedPdu: string = SnmpTLV('30', SnmpTLV('04', '', 1) + SnmpTLV('04', '', 1) + SnmpTLV('a0', SnmpTLV('02', '1df0e2c9', 1) + SnmpTLV('02', '00', 1) + SnmpTLV('02', '00', 1) + SnmpTLV('30', '', 1), 1), 1)
    const rest: string = globalData + usm + scopedPdu
    const snmp: CodecDecodeResult = Layer(await AssertRoundTrip(await SnmpPacket(SnmpTLV('30', SnmpTLV('02', '03', 1) + rest, 1))), 'snmp')
    assert.strictEqual((snmp.data as any).version, 3)
    assert.strictEqual((snmp.data as any).v3Message, rest)
    assert.deepStrictEqual(snmp.errors, [])
})

// A PDU Body is what decode keeps for a PDU other than the RFC 3416 ones (the v1 Trap): given with one of
// those types (the default get-request, say, its type left out), decode reads it field by field, so the
// form given does not come back
test('SNMP reports a PDU Body given with an RFC 3416 PDU type', async (): Promise<void> => {
    const decoded: CodecDecodeResult[] = await codec.decode(LoadPacket('snmp/v1-trap').buffer)
    const layers: any[] = decoded.map((layer: CodecDecodeResult): any => ({id: layer.id, data: structuredClone(layer.data)}))
    const snmp: number = layers.findIndex((layer: any): boolean => layer.id === 'snmp')
    const unchanged: any = await codec.encode(structuredClone(layers))
    assert.deepStrictEqual(unchanged.errors.filter((error: any): boolean => error.id === 'snmp' && error.severity !== 'info'), [])
    delete layers[snmp].data.pduType
    const leftOut: any = await codec.encode(layers)
    assert.deepStrictEqual(leftOut.errors.filter((error: any): boolean => error.id === 'snmp' && error.severity !== 'info').map((error: any): string => error.path), ['pduRaw'])
})
