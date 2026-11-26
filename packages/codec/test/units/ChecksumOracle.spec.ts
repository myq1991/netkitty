import {test} from 'node:test'
import assert from 'node:assert'
import {AllPacketFixtureNames, LoadPacket} from '../lib/Fixtures'
import {codec} from '../lib/RoundTrip'
import {tsharkAvailable, tsharkFields} from '../lib/Tshark'
import {CodecDecodeResult} from '../../src/types/CodecDecodeResult'
import {CodecEncodeInput} from '../../src/types/CodecEncodeInput'
import {CodecEncodeResult} from '../../src/types/CodecEncodeResult'
import {CodecErrorInfo} from '../../src/types/CodecErrorInfo'

/**
 * tshark as an independent oracle for the checksums encode computes. For every fixture, each
 * IPv4 / TCP / UDP checksum is left out and re-encoded, and the value encode computes must equal the
 * checksum tshark calculates for the captured frame. Unlike the capture-reproduction gate in
 * SchemaAnnotations.spec, this also holds for captures whose stored checksum is not the real one
 * (loopback captures with checksum offload carry only the pseudo-header partial sum; synthetic
 * fixtures carry placeholders).
 */

type Checked = {layer: string, tsharkCalculated: string, pref: string}

const CHECKED: Checked[] = [
    {layer: 'ipv4', tsharkCalculated: 'ip.checksum_calculated', pref: 'ip.check_checksum:TRUE'},
    {layer: 'tcp', tsharkCalculated: 'tcp.checksum_calculated', pref: 'tcp.check_checksum:TRUE'},
    {layer: 'udp', tsharkCalculated: 'udp.checksum_calculated', pref: 'udp.check_checksum:TRUE'}
]

/**
 * `<fixture> · <layer>` cases where encode legitimately computes a different value from tshark, each
 * with the reason.
 */
const EXPECTED_DIFFERENCES: {[fixtureLayer: string]: string} = {
    //The frame carries 2 bytes of Ethernet padding after the datagram. IPv4 does not bound its payload
    //by Total Length yet (a todo in RoundTrip.spec), so the padding decodes as data after UDP and a
    //left-out UDP checksum covers it.
    'udp/baseline · udp': 'Ethernet padding is decoded as UDP payload (IPv4 payload not bounded by Total Length)'
}

test('left-out IPv4 / TCP / UDP checksums equal the checksum tshark calculates', {skip: !tsharkAvailable() && 'tshark not available'}, async (): Promise<void> => {
    const names: string[] = AllPacketFixtureNames()
    const buffers: Buffer[] = names.map((name: string): Buffer => LoadPacket(name).buffer)
    const oracle: {[field: string]: string[]}[] = tsharkFields(buffers, CHECKED.map((checked: Checked): string => checked.tsharkCalculated), CHECKED.map((checked: Checked): string => checked.pref))
    assert.strictEqual(oracle.length, names.length, 'tshark returned one row per fixture')
    const failures: string[] = []
    const seen: {[layer: string]: number} = {}
    for (let n: number = 0; n < names.length; n++) {
        const decoded: CodecDecodeResult[] = await codec.decode(buffers[n])
        for (const checked of CHECKED) {
            const indexes: number[] = decoded.map((layer: CodecDecodeResult, i: number): number => (layer.id === checked.layer ? i : -1)).filter((i: number): boolean => i >= 0)
            const expected: string[] = oracle[n][checked.tsharkCalculated]
            //tshark also counts headers quoted inside ICMP errors, and skips a UDP checksum of 0; only
            //compare when both sides see the same layers.
            if (!indexes.length || indexes.length !== expected.length) continue
            for (let k: number = 0; k < indexes.length; k++) {
                const key: string = `${names[n]} · ${checked.layer}`
                const layers: CodecEncodeInput[] = decoded.map((layer: CodecDecodeResult): CodecEncodeInput => ({id: layer.id, data: JSON.parse(JSON.stringify(layer.data))}))
                delete (layers[indexes[k]].data as any).checksum
                const redecoded: CodecDecodeResult[] = await codec.decode((await codec.encode(layers)).packet)
                const computed: unknown = redecoded[indexes[k]] ? (redecoded[indexes[k]].data as any).checksum : undefined
                //UDP sends a computed 0x0000 as 0xFFFF (RFC 768); tshark reports the raw 0x0000.
                const oracleValue: number = parseInt(expected[k], 16)
                const matches: boolean = computed === oracleValue || (checked.layer === 'udp' && oracleValue === 0 && computed === 0xFFFF)
                seen[checked.layer] = (seen[checked.layer] ?? 0) + 1
                if (matches === !!EXPECTED_DIFFERENCES[key]) failures.push(`${key}${indexes.length > 1 ? ` #${k + 1}` : ''}: encode ${JSON.stringify(computed)}, tshark ${expected[k]}${matches ? ' (listed as an expected difference, now matches)' : ''}`)
            }
        }
    }
    for (const checked of CHECKED) assert.ok((seen[checked.layer] ?? 0) > 20, `expected many ${checked.layer} checksums compared, got ${seen[checked.layer] ?? 0}`)
    assert.deepStrictEqual(failures, [], `computed checksum differs from tshark:\n  ${failures.join('\n  ')}`)
})

// UDP and TCP whose pseudo-header IP layer is not directly beneath them: behind an IPv4 AH, behind an
// IPv6 Hop-by-Hop header. Built with every length and checksum left out; tshark must call the
// transport checksum good.
const STACKS: {name: string, layers: CodecEncodeInput[], field: string}[] = [
    {name: 'ipv4/ah/udp', field: 'udp.checksum.status', layers: [
        {id: 'eth', data: {dmac: '02:00:00:00:00:02', smac: '02:00:00:00:00:01'}},
        {id: 'ipv4', data: {sip: '10.0.0.1', dip: '10.0.0.2', ttl: 64}},
        {id: 'ah', data: {spi: 1, sequenceNumber: 1, icv: '000000000000000000000000'}},
        {id: 'udp', data: {srcport: 1000, dstport: 2000}},
        {id: 'raw', data: {data: '68656c6c6f'}}
    ]},
    {name: 'ipv6/hopopt/udp', field: 'udp.checksum.status', layers: [
        {id: 'eth', data: {dmac: '02:00:00:00:00:02', smac: '02:00:00:00:00:01'}},
        {id: 'ipv6', data: {sip: '2001:db8::1', dip: '2001:db8::2', hlim: 64}},
        {id: 'ipv6-hopopt', data: {options: [{type: 1, data: '00000000'}]}},
        {id: 'udp', data: {srcport: 1000, dstport: 2000}},
        {id: 'raw', data: {data: '68656c6c6f'}}
    ]},
    {name: 'ipv6/hopopt/tcp', field: 'tcp.checksum.status', layers: [
        {id: 'eth', data: {dmac: '02:00:00:00:00:02', smac: '02:00:00:00:00:01'}},
        {id: 'ipv6', data: {sip: '2001:db8::1', dip: '2001:db8::2', hlim: 64}},
        {id: 'ipv6-hopopt', data: {options: [{type: 1, data: '00000000'}]}},
        {id: 'tcp', data: {srcport: 1000, dstport: 2000, seq: 1, flags: {syn: true}, window: 1024}}
    ]}
]

test('a transport checksum behind AH or an IPv6 extension header is computed over the nearest IP layer', {skip: !tsharkAvailable() && 'tshark not available'}, async (): Promise<void> => {
    const packets: Buffer[] = []
    for (const stack of STACKS) {
        const encoded: CodecEncodeResult = await codec.encode(stack.layers)
        assert.deepStrictEqual(encoded.errors.filter((error: CodecErrorInfo): boolean => error.severity !== 'info'), [], `${stack.name}: no warnings or errors`)
        packets.push(encoded.packet)
    }
    const rows: {[field: string]: string[]}[] = tsharkFields(packets, ['udp.checksum.status', 'tcp.checksum.status', 'frame.protocols'], ['udp.check_checksum:TRUE', 'tcp.check_checksum:TRUE'])
    STACKS.forEach((stack: {name: string, field: string}, i: number): void => {
        //Checksum status 1 is "good".
        assert.deepStrictEqual(rows[i][stack.field], ['1'], `${stack.name} (${rows[i]['frame.protocols'].join(',')}): tshark checksum status`)
    })
})
