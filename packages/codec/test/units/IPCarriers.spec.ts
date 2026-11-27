import {test} from 'node:test'
import assert from 'node:assert'
import {LoadPacket} from '../lib/Fixtures'
import {AssertRoundTrip, AssertLayers, codec} from '../lib/RoundTrip'
import {CodecDecodeResult} from '../../src/types/CodecDecodeResult'
import {CodecEncodeInput} from '../../src/types/CodecEncodeInput'
import {ConsistencyIssue, NextLayer} from '../../src/types/LayerGraph'

// Several headers share the IP protocol number namespace (ipproto) but run over one IP version only:
// ICMP over IPv4; ICMPv6, OSPFv3 and the IPv6 Hop-by-Hop header over IPv6 (Hop-by-Hop also directly
// after the IPv6 header). The editor graph lists a child only where it decodes back, and
// checkConsistency() reports one placed on a carrier it does not run over.

const IDS = (layers: NextLayer[]): string[] => layers.map((layer: NextLayer): string => layer.id)

const AH: CodecEncodeInput = {id: 'ah', data: {spi: 1, sequenceNumber: 1, icv: '00'.repeat(12)}}

test('the next-layer menu leaves out headers of the other IP version', (): void => {
    const underIPv4: string[] = IDS(codec.allowedNextLayers('ipv4'))
    for (const id of ['icmpv6', 'ospfv3', 'ipv6-hopopt']) assert.ok(!underIPv4.includes(id), `ipv4 must not offer ${id}`)
    assert.ok(underIPv4.includes('icmp') && underIPv4.includes('ospf'))
    const underIPv6: string[] = IDS(codec.allowedNextLayers('ipv6'))
    assert.ok(!underIPv6.includes('icmp'), 'ipv6 must not offer ICMP for IPv4')
    for (const id of ['icmpv6', 'ospfv3', 'ipv6-hopopt', 'ospf']) assert.ok(underIPv6.includes(id), `ipv6 offers ${id}`)
    //An extension header runs over IPv6, so its menu is IPv6's; Hop-by-Hop never follows one.
    const underHopByHop: string[] = IDS(codec.allowedNextLayers('ipv6-hopopt'))
    assert.ok(!underHopByHop.includes('icmp') && !underHopByHop.includes('ipv6-hopopt'))
    assert.ok(underHopByHop.includes('ospfv3') && underHopByHop.includes('icmpv6'))
})

test('under AH the menu follows the IP version given by the ancestors, and lists both without them', (): void => {
    const both: string[] = IDS(codec.allowedNextLayers('ah'))
    for (const id of ['icmp', 'icmpv6', 'ospfv3']) assert.ok(both.includes(id), `ah offers ${id} when the IP version is unknown`)
    assert.ok(!both.includes('ipv6-hopopt'), 'Hop-by-Hop directly follows the IPv6 header, never AH')
    const overIPv4: string[] = IDS(codec.allowedNextLayers('ah', {ancestors: ['eth', 'ipv4']}))
    assert.ok(overIPv4.includes('icmp') && !overIPv4.includes('icmpv6') && !overIPv4.includes('ospfv3'))
    const overIPv6: string[] = IDS(codec.allowedNextLayers('ah', {ancestors: ['eth', 'ipv6', 'ipv6-hopopt']}))
    assert.ok(!overIPv6.includes('icmp') && overIPv6.includes('icmpv6') && overIPv6.includes('ospfv3'))
})

test('childDiscriminator follows the menu, while encode still fills the field for an unusual carrier', async (): Promise<void> => {
    assert.strictEqual(codec.childDiscriminator('ipv4', 'ospfv3'), null)
    assert.deepStrictEqual(codec.childDiscriminator('ipv6', 'ospfv3'), {field: 'nxt', value: 89})
    assert.strictEqual(codec.childDiscriminator('ah', 'ospfv3', {ancestors: ['eth', 'ipv4']}), null)
    assert.deepStrictEqual(codec.childDiscriminator('ah', 'ospfv3', {ancestors: ['eth', 'ipv6']}), {field: 'nxt', value: 89})
    //A deliberately unusual stack can still be crafted: the IPv4 protocol is inferred as before.
    const {packet}: {packet: Buffer} = await codec.encode([{id: 'eth', data: {}}, {id: 'ipv4', data: {}}, {id: 'ospfv3', data: {}}])
    assert.strictEqual(packet[14 + 9], 89)
})

test('every header the menu offers under an IP stack, built from {}, decodes back as itself', async (): Promise<void> => {
    const stacks: string[][] = [['eth', 'ipv4'], ['eth', 'ipv6'], ['eth', 'ipv4', 'ah'], ['eth', 'ipv6', 'ah'], ['eth', 'ipv6', 'ipv6-hopopt'], ['eth', 'ipv6', 'ipv6-hopopt', 'ah']]
    const failures: string[] = []
    for (const stack of stacks) {
        for (const next of codec.allowedNextLayers(stack[stack.length - 1], {ancestors: stack.slice(0, -1)})) {
            if (next.id === 'raw' || next.id === 'trailer') continue
            const ids: string[] = [...stack, next.id]
            const inputs: CodecEncodeInput[] = ids.map((id: string): CodecEncodeInput => ({id: id, data: {}}))
            for (let i: number = 1; i < inputs.length; i++) {
                const discriminator: {field: string, value: string | number} | null = codec.childDiscriminator(ids[i - 1], ids[i], {ancestors: ids.slice(0, i - 1)})
                if (discriminator) inputs[i - 1].data[discriminator.field] = discriminator.value
            }
            const decoded: string[] = (await codec.decode((await codec.encode(inputs)).packet)).map((layer: CodecDecodeResult): string => layer.id)
            if (decoded.slice(0, ids.length).join('/') !== ids.join('/')) failures.push(`${ids.join('/')} re-decodes as ${decoded.join('/')}`)
            const issues: ConsistencyIssue[] = codec.checkConsistency(inputs)
            if (issues.length) failures.push(`${ids.join('/')}: ${issues.map((issue: ConsistencyIssue): string => issue.message).join('; ')}`)
        }
    }
    assert.deepStrictEqual(failures, [])
})

test('checkConsistency reports a header on a carrier it does not run over', (): void => {
    const carrier = (ids: string[]): ConsistencyIssue[] => codec.checkConsistency(ids.map((id: string): CodecEncodeInput => ({id: id, data: {}})))
        .filter((issue: ConsistencyIssue): boolean => issue.kind === 'carrier')
    const ospfv3OverIPv4: ConsistencyIssue[] = carrier(['eth', 'ipv4', 'ospfv3'])
    assert.deepStrictEqual(ospfv3OverIPv4.map((issue: ConsistencyIssue): any => ({index: issue.index, parentId: issue.parentId, childId: issue.childId, suggestion: issue.suggestion})), [{index: 1, parentId: 'ipv4', childId: 'ospfv3', suggestion: null}])
    assert.match(ospfv3OverIPv4[0].message, /IPv6/)
    assert.deepStrictEqual(carrier(['eth', 'ipv4', 'ah', 'ospfv3']).map((issue: ConsistencyIssue): string => issue.childId), ['ospfv3'])
    assert.deepStrictEqual(carrier(['eth', 'ipv4', 'icmpv6']).map((issue: ConsistencyIssue): string => issue.childId), ['icmpv6'])
    assert.deepStrictEqual(carrier(['eth', 'ipv6', 'icmp']).map((issue: ConsistencyIssue): string => issue.childId), ['icmp'])
    assert.deepStrictEqual(carrier(['eth', 'ipv6', 'ah', 'ipv6-hopopt']).map((issue: ConsistencyIssue): string => issue.childId), ['ipv6-hopopt'])
    assert.deepStrictEqual(carrier(['eth', 'ospfv3']).map((issue: ConsistencyIssue): string => issue.message.includes('没有 IP 层') ? 'no ip' : issue.message), ['no ip'])
    //The parent's discriminator as given is reported with the issue.
    const given: ConsistencyIssue[] = codec.checkConsistency([{id: 'eth', data: {}}, {id: 'ipv4', data: {protocol: 89}}, {id: 'ospfv3', data: {}}])
    assert.deepStrictEqual(given.map((issue: ConsistencyIssue): any => [issue.kind, issue.field, issue.actual]), [['carrier', 'protocol', 89]])
    for (const ids of [['eth', 'ipv6', 'ah', 'ospfv3'], ['eth', 'ipv4', 'ah', 'icmp'], ['eth', 'ipv6', 'ipv6-hopopt', 'icmpv6'], ['eth', 'ipv6', 'ospf']]) {
        assert.deepStrictEqual(carrier(ids), [], ids.join('/'))
    }
})

test('a discriminator issue says so in kind', (): void => {
    const issues: ConsistencyIssue[] = codec.checkConsistency([{id: 'eth', data: {}}, {id: 'ipv4', data: {protocol: 17}}, {id: 'tcp', data: {}}])
    assert.deepStrictEqual(issues.map((issue: ConsistencyIssue): string | undefined => issue.kind), ['discriminator'])
})

// ICMP, OSPF and NHRP behind AH or an IPv6 extension header: ICMP read only the IPv4 protocol field,
// and OSPF / NHRP took the bytes available from the layer right below, which behind AH has no length.
async function BehindAH(fixture: string, id: string): Promise<CodecDecodeResult[]> {
    const decoded: CodecDecodeResult[] = await codec.decode(LoadPacket(fixture).buffer)
    const index: number = decoded.findIndex((layer: CodecDecodeResult): boolean => layer.id === id)
    const inputs: CodecEncodeInput[] = decoded.map((layer: CodecDecodeResult): CodecEncodeInput => {
        const data: any = structuredClone(layer.data)
        if (layer.id === 'ipv4') { delete data.protocol; delete data.length; delete data.checksum }
        return {id: layer.id, data: data}
    })
    inputs.splice(index, 0, AH)
    return AssertRoundTrip((await codec.encode(inputs.slice(0, index + 2))).packet)
}

test('ICMP, OSPF and NHRP behind AH over IPv4 decode as themselves', async (): Promise<void> => {
    AssertLayers(await BehindAH('icmp/echo-reply', 'icmp'), ['eth', 'ipv4', 'ah', 'icmp'])
    AssertLayers(await BehindAH('ospf/hello', 'ospf'), ['eth', 'ipv4', 'ah', 'ospf'])
    AssertLayers(await BehindAH('nhrp/resolution-request', 'nhrp'), ['eth', 'ipv4', 'ah', 'nhrp'])
})

test('OSPF and NHRP behind AH or Hop-by-Hop over IPv6 decode as themselves; ICMP for IPv4 does not', async (): Promise<void> => {
    const ipv6: CodecEncodeInput = {id: 'ipv6', data: {sip: 'fe80::1', dip: 'ff02::5'}}
    for (const middle of [[AH], [{id: 'ipv6-hopopt', data: {}}], [{id: 'ipv6-hopopt', data: {}}, AH]]) {
        for (const id of ['ospf', 'nhrp']) {
            const {packet}: {packet: Buffer} = await codec.encode([{id: 'eth', data: {}}, ipv6, ...middle, {id: id, data: {}}])
            const ids: string[] = ['eth', 'ipv6', ...middle.map((layer: CodecEncodeInput): string => layer.id), id]
            AssertLayers((await AssertRoundTrip(packet)).slice(0, ids.length), ids)
        }
    }
    const {packet}: {packet: Buffer} = await codec.encode([{id: 'eth', data: {}}, ipv6, AH, {id: 'icmp', data: {}}])
    assert.ok(!(await codec.decode(packet)).some((layer: CodecDecodeResult): boolean => layer.id === 'icmp'), 'ICMP is for IPv4')
})
