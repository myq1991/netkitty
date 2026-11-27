import {test} from 'node:test'
import assert from 'node:assert'
import {AllPacketFixtureNames, LoadPacket} from '../lib/Fixtures'
import {codec} from '../lib/RoundTrip'
import {CodecDecodeResult} from '../../src/types/CodecDecodeResult'
import {CodecEncodeInput} from '../../src/types/CodecEncodeInput'
import {CodecSchema} from '../../src/types/CodecSchema'

/**
 * A layer an editor adds with nothing filled in must re-open as that layer. Every registered header is
 * built from {} under its usual parent stack, and decoding the result must yield the same layer id at
 * the same position: the signature fields match() checks (magic numbers, versions, message types)
 * default to values match() accepts.
 *
 * The parent stack is the shortest one the header appears under in the fixture corpus, or else the
 * shortest route to it through the demux graph (allowedNextLayers). Every parent is built from {} as
 * well, with the discriminator childDiscriminator names for the next layer set, as an editor would.
 */

type Stack = string[]

const EMPTY: string = 'an empty message writes no bytes'

/**
 * Headers that do not re-decode as themselves when built from {}. Keyed by layer id; each entry says why.
 */
const NOT_REBUILT_FROM_DEFAULTS: {[id: string]: string} = {
    //Nothing is written: a free-form message, text or binary, has no bytes to default, and no bytes
    //are an empty transport payload.
    'raw': 'no bytes to carry',
    'bsap': EMPTY,
    'collectd': EMPTY,
    'finger': EMPTY,
    'ftp': EMPTY,
    'gelf': EMPTY,
    'git': EMPTY,
    'gopher': EMPTY,
    'http': EMPTY,
    'ident': EMPTY,
    'imap': EMPTY,
    'irc': EMPTY,
    'lpd': EMPTY,
    'megaco': EMPTY,
    'memcached': EMPTY,
    'mgcp': EMPTY,
    'nats': EMPTY,
    'nntp': EMPTY,
    'pop3': EMPTY,
    'redis': EMPTY,
    'rfb': EMPTY,
    'rlogin': EMPTY,
    'rsync': EMPTY,
    'rtsp': EMPTY,
    'sip': EMPTY,
    'smtp': EMPTY,
    'ssdp': EMPTY,
    'statsd': EMPTY,
    'stomp': EMPTY,
    'syslog': EMPTY,
    'telnet': EMPTY,
    'teredo': EMPTY,
    'whois': EMPTY,
    'wsdiscovery': EMPTY,
    'xmpp': EMPTY,
    'lldp': 'an empty TLV list writes no bytes',
    'mpls': 'an empty label stack writes no bytes',
    //Bytes are written, but match() needs content an empty message has no single value for.
    'dhcpfo': 'an empty message writes length and type only; match() needs the 8-octet header, whose rest is in the free-form payload',
    'lisp': 'an empty message writes the type octet only; match() needs 4 octets',
    'pgsql': 'a left-out messageType means a startup message, whose protocol version is in the free-form body',
    'socks5': 'an empty message writes the version octet only; every SOCKS5 message has at least 2',
    'ssh': 'a binary packet has no signature; match() needs at least 4 octets of padding, which an empty packet lacks',
    //The demux hint for tcp → smb1 is port 139, where NBSS claims the bytes first; on port 445 it re-decodes.
    'smb1': 'childDiscriminator hints tcp port 139, where NBSS claims the session header first',
    //Decode places a trailer only after a length field that ends before the bytes do; a trailer built
    //from {} carries no bytes.
    'trailer': 'no bytes to carry'
}

/**
 * Parent stacks for headers no fixture carries, where the shortest demux route is not one they run on.
 * Keyed by layer id; each entry gives the stack and why.
 */
const PARENT_STACKS: {[id: string]: {stack: Stack, reason: string}} = {
    //ipproto 89 is shared by IPv4 and IPv6, so the demux graph lists ospfv3 under ipv4 too.
    'ospfv3': {stack: ['eth', 'ipv6', 'ospfv3'], reason: 'OSPFv3 runs over IPv6 only, and no capture carries it'}
}

// The shortest parent stack each header appears under in the fixture corpus.
async function fixtureStacks(): Promise<Map<string, Stack>> {
    const stacks: Map<string, Stack> = new Map()
    for (const name of AllPacketFixtureNames()) {
        const ids: Stack = (await codec.decode(LoadPacket(name).buffer)).map((layer: CodecDecodeResult): string => layer.id)
        ids.forEach((id: string, i: number): void => {
            const existing: Stack | undefined = stacks.get(id)
            if (!existing || existing.length > i + 1) stacks.set(id, ids.slice(0, i + 1))
        })
    }
    return stacks
}

// The shortest route from eth to each header through the demux graph.
function demuxStacks(): Map<string, Stack> {
    const stacks: Map<string, Stack> = new Map([['eth', ['eth']]])
    const queue: string[] = ['eth']
    while (queue.length) {
        const parent: string = queue.shift()!
        for (const next of codec.allowedNextLayers(parent)) {
            if (stacks.has(next.id)) continue
            stacks.set(next.id, [...stacks.get(parent)!, next.id])
            queue.push(next.id)
        }
    }
    return stacks
}

// Build the stack from {} (each parent pointed at the next layer) and return the re-decoded layer ids.
async function buildAndDecode(stack: Stack): Promise<string[]> {
    const inputs: CodecEncodeInput[] = stack.map((id: string): CodecEncodeInput => ({id: id, data: {}}))
    for (let i: number = 1; i < stack.length; i++) {
        const discriminator: {field: string, value: string | number} | null = codec.childDiscriminator(stack[i - 1], stack[i])
        if (discriminator) inputs[i - 1].data[discriminator.field] = discriminator.value
    }
    try {
        return (await codec.decode((await codec.encode(inputs)).packet)).map((layer: CodecDecodeResult): string => layer.id)
    } catch (e) {
        return [`encode threw: ${(e as Error).message}`]
    }
}

test('every header built from {} under its usual parent stack re-decodes as itself', async (): Promise<void> => {
    const fromFixtures: Map<string, Stack> = await fixtureStacks()
    const fromDemux: Map<string, Stack> = demuxStacks()
    const failures: string[] = []
    const excepted: Set<string> = new Set()
    for (const id of codec.CODEC_SCHEMAS.map((codecSchema: CodecSchema): string => codecSchema.id)) {
        const stack: Stack | undefined = fromFixtures.get(id) ?? PARENT_STACKS[id]?.stack ?? fromDemux.get(id)
        if (!stack) {
            failures.push(`${id}: no parent stack in the fixtures or the demux graph`)
            continue
        }
        const decoded: string[] = await buildAndDecode(stack)
        if (decoded[stack.length - 1] === id) continue
        if (NOT_REBUILT_FROM_DEFAULTS[id]) excepted.add(id)
        else failures.push(`${id}: ${stack.join('/')} re-decodes as ${decoded.join('/')}`)
    }
    const stale: string[] = Object.keys(NOT_REBUILT_FROM_DEFAULTS).filter((id: string): boolean => !excepted.has(id)).sort()
    assert.deepStrictEqual(failures, [], `header(s) built from {} do not re-decode as themselves — give the signature fields match() checks a default:\n  ${failures.join('\n  ')}`)
    assert.deepStrictEqual(stale, [], `NOT_REBUILT_FROM_DEFAULTS entries that now re-decode — remove them:\n  ${stale.join('\n  ')}`)
    const covered: string[] = Object.keys(PARENT_STACKS).filter((id: string): boolean => fromFixtures.has(id)).sort()
    assert.deepStrictEqual(covered, [], `PARENT_STACKS entries a fixture now covers — remove them:\n  ${covered.join('\n  ')}`)
})
