import {test} from 'node:test'
import assert from 'node:assert'
import {isDeepStrictEqual} from 'node:util'
import {AllPacketFixtureNames, LoadPacket} from '../lib/Fixtures'
import {Codec} from '../../src/Codec'
import {CodecDecodeResult} from '../../src/types/CodecDecodeResult'
import {CodecEncodeInput} from '../../src/types/CodecEncodeInput'
import {CodecEncodeResult} from '../../src/types/CodecEncodeResult'
import {CodecErrorInfo} from '../../src/types/CodecErrorInfo'
import {CodecSchema} from '../../src/types/CodecSchema'
import {NextLayer, ConsistencyIssue} from '../../src/types/LayerGraph'
import {tsharkAvailable, tsharkFields} from '../lib/Tshark'

/**
 * A length, count or checksum that is given is written as given, so an inconsistent frame can still be
 * crafted; encode reports a warning at that field when the value differs from the one it calculates for
 * what is written (the value it writes when the field is left out).
 *
 * The schema drives the check: every autoCalculated field of every fixture and of every layer-graph edge
 * built from defaults is changed and re-encoded, and encode must warn at that field's path.
 */

const codec: Codec = new Codec()
const SCHEMAS: {[id: string]: any} = Object.fromEntries(codec.CODEC_SCHEMAS.map((codecSchema: CodecSchema): [string, any] => [codecSchema.id, codecSchema.schema]))

type Layers = CodecEncodeInput[]

type Source = {name: string, packet: Buffer}

type AutoField = {path: string, schemaPath: string, schema: any}

//Fields that select the next layer, not a length of what is written: an explicit value wins, and
//checkConsistency() reports one that does not route to the next layer. GELF's form selects the encoding.
const SELECTORS: Set<string> = new Set([
    'eth.etherType', 'vlan.etherType', 'hsr.etherType', 'snap.etherType', 'snap.oui', 'ipv4.protocol', 'ipv6.nxt',
    'ipv6-hopopt.nxt', 'ah.nxt', 'gre.protocolType', 'geneve.protocolType', 'gelf.form', 'gtp.msgType'
])

//A DNS name's raw form is its wire bytes, not a length: it is written while it still stands for the value
//(see "a DNS name is written from its value once its raw form no longer stands for it")
const NAME_RAW: RegExp = /^(dns|mdns|llmnr|nbns)\..*name\.raw$/

//Occurrences that cannot warn: the field and the sources (fixture names, `edge …`) it cannot warn in, with why
const CANNOT_WARN: {field: string, sources: RegExp, why: string}[] = [
    {field: 'IEC104_I_Frame.numberOfObject', sources: /^iec104\/i-frame-unknown-typeid$/, why: 'type id 200 has no element layout: its objects are kept unparsed, there is nothing to count'},
    {field: 'icmp.checksum', sources: /^ipv4\/fragment-(first|last)$/, why: 'an IPv4 fragment carries part of the datagram the checksum covers'},
    {field: 'pim.checksum', sources: /^ipv4\/bogus-ihl4$/, why: 'its IPv4 header has a fragment offset: an IPv4 fragment carries part of the datagram'},
    {field: 'dccp.dataOffset', sources: /^dccp\/request$/, why: 'the octets between the options and the payload are DCCP Padding options (RFC 4340 5.8), so the header is as long as given'},
    {field: 'memcached.totalBodyLength', sources: /^(memcached\/get|edge .*\/memcached)$/, why: 'a text command: the field is not on the wire'},
    {field: 'ssh.packetLength', sources: /^(ssh\/ident|edge .*\/ssh)$/, why: 'an identification line: the field is not on the wire'}
]

function cannotWarn(source: string, field: string): boolean {
    return CANNOT_WARN.some((entry: {field: string, sources: RegExp, why: string}): boolean => entry.field === field && entry.sources.test(source))
}

function branches(schema: any): any[] {
    return schema ? [schema, ...(schema.anyOf || []), ...(schema.oneOf || []), ...(schema.allOf || [])] : []
}

//The autoCalculated fields present in `data`, at their concrete paths
function autoFields(schema: any, data: any, path: string = '', schemaPath: string = '', out: AutoField[] = []): AutoField[] {
    if (!schema || data === undefined || data === null) return out
    const own: any = branches(schema).find((branch: any): boolean => !!branch.autoCalculated)
    if (own && path) out.push({path: path, schemaPath: schemaPath, schema: own})
    if (Array.isArray(data)) {
        data.forEach((item: any, index: number): void => {
            const items: any = branches(schema).map((branch: any): any => branch.items).find((found: any): boolean => !!found && !Array.isArray(found))
            if (items) autoFields(items, item, `${path}[${index}]`, `${schemaPath}[]`, out)
        })
        return out
    }
    if (typeof data !== 'object') return out
    for (const [key, value] of Object.entries(data)) {
        const property: any = branches(schema).map((branch: any): any => branch.properties ? branch.properties[key] : undefined).find((found: any): boolean => !!found)
        if (property) autoFields(property, value, path ? `${path}.${key}` : key, schemaPath ? `${schemaPath}.${key}` : key, out)
    }
    return out
}

function pathKeys(path: string): (string | number)[] {
    return path.split(/\.|(?=\[)/).map((key: string): string | number => key.startsWith('[') ? Number(key.slice(1, -1)) : key)
}

function getPath(data: any, path: string): any {
    return pathKeys(path).reduce((node: any, key: string | number): any => node === undefined || node === null ? node : node[key], data)
}

function setPath(data: any, path: string, value: unknown): void {
    const keys: (string | number)[] = pathKeys(path)
    const last: string | number = keys.pop()!
    keys.reduce((node: any, key: string | number): any => node[key], data)[last] = value
}

//A different value of the same kind: a number one up (one down at the maximum), hex with its last bit
//flipped, padding one octet longer
function changed(value: unknown, schema: any, field: string): unknown {
    if (/padding$/.test(field)) return `${typeof value === 'string' ? value : ''}00`
    if (typeof value === 'number') {
        const maximum: number = typeof schema.maximum === 'number' ? schema.maximum : Number.MAX_SAFE_INTEGER
        const minimum: number = typeof schema.minimum === 'number' ? schema.minimum : 0
        if (value + 1 <= maximum) return value + 1
        return value - 1 >= minimum ? value - 1 : undefined
    }
    if (typeof value === 'string' && /^([0-9a-fA-F]{2})+$/.test(value)) {
        const octets: Buffer = Buffer.from(value, 'hex')
        octets[octets.length - 1] ^= 1
        return octets.toString('hex')
    }
    return undefined
}

//Every editor edge (allowedNextLayers with ancestors, from eth), each layer built from {} with the
//discriminator for the next one set, as an editor adds layers
function editorStacks(): string[][] {
    const route: Map<string, string[]> = new Map([['eth', ['eth']]])
    const queue: string[] = ['eth']
    while (queue.length) {
        const parent: string = queue.shift()!
        for (const next of codec.allowedNextLayers(parent, {ancestors: route.get(parent)!.slice(0, -1)})) {
            if (next.id === 'raw' || next.id === 'trailer' || route.has(next.id)) continue
            route.set(next.id, [...route.get(parent)!, next.id])
            queue.push(next.id)
        }
    }
    const stacks: string[][] = []
    for (const [parent, ids] of route) {
        for (const next of codec.allowedNextLayers(parent, {ancestors: ids.slice(0, -1)})) {
            if (next.id !== 'raw' && next.id !== 'trailer') stacks.push([...ids, next.id])
        }
    }
    return stacks
}

function defaultInputs(stack: string[]): Layers {
    const inputs: Layers = stack.map((id: string): CodecEncodeInput => ({id: id, data: id === 'ipv4' ? {sip: '10.0.0.1', dip: '10.0.0.2'} : {}}))
    for (let i: number = 1; i < stack.length; i++) {
        const next: NextLayer | undefined = codec.allowedNextLayers(stack[i - 1], {ancestors: stack.slice(0, i - 1)}).find((layer: NextLayer): boolean => layer.id === stack[i])
        if (next && next.discriminator && next.discriminator.field) (inputs[i - 1].data as any)[next.discriminator.field] = next.discriminator.value
    }
    return inputs
}

const TCP: Layers = [{id: 'eth', data: {}}, {id: 'ipv4', data: {sip: '10.0.0.1', dip: '10.0.0.2'}}]

function overTCP(port: number, layer: CodecEncodeInput): Layers {
    return [...TCP, {id: 'tcp', data: {srcport: 40000, dstport: port}}, layer]
}

//Shapes neither a fixture nor a layer built from defaults has
const CONSTRUCTED: {name: string, layers: () => Promise<Layers>}[] = [
    {name: 'l2tp with an offset pad', layers: async (): Promise<Layers> => {
        const layers: Layers = (await codec.decode(LoadPacket('l2tp/control-sccrq').buffer)).map((layer: CodecDecodeResult): CodecEncodeInput => ({id: layer.id, data: layer.data}))
        ;(layers[3].data as any).flags.offset = true
        ;(layers[3].data as any).offsetPad = 'aabb'
        for (const layer of layers) for (const field of ['length', 'checksum', 'offsetSize']) delete (layer.data as any)[field]
        return layers
    }},
    {name: 'ssh binary packet', layers: async (): Promise<Layers> => overTCP(22, {id: 'ssh', data: {isIdentification: false, paddingLength: 6, data: 'aabbccddeeff0011223344'}})},
    {name: 'memcached binary request', layers: async (): Promise<Layers> => overTCP(11211, {id: 'memcached', data: {isBinary: true, magic: 128, opcode: 0, keyLength: 3, extrasLength: 0, dataType: 0, status: 0, opaque: 0, cas: '0000000000000000', body: '666f6f'}})},
    {name: 'gre with a checksum', layers: async (): Promise<Layers> => [...TCP.slice(0, 2), {id: 'gre', data: {flags: {checksum: true}}}, {id: 'ipv4', data: {sip: '1.1.1.1', dip: '2.2.2.2'}}, {id: 'udp', data: {srcport: 1, dstport: 2}}, {id: 'raw', data: {data: 'aabbcc'}}]},
    {name: 'rtp with an extension header', layers: async (): Promise<Layers> => [...TCP.slice(0, 2), {id: 'udp', data: {srcport: 5004, dstport: 5004}}, {id: 'rtp', data: {payloadType: 0, extension: true, extensionHeader: {profile: 1, data: 'aabbccddeeff0011'}}}]}
]

async function sources(): Promise<Source[]> {
    const list: Source[] = AllPacketFixtureNames().map((name: string): Source => ({name: name, packet: LoadPacket(name).buffer}))
    for (const stack of editorStacks()) list.push({name: `edge ${stack.join('/')}`, packet: (await codec.encode(defaultInputs(stack))).packet})
    for (const constructed of CONSTRUCTED) list.push({name: constructed.name, packet: (await codec.encode(await constructed.layers())).packet})
    return list
}

function warnsAt(result: CodecEncodeResult, id: string, path: string): boolean {
    return result.errors.some((error: CodecErrorInfo): boolean => error.id === id && error.path === path && error.severity !== 'info')
}

//What is wrong with the given-differs warning at `path`, if anything: it carries the code, the value given and
//the one calculated, of the field's type (a number or a string, never a bigint), and passes through JSON
function detailsProblem(result: CodecEncodeResult, id: string, path: string, given: unknown, layerIndex: number): string | undefined {
    let json: string
    try {
        json = JSON.stringify(result.errors)
    } catch (e) {
        return `errors do not pass through JSON: ${(e as Error).message}`
    }
    if (!isDeepStrictEqual(JSON.parse(json), result.errors)) return 'errors do not pass through JSON unchanged'
    const warning: CodecErrorInfo | undefined = result.errors.find((error: CodecErrorInfo): boolean => error.id === id && error.path === path && error.severity !== 'info')
    if (!warning) return 'no warning'
    if (warning.layerIndex !== layerIndex) return `layerIndex ${warning.layerIndex}, not ${layerIndex}`
    if (warning.code !== 'GIVEN_DIFFERS') return `code ${warning.code} (${warning.message})`
    if (warning.given !== given) return `given ${JSON.stringify(warning.given)}, not ${JSON.stringify(given)}`
    if (typeof warning.calculated !== typeof given) return `calculated ${JSON.stringify(warning.calculated)} is not a ${typeof given}`
    if (typeof warning.tcpContinuation !== 'boolean') return 'tcpContinuation is not a boolean'
    return undefined
}

test('a given length, count or checksum that differs from what is written is reported at its path', async (): Promise<void> => {
    const missed: string[] = []
    const malformed: string[] = []
    const exercised: Set<string> = new Set()
    let checks: number = 0
    for (const source of await sources()) {
        const decoded: CodecDecodeResult[] = await codec.decode(source.packet)
        const layers: Layers = decoded.map((layer: CodecDecodeResult): CodecEncodeInput => ({id: layer.id, data: layer.data}))
        const baseline: CodecEncodeResult = await codec.encode(structuredClone(layers))
        assert.ok(baseline.packet.equals(source.packet), `${source.name} re-encodes byte for byte`)
        for (let i: number = 0; i < layers.length; i++) {
            for (const field of autoFields(SCHEMAS[layers[i].id], layers[i].data)) {
                const key: string = `${layers[i].id}.${field.schemaPath}`
                if (SELECTORS.has(key) || NAME_RAW.test(key)) continue
                //Already inconsistent in this packet (and reported so): changing it proves nothing
                if (warnsAt(baseline, layers[i].id, field.path)) continue
                const value: unknown = changed(getPath(layers[i].data, field.path), field.schema, key)
                if (value === undefined) continue
                const edited: Layers = structuredClone(layers)
                setPath(edited[i].data, field.path, value)
                let result: CodecEncodeResult
                try {
                    result = await codec.encode(edited)
                } catch (e) {
                    continue
                }
                checks++
                if (warnsAt(result, layers[i].id, field.path)) {
                    exercised.add(key)
                    const problem: string | undefined = detailsProblem(result, layers[i].id, field.path, value, i)
                    if (problem) malformed.push(`${source.name} · ${layers[i].id}.${field.path}: ${problem}`)
                } else if (!cannotWarn(source.name, key)) missed.push(`${source.name} · ${layers[i].id}.${field.path} = ${JSON.stringify(value)}`)
            }
        }
    }
    assert.ok(checks > 1000, `expected many checks, only ran ${checks}`)
    assert.deepStrictEqual(missed, [], `given value(s) that differ from what is written, not reported:\n  ${missed.join('\n  ')}`)
    assert.deepStrictEqual([...new Set(malformed.map((entry: string): string => entry.replace(/^.* · /, '').replace(/\[\d+\]/g, '[]')))].length ? malformed.slice(0, 40) : [], [], 'warnings without the code, the two values or the layer index')
    const annotated: string[] = []
    for (const [id, schema] of Object.entries(SCHEMAS)) {
        const walk: (node: any, path: string) => void = (node: any, path: string): void => {
            for (const branch of branches(node)) {
                if (branch.autoCalculated && path) annotated.push(`${id}.${path}`)
                if (branch.properties) for (const [key, property] of Object.entries(branch.properties)) walk(property, path ? `${path}.${key}` : key)
                if (branch.items && !Array.isArray(branch.items)) walk(branch.items, `${path}[]`)
            }
        }
        walk(schema, '')
    }
    const unexercised: string[] = [...new Set(annotated)].filter((key: string): boolean => !SELECTORS.has(key) && !NAME_RAW.test(key) && !exercised.has(key))
    assert.deepStrictEqual(unexercised, [], `autoCalculated field(s) no packet here exercises — add one to CONSTRUCTED:\n  ${unexercised.join('\n  ')}`)
})

test('editor layers built from defaults encode with no warning and decode with no error', async (): Promise<void> => {
    const problems: string[] = []
    for (const stack of editorStacks()) {
        const result: CodecEncodeResult = await codec.encode(defaultInputs(stack))
        const warnings: string[] = result.errors.filter((error: CodecErrorInfo): boolean => error.severity !== 'info').map((error: CodecErrorInfo): string => `${error.id}.${error.path}: ${error.message}`)
        if (warnings.length) problems.push(`${stack.join('/')} encode: ${warnings.join('; ')}`)
        const decoded: CodecDecodeResult[] = await codec.decode(result.packet)
        const errors: string[] = decoded.flatMap((layer: CodecDecodeResult): string[] => layer.errors.map((error: CodecErrorInfo): string => `${layer.id}.${error.path}: ${error.message}`))
        if (errors.length) problems.push(`${stack.join('/')} decode: ${errors.join('; ')}`)
    }
    assert.deepStrictEqual(problems, [])
})

async function goose(allData: any[]): Promise<CodecEncodeResult> {
    return codec.encode([{id: 'eth', data: {}}, {id: 'goose', data: {appid: 1, goosePdu: {gocbRef: 'LD0/LLN0$GO$gcb01', timeAllowedtoLive: 2000, datSet: 'LD0/LLN0$DataSet01', goID: 'gcb01', t: '0', stNum: 1, sqNum: 0, simulation: false, confRev: 1, ndsCom: false, numDatSetEntries: allData.length, allData: allData}}}])
}

test('a GOOSE Unknown item whose tag is not one BER identifier is written as given and reported', async (): Promise<void> => {
    const written: (result: CodecEncodeResult) => string = (result: CodecEncodeResult): string => {
        const packet: Buffer = result.packet
        return packet.subarray(packet.indexOf(Buffer.from('8a0102', 'hex')) + 3).toString('hex')
    }
    for (const [tag, allData, warning] of [
        ['01', 'ab060101aa850105', undefined],
        ['1f02', 'ab071f0201aa850105', undefined],
        ['0102', 'ab07010201aa850105', 'allData[0].tag: Tag 0102 is not one BER identifier: the identifier ends after its first octet, 01; written as given, the item does not decode back as given'],
        ['0001', 'ab07000101aa850105', 'allData[0].tag: Tag 0001 is not one BER identifier: the identifier ends after its first octet, 00; written as given, the item does not decode back as given'],
        ['1f', 'ab061f01aa850105', 'allData[0].tag: Tag 1f is not one BER identifier: the identifier continues past its last octet; written as given, the item does not decode back as given'],
        ['1f80', 'ab071f8001aa850105', 'allData[0].tag: Tag 1f80 is not one BER identifier: the identifier continues past its last octet; written as given, the item does not decode back as given'],
        ['1f0280', 'ab081f028001aa850105', 'allData[0].tag: Tag 1f0280 is not one BER identifier: the identifier ends after octet 2, 1f02; written as given, the item does not decode back as given'],
        ['a2', 'ab06a201aa850105', 'allData[0].value: Tag a2 marks a constructed element, but the value is not a series of BER elements (no BER element can be read at offset 0); written as given, the goosePdu decodes as raw']
    ] as [string, string, string | undefined][]) {
        const result: CodecEncodeResult = await goose([{dataType: 'Unknown', tag: tag, value: 'aa'}, {dataType: 'INT8', value: 5}])
        assert.strictEqual(written(result), allData, `tag ${tag}: written as given`)
        const warnings: string[] = result.errors.filter((error: CodecErrorInfo): boolean => error.severity === 'warning').map((error: CodecErrorInfo): string => `${error.path.replace('goosePdu.', '')}: ${error.message}`)
        assert.deepStrictEqual(warnings, warning ? [warning] : [], `tag ${tag}`)
    }
    //A constructed Unknown item holding BER elements is fine
    const nested: CodecEncodeResult = await goose([{dataType: 'Unknown', tag: 'a5', value: '850105'}])
    assert.deepStrictEqual(nested.errors.filter((error: CodecErrorInfo): boolean => error.severity === 'warning'), [])
})

test('GOOSE numDatSetEntries and SV noASDU that differ from the items written are reported', async (): Promise<void> => {
    const entries: CodecEncodeResult = await codec.encode([{id: 'eth', data: {}}, {id: 'goose', data: {goosePdu: {numDatSetEntries: 3, allData: [{dataType: 'Boolean', value: true}]}}}])
    assert.ok(entries.errors.some((error: CodecErrorInfo): boolean => error.path === 'goosePdu.numDatSetEntries' && error.code === 'GIVEN_DIFFERS' && error.given === 3 && error.calculated === 1
        && error.message === 'NumDatSetEntries 3 differs from 1, the value encode calculates for what is written; written as given'))
    const asdu: {svID: string, smpCnt: number, confRev: number, smpSynch: number, sample: string} = {svID: 'MU01', smpCnt: 0, confRev: 1, smpSynch: 0, sample: '00'.repeat(64)}
    const leftOut: CodecDecodeResult[] = await codec.decode((await codec.encode([{id: 'eth', data: {}}, {id: 'sv', data: {appid: 0x4000, svPdu: {seqASDU: [asdu, asdu]}}}])).packet)
    assert.strictEqual((leftOut[1].data as any).svPdu.noASDU, 2, 'left out, noASDU is the number of ASDUs written')
    const given: CodecEncodeResult = await codec.encode([{id: 'eth', data: {}}, {id: 'sv', data: {appid: 0x4000, svPdu: {noASDU: 1, seqASDU: [asdu, asdu]}}}])
    assert.ok(given.errors.some((error: CodecErrorInfo): boolean => error.path === 'svPdu.noASDU' && error.severity === 'warning'))
})

test('decode reports a GOOSE, SV or IEC 104 length that counts more octets than are present', async (): Promise<void> => {
    const gooseFrame: Buffer = Buffer.from((await codec.encode([{id: 'eth', data: {}}, {id: 'goose', data: {appid: 1, length: 500}}])).packet)
    assert.deepStrictEqual((await codec.decode(gooseFrame))[1].errors.map((error: CodecErrorInfo): string => `${error.path}: ${error.message}`), [`length: Length 500 is more than the ${gooseFrame.length - 14} octets present from APPID on`])
    const svFrame: Buffer = Buffer.from((await codec.encode([{id: 'eth', data: {}}, {id: 'sv', data: {appid: 0x4000, length: 4}}])).packet)
    //Its svPdu cannot hold the bytes then, so the layer is kept as raw, naming the length as the reason
    assert.deepStrictEqual((await codec.decode(svFrame))[1].errors.map((error: CodecErrorInfo): string => error.message), ['SV could not hold these bytes, kept as raw: length: Length 4 is less than the 8 octets of APPID, Length and the reserved fields'])
    const iec104: Buffer = Buffer.from((await codec.encode([{id: 'eth', data: {}}, {id: 'ipv4', data: {sip: '10.0.0.1', dip: '10.0.0.2'}}, {id: 'tcp', data: {srcport: 2404, dstport: 40000}}, {id: 'IEC104_I_Frame', data: {apduLength: 30}}])).packet)
    const decoded: CodecDecodeResult[] = await codec.decode(iec104)
    assert.ok(decoded[3].errors.some((error: CodecErrorInfo): boolean => error.path === 'apduLength' && error.message === 'APDU length 30 is more than the 14 octets after it'))
    assert.ok((await codec.encode(decoded.map((layer: CodecDecodeResult): CodecEncodeInput => ({id: layer.id, data: layer.data})))).packet.equals(iec104), 'and re-encodes as captured')
})

test('the Sercos III MST CRC covers the frame\'s addresses and EtherType under 802.1Q, HSR and SNAP', async (): Promise<void> => {
    const crcOf: (stack: string[]) => Promise<{crc32: string, warnings: string[]}> = async (stack: string[]): Promise<{crc32: string, warnings: string[]}> => {
        const inputs: Layers = defaultInputs(stack)
        inputs[0].data = {...inputs[0].data, dmac: 'ff:ff:ff:ff:ff:ff', smac: '00:00:00:00:00:01'}
        const result: CodecEncodeResult = await codec.encode(inputs)
        const decoded: CodecDecodeResult[] = await codec.decode(result.packet)
        return {crc32: (decoded[decoded.length - 1].data as any).crc32, warnings: result.errors.filter((error: CodecErrorInfo): boolean => error.severity !== 'info').map((error: CodecErrorInfo): string => error.message)}
    }
    const untagged: {crc32: string, warnings: string[]} = await crcOf(['eth', 'sercos3'])
    assert.deepStrictEqual(untagged, {crc32: '47af275f', warnings: []})
    for (const stack of [['eth', 'vlan', 'sercos3'], ['eth', 'hsr', 'sercos3'], ['eth', 'llc', 'snap', 'sercos3']]) {
        assert.deepStrictEqual(await crcOf(stack), untagged, stack.join('/'))
    }
    //GRE and GENEVE carry the telegram without an Ethernet header of its own: not offered, and flagged
    for (const parent of ['gre', 'geneve']) {
        assert.ok(!codec.allowedNextLayers(parent).some((next: NextLayer): boolean => next.id === 'sercos3'), parent)
    }
    const stack: Layers = [{id: 'eth', data: {}}, {id: 'ipv4', data: {sip: '10.0.0.1', dip: '10.0.0.2'}}, {id: 'gre', data: {}}, {id: 'sercos3', data: {}}]
    const issues: ConsistencyIssue[] = codec.checkConsistency(stack)
    assert.deepStrictEqual(issues.map((issue: ConsistencyIssue): string => `${issue.kind} ${issue.childId}`), ['carrier sercos3'])
    const result: CodecEncodeResult = await codec.encode(stack)
    assert.ok(result.errors.some((error: CodecErrorInfo): boolean => error.id === 'sercos3' && error.path === 'crc32' && error.message.startsWith('Cannot compute CRC32')))
    //A given CRC that differs is written and reported
    const given: Layers = defaultInputs(['eth', 'vlan', 'sercos3'])
    given[2].data = {crc32: '00000000'}
    assert.ok((await codec.encode(given)).errors.some((error: CodecErrorInfo): boolean => error.id === 'sercos3' && error.path === 'crc32' && error.severity === 'warning'))
})

test('a DNS name is written from its value once its raw form no longer stands for it', async (): Promise<void> => {
    for (const [name, value] of [['dns/response', 'example.org'], ['dns/query', 'a.example.net'], ['mdns/response', 'renamed.local'], ['nbns/name-query', 'OTHER<20>']]) {
        const decoded: CodecDecodeResult[] = await codec.decode(LoadPacket(name).buffer)
        const layers: Layers = decoded.map((layer: CodecDecodeResult): CodecEncodeInput => ({id: layer.id, data: structuredClone(layer.data)}))
        assert.ok((await codec.encode(structuredClone(layers))).packet.equals(LoadPacket(name).buffer), `${name}: unchanged, raw is written`)
        for (const layer of layers) {
            if (layer.id === 'ipv4') delete (layer.data as any).length
            if (layer.id === 'ipv4' || layer.id === 'udp') delete (layer.data as any).checksum
            if (layer.id === 'udp') delete (layer.data as any).length
        }
        const app: any = layers[layers.length - 1].data
        const first: any = app.questions.length ? app.questions[0] : app.answers[0]
        const others: string[] = [...app.answers, ...app.authorities, ...app.additionals].filter((record: any): boolean => record !== first).map((record: any): string => record.name.value)
        first.name.value = name.startsWith('nbns') ? `${value}${first.name.value.replace(/^[^.]*/, '')}` : value
        const redecoded: any = (await codec.decode((await codec.encode(layers)).packet))[layers.length - 1].data
        const firstBack: any = redecoded.questions.length ? redecoded.questions[0] : redecoded.answers[0]
        assert.strictEqual(firstBack.name.value, first.name.value, `${name}: the edited name`)
        const records: any[] = [...redecoded.answers, ...redecoded.authorities, ...redecoded.additionals]
        assert.deepStrictEqual((redecoded.questions.length ? records : records.slice(1)).map((record: any): string => record.name.value), others, `${name}: the other names, a compression pointer to the edited one included`)
    }
})

test('DNS section counts left out are the entries written; given ones that differ are reported', async (): Promise<void> => {
    const question: {name: {value: string}, qtype: number, qclass: number} = {name: {value: 'example.com'}, qtype: 1, qclass: 1}
    const stack: (dns: any) => Layers = (dns: any): Layers => [{id: 'eth', data: {}}, {id: 'ipv4', data: {sip: '10.0.0.1', dip: '10.0.0.2'}}, {id: 'udp', data: {srcport: 53, dstport: 53}}, {id: 'dns', data: dns}]
    const leftOut: CodecDecodeResult[] = await codec.decode((await codec.encode(stack({questions: [question, question]}))).packet)
    assert.strictEqual((leftOut[3].data as any).qdcount, 2)
    assert.strictEqual((leftOut[3].data as any).questions.length, 2)
    const given: CodecEncodeResult = await codec.encode(stack({qdcount: 3, questions: [question]}))
    assert.ok(given.errors.some((error: CodecErrorInfo): boolean => error.id === 'dns' && error.path === 'qdcount' && error.severity === 'warning'))
})

function internetSum(octets: Buffer): number {
    let sum: number = 0
    for (let i: number = 0; i < octets.length; i += 2) sum += (octets[i] << 8) | (i + 1 < octets.length ? octets[i + 1] : 0)
    while (sum > 0xffff) sum = (sum & 0xffff) + (sum >>> 16)
    return sum
}

test('ICMP and GRE checksums cover the layers written after them', async (): Promise<void> => {
    const ip: CodecEncodeInput = {id: 'ipv4', data: {sip: '10.0.0.9', dip: '10.0.0.2'}}
    const icmp: Buffer = (await codec.encode([{id: 'eth', data: {}}, ip, {id: 'icmp', data: {type: 8, code: 0}}, {id: 'raw', data: {data: 'aabbccdd'}}])).packet
    assert.strictEqual(internetSum(icmp.subarray(34)), 0xffff, 'ICMP data given as raw is covered')
    const gre: Buffer = (await codec.encode([{id: 'eth', data: {}}, ip, {id: 'gre', data: {flags: {checksum: true}}}, {id: 'ipv4', data: {sip: '1.1.1.1', dip: '2.2.2.2'}}, {id: 'udp', data: {srcport: 1, dstport: 2}}, {id: 'raw', data: {data: 'aabbcc'}}])).packet
    assert.strictEqual(internetSum(gre.subarray(34)), 0xffff, 'the GRE header and its payload')
    const decoded: CodecDecodeResult[] = await codec.decode(gre)
    const edited: Layers = decoded.map((layer: CodecDecodeResult): CodecEncodeInput => ({id: layer.id, data: structuredClone(layer.data)}))
    ;(edited[2].data as any).checksum = 1
    assert.ok((await codec.encode(edited)).errors.some((error: CodecErrorInfo): boolean => error.id === 'gre' && error.path === 'checksum' && error.severity === 'warning'))
})

test('a TPKT Length ending where a raw tail starts is the next PDU, not a mismatch', async (): Promise<void> => {
    const tcp: Layers = overTCP(102, {id: 'raw', data: {data: '0300000b02f080aabbccdd' + '0300000b02f080aabbccdd'}})
    const decoded: CodecDecodeResult[] = await codec.decode((await codec.encode(tcp)).packet)
    assert.deepStrictEqual(decoded.map((layer: CodecDecodeResult): string => layer.id), ['eth', 'ipv4', 'tcp', 'tpkt', 'cotp', 'raw'])
    const result: CodecEncodeResult = await codec.encode(decoded.map((layer: CodecDecodeResult): CodecEncodeInput => ({id: layer.id, data: layer.data})))
    assert.deepStrictEqual(result.errors.filter((error: CodecErrorInfo): boolean => error.id === 'tpkt' && error.severity === 'warning'), [])
})

test('tshark finds the ICMP and GRE checksums encode calculates good', {skip: !tsharkAvailable() && 'tshark not available'}, async (): Promise<void> => {
    const ip: CodecEncodeInput = {id: 'ipv4', data: {sip: '10.0.0.9', dip: '10.0.0.2'}}
    const packets: Buffer[] = [
        (await codec.encode([{id: 'eth', data: {}}, ip, {id: 'icmp', data: {type: 8, code: 0}}, {id: 'raw', data: {data: 'aabbccdd'}}])).packet,
        (await codec.encode([{id: 'eth', data: {}}, ip, {id: 'gre', data: {flags: {checksum: true}}}, {id: 'ipv4', data: {sip: '1.1.1.1', dip: '2.2.2.2'}}, {id: 'udp', data: {srcport: 1, dstport: 2}}, {id: 'raw', data: {data: 'aabbcc'}}])).packet
    ]
    const rows: {[field: string]: string[]}[] = tsharkFields(packets, ['icmp.checksum.status', 'gre.checksum.status'])
    assert.deepStrictEqual(rows[0]['icmp.checksum.status'], ['1'])
    assert.deepStrictEqual(rows[1]['gre.checksum.status'], ['1'])
})
