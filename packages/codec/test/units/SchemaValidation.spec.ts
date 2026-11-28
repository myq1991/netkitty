import {test} from 'node:test'
import assert from 'node:assert'
import {Codec} from '../../src/Codec'
import {IPv4, WakeOnLAN} from '../../src/PacketHeaders'
import {BaseHeader} from '../../src/abstracts/BaseHeader'
import {ProtocolJSONSchema} from '../../src/schema/ProtocolJSONSchema'
import {CodecSchemaValidateError} from '../../src/errors/CodecSchemaValidateError'
import {AjvErrorFieldPath} from '../../src/lib/SchemaValidator'
import {CodecDecodeResult} from '../../src/types/CodecDecodeResult'
import {CodecEncodeInput} from '../../src/types/CodecEncodeInput'
import {AllPacketFixtureNames, LoadPacket} from '../lib/Fixtures'

async function EncodeError(codec: Codec, inputs: {id: string, data: any}[]): Promise<CodecSchemaValidateError> {
    try {
        await codec.encode(inputs)
    } catch (e) {
        assert.ok(e instanceof CodecSchemaValidateError, `expected CodecSchemaValidateError, got ${(e as Error).name}`)
        return e as CodecSchemaValidateError
    }
    assert.fail('expected encode to throw CodecSchemaValidateError')
}

// Building a codec must not compile every protocol's Ajv validator (that was ~0.5 s of blocking
// work at construction). Validators are compiled on a protocol's first encode and cached per class.
test('new Codec() compiles no validator; the first encode of a protocol compiles only its own', async (): Promise<void> => {
    const codec: Codec = new Codec()
    assert.strictEqual(codec.CODEC_SCHEMAS.length > 100, true)
    assert.strictEqual(Object.hasOwn(WakeOnLAN, '__validate'), false, 'constructing a codec must not compile validators')
    await codec.encode([{id: 'eth', data: {}}, {id: 'ipv4', data: {}}])
    assert.strictEqual(Object.hasOwn(IPv4, '__validate'), true)
    assert.strictEqual(Object.hasOwn(WakeOnLAN, '__validate'), false)
})

// A custom codec extending a built-in must validate against ITS schema, not reuse the validator the
// base class compiled earlier (the cache is an own property of each class, never inherited).
test('a subclass of a built-in header compiles its own validator', async (): Promise<void> => {
    let cache: ProtocolJSONSchema | undefined
    class StrictTTL extends IPv4 {
        public get SCHEMA(): ProtocolJSONSchema {
            if (!cache) {
                const base: ProtocolJSONSchema = super.SCHEMA
                cache = {...base, properties: {...base.properties, ttl: {...base.properties!.ttl, maximum: 10}}}
            }
            return cache
        }
    }
    const inputs: {id: string, data: any}[] = [{id: 'eth', data: {}}, {id: 'ipv4', data: {ttl: 64}}]
    await new Codec().encode(inputs)
    const error: CodecSchemaValidateError = await EncodeError(new Codec([StrictTTL as any]), inputs)
    assert.strictEqual(error.path, 'ttl')
    await new Codec().encode(inputs)
})

// The thrown validation error names the layer (id + position) and the field, and carries Ajv's
// own errors, so a UI can bind it to the exact input. The message is unchanged (Ajv's message).
test('CodecSchemaValidateError carries layerId, layerIndex, path and the Ajv errors', async (): Promise<void> => {
    const error: CodecSchemaValidateError = await EncodeError(new Codec(), [{id: 'eth', data: {}}, {id: 'ipv4', data: {sip: 'abc'}}])
    assert.strictEqual(error.message, 'must NOT have fewer than 7 characters')
    assert.strictEqual(error.code, 'E_CODEC_SCHEMA_VALIDATE')
    assert.strictEqual(error.layerId, 'ipv4')
    assert.strictEqual(error.layerIndex, 1)
    assert.strictEqual(error.path, 'sip')
    assert.strictEqual(error.errors.length, 1)
    assert.deepStrictEqual(error.errors[0], {
        instancePath: '/sip',
        schemaPath: '#/properties/sip/minLength',
        keyword: 'minLength',
        params: {limit: 7},
        message: 'must NOT have fewer than 7 characters',
        path: 'sip'
    })
})

test('inside item variants the reported path is the real offending field, not a sibling variant discriminator', async (): Promise<void> => {
    const codec: Codec = new Codec()
    const nested: CodecSchemaValidateError = await EncodeError(codec, [{id: 'eth', data: {}}, {id: 'goose', data: {goosePdu: {allData: [{dataType: 'Structure', value: [{dataType: 'INT8', value: 'zz'}]}]}}}])
    assert.strictEqual(nested.path, 'goosePdu.allData[0].value[0].value')
    assert.strictEqual(nested.message, 'must be integer')
    const unknownVariant: CodecSchemaValidateError = await EncodeError(codec, [{id: 'eth', data: {}}, {id: 'goose', data: {goosePdu: {allData: [{dataType: 'Foo'}]}}}])
    assert.strictEqual(unknownVariant.path, 'goosePdu.allData[0].dataType')
})

test('Ajv JSON pointers map to the codec field-path form', (): void => {
    const path: (instancePath: string, keyword?: string, params?: Record<string, unknown>) => string = (instancePath: string, keyword: string = 'type', params: Record<string, unknown> = {}): string => AjvErrorFieldPath({instancePath: instancePath, keyword: keyword, params: params, schemaPath: ''} as any)
    assert.strictEqual(path(''), '')
    assert.strictEqual(path('/flags/rb'), 'flags.rb')
    assert.strictEqual(path('/options/0/kind'), 'options[0].kind')
    assert.strictEqual(path('/goosePdu/allData/2/value/0'), 'goosePdu.allData[2].value[0]')
    assert.strictEqual(path('/a~1b/c~0d'), 'a/b.c~d')
    assert.strictEqual(path('/flags', 'required', {missingProperty: 'df'}), 'flags.df')
    assert.strictEqual(path('', 'additionalProperties', {additionalProperty: 'extra'}), 'extra')
})

class RequiresName extends BaseHeader {
    public readonly SCHEMA: ProtocolJSONSchema = {
        type: 'object',
        required: ['name'],
        properties: {name: {type: 'string'}}
    } as ProtocolJSONSchema
    public readonly id: string = 'requires-name'
    public readonly name: string = 'Requires Name'
    public readonly nickname: string = 'REQ'

    public match(): boolean {
        return false
    }
}

test('a missing required property is reported at its own path', async (): Promise<void> => {
    const error: CodecSchemaValidateError = await EncodeError(new Codec([RequiresName as any]), [{id: 'requires-name', data: {}}])
    assert.strictEqual(error.layerId, 'requires-name')
    assert.strictEqual(error.layerIndex, 0)
    assert.strictEqual(error.path, 'name')
})

//Every string node of every published schema, with its dotted path.
function StringNodes(codec: Codec): {path: string, node: any}[] {
    const nodes: {path: string, node: any}[] = []
    const walk: (node: any, path: string) => void = (node: any, path: string): void => {
        if (!node || typeof node !== 'object') return
        if (node.type === 'string') nodes.push({path: path, node: node})
        for (const [key, child] of Object.entries(node.properties || {})) walk(child, path ? `${path}.${key}` : key)
        if (node.items) (node.items.anyOf || [node.items]).forEach((item: any): void => walk(item, `${path}[]`))
        for (const keyword of ['anyOf', 'oneOf']) if (Array.isArray(node[keyword])) node[keyword].forEach((item: any): void => walk(item, path))
    }
    for (const codecSchema of codec.CODEC_SCHEMAS) walk(codecSchema.schema, codecSchema.id)
    return nodes
}

// An address/number-string field is validated by what it is, not just by its length, and the
// published schema shows the same constraint the encoder enforces (derived from contentEncoding).
test('hex, address and bigint fields publish and enforce format/pattern from their contentEncoding', async (): Promise<void> => {
    const codec: Codec = new Codec()
    const expected: Record<string, string> = {hex: 'hex', ipv4: 'ipv4', ipv6: 'ipv6', mac: 'mac'}
    for (const {path, node} of StringNodes(codec)) {
        if (expected[node.contentEncoding]) assert.strictEqual(node.format, expected[node.contentEncoding], `${path} should publish format ${expected[node.contentEncoding]}`)
        if (node.contentEncoding === 'bigint') assert.ok(typeof node.pattern === 'string', `${path} should publish a numeric pattern`)
    }
    const ipv4: (sip: string) => Promise<CodecSchemaValidateError | null> = async (sip: string): Promise<CodecSchemaValidateError | null> => {
        try {
            await codec.encode([{id: 'eth', data: {}}, {id: 'ipv4', data: {sip: sip}}])
            return null
        } catch (e) {
            return e as CodecSchemaValidateError
        }
    }
    const rejected: CodecSchemaValidateError | null = await ipv4('abcdefg')
    assert.ok(rejected)
    assert.strictEqual(rejected!.path, 'sip')
    assert.strictEqual(rejected!.errors[0].keyword, 'format')
    assert.ok(await ipv4('256.1.1.1'))
    assert.strictEqual(await ipv4('192.168.1.10'), null)
    assert.strictEqual(await ipv4('010.000.001.001'), null, 'leading zeros encode as decimal, so they stay accepted')

    await codec.encode([{id: 'eth', data: {}}, {id: 'ipv6', data: {sip: '::1', dip: '2001:db8::ff00:42:8329'}}])
    assert.strictEqual((await EncodeError(codec, [{id: 'eth', data: {}}, {id: 'ipv6', data: {sip: 'zz::1'}}])).path, 'sip')
    await codec.encode([{id: 'eth', data: {dmac: 'AA:BB:CC:DD:EE:FF'}}])
    assert.strictEqual((await EncodeError(codec, [{id: 'eth', data: {dmac: 'aa-bb-cc-dd-ee-ff'}}])).path, 'dmac')
    assert.strictEqual((await EncodeError(codec, [{id: 'eth', data: {}}, {id: 'arp', data: {sender: {ipv4: 'abcdefg'}}}])).path, 'sender.ipv4')

    const sv: (refrTm: string) => {id: string, data: any}[] = (refrTm: string): {id: string, data: any}[] => [{id: 'eth', data: {}}, {id: 'sv', data: {svPdu: {noASDU: 1, seqASDU: [{svID: 'a', smpCnt: 1, confRev: 1, refrTm: refrTm, smpSynch: 1, sample: '00'}]}}}]
    assert.strictEqual((await EncodeError(codec, sv('test'))).path, 'svPdu.seqASDU[0].refrTm')
    await codec.encode(sv('1234567890123'))
    await codec.encode(sv('0x10'))
})

test('the same concept uses the same representation: every etherType field is hex', (): void => {
    const codec: Codec = new Codec()
    const etherTypes: {path: string, node: any}[] = StringNodes(codec).filter(({path}: {path: string}): boolean => /\.etherType$/.test(path))
    assert.ok(etherTypes.length >= 4)
    for (const {path, node} of etherTypes) assert.strictEqual(node.contentEncoding, 'hex', `${path} should be contentEncoding hex`)
})

// A hex field takes an even number of hex digits (either case) and nothing else. Anything else used to
// be written in a field-dependent way with no error: cut at the first bad character (raw.data), or all
// zeros (trailer.data, IEC 104 trailing), an odd last digit dropped or padded in front.
test('a hex field rejects anything but an even number of hex digits, at its own path', async (): Promise<void> => {
    const codec: Codec = new Codec()
    const udp: CodecEncodeInput[] = [{id: 'eth', data: {}}, {id: 'ipv4', data: {protocol: 17}}, {id: 'udp', data: {}}]
    const tcp: CodecEncodeInput[] = [{id: 'eth', data: {}}, {id: 'ipv4', data: {protocol: 6}}, {id: 'tcp', data: {dstport: 2404}}]
    const cases: {layerId: string, path: string, build: (value: string) => CodecEncodeInput[]}[] = [
        {layerId: 'raw', path: 'data', build: (value: string): CodecEncodeInput[] => [...udp, {id: 'raw', data: {data: value}}]},
        {layerId: 'trailer', path: 'data', build: (value: string): CodecEncodeInput[] => [...udp, {id: 'raw', data: {data: 'aa'}}, {id: 'trailer', data: {data: value}}]},
        {layerId: 'IEC104_I_Frame', path: 'trailing', build: (value: string): CodecEncodeInput[] => [...tcp, {id: 'IEC104_I_Frame', data: {messageTypeId: 100, causeOfTransmission: 6, asduAddressField: 1, IOA: [{address: 1, QOI: 20}], trailing: value}}]}
    ]
    for (const {layerId, path, build} of cases) {
        for (const value of ['zz', '00 11', '0x11', '00zz11', 'abc', ' 00', '00\n']) {
            const error: CodecSchemaValidateError = await EncodeError(codec, build(value))
            assert.deepStrictEqual([error.layerId, error.path, error.message], [layerId, path, 'must match format "hex"'], `${layerId}.${path} = ${JSON.stringify(value)}`)
        }
        await codec.encode(build('AbCd'))
        await codec.encode(build(''))
    }
    const {packet}: {packet: Buffer} = await codec.encode(cases[0].build('AbCd'))
    assert.strictEqual(packet.subarray(42).toString('hex'), 'abcd', 'either case is accepted')
    //A fixed-width field reports the format, not an internal error from the bytes it could not build.
    for (const layers of [[{id: 'eth', data: {etherType: 'zzzz'}}], [{id: 'eth', data: {}}, {id: 'vlan', data: {etherType: '08 0'}}]]) {
        const error: CodecSchemaValidateError = await EncodeError(codec, layers)
        assert.deepStrictEqual([error.path, error.errors.map((issue: {keyword: string}): string => issue.keyword)], ['etherType', ['format']])
    }
})

//Every hex value a decode produces, with its path (arrays and the variant an item's const selects).
function HexValues(schema: any, value: any, path: string, out: string[]): void {
    const branches: any[] = [schema, ...(Array.isArray(schema?.anyOf) ? schema.anyOf : [])]
    let found: boolean = false
    for (const branch of branches) {
        if (!branch || typeof branch !== 'object') continue
        const properties: Record<string, any> = branch.properties || {}
        if (value && typeof value === 'object' && !Array.isArray(value) && Object.entries(properties).some(([key, node]: [string, any]): boolean => node && node.const !== undefined && value[key] !== node.const)) continue
        if (!found && branch.contentEncoding === 'hex' && typeof value === 'string') {
            out.push(path)
            found = true
        }
        if (Array.isArray(value) && branch.items) value.forEach((item: any, index: number): void => HexValues(branch.items, item, `${path}[${index}]`, out))
        else if (value && typeof value === 'object' && !Array.isArray(value)) {
            for (const [key, child] of Object.entries(value)) if (properties[key]) HexValues(properties[key], child, path ? `${path}.${key}` : key, out)
        }
    }
}

function SetPath(data: any, path: string, value: string): void {
    const keys: (string | number)[] = path.split(/\.|\[(\d+)\]/).filter((key: string | undefined): boolean => !!key).map((key: string): string | number => /^\d+$/.test(key) ? Number(key) : key)
    let node: any = data
    for (const key of keys.slice(0, -1)) node = node[key]
    node[keys[keys.length - 1]] = value
}

test('every hex field of the corpus, nested and in arrays, rejects a non-hex value at its own path', async (): Promise<void> => {
    const codec: Codec = new Codec()
    const schemas: Map<string, any> = new Map(codec.CODEC_SCHEMAS.map((codecSchema: {id: string, schema: any}): [string, any] => [codecSchema.id, codecSchema.schema]))
    const seen: Set<string> = new Set()
    const failures: string[] = []
    for (const name of AllPacketFixtureNames()) {
        const decoded: CodecDecodeResult[] = await codec.decode(LoadPacket(name).buffer)
        for (let index: number = 0; index < decoded.length; index++) {
            const paths: string[] = []
            HexValues(schemas.get(decoded[index].id), decoded[index].data, '', paths)
            for (const path of paths) {
                const field: string = `${decoded[index].id}.${path.replace(/\[\d+\]/g, '[]')}`
                if (seen.has(field)) continue
                seen.add(field)
                const inputs: CodecEncodeInput[] = decoded.map((layer: CodecDecodeResult): CodecEncodeInput => ({id: layer.id, data: structuredClone(layer.data)}))
                let original: any = inputs[index].data
                for (const key of path.split(/\.|\[(\d+)\]/).filter((key: string | undefined): boolean => !!key)) original = original[/^\d+$/.test(key) ? Number(key) : key]
                //Same length, so a fixed-width field fails on the format and not on its length.
                SetPath(inputs[index].data, path, (original as string).length ? `z${(original as string).slice(1)}` : 'zz')
                try {
                    await codec.encode(inputs)
                    failures.push(`${name} ${field}: encoded`)
                } catch (e) {
                    const error: CodecSchemaValidateError = e as CodecSchemaValidateError
                    if (error.layerIndex !== index || error.path !== path || error.message !== 'must match format "hex"') failures.push(`${name} ${field}: ${error.layerIndex}/${error.path} ${error.message}`)
                }
            }
        }
    }
    assert.ok(seen.size > 300, `only ${seen.size} hex fields seen in the corpus`)
    assert.deepStrictEqual(failures, [])
})
