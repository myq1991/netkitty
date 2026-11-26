import {test} from 'node:test'
import assert from 'node:assert'
import {Codec} from '../../src/Codec'
import {IPv4, WakeOnLAN} from '../../src/PacketHeaders'
import {BaseHeader} from '../../src/abstracts/BaseHeader'
import {ProtocolJSONSchema} from '../../src/schema/ProtocolJSONSchema'
import {CodecSchemaValidateError} from '../../src/errors/CodecSchemaValidateError'
import {AjvErrorFieldPath} from '../../src/lib/SchemaValidator'

async function EncodeError(codec: Codec, inputs: {id: string, data: any}[]): Promise<CodecSchemaValidateError> {
    try {
        await codec.encode(inputs)
    } catch (e) {
        assert.ok(e instanceof CodecSchemaValidateError, `expected CodecSchemaValidateError, got ${(e as Error).name}`)
        return e as CodecSchemaValidateError
    }
    assert.fail('expected encode to throw CodecSchemaValidateError')
}

// N1: building a codec must not compile every protocol's Ajv validator (that was ~0.5 s of blocking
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

// N7: the thrown validation error names the layer (id + position) and the field, and carries Ajv's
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

// N4: an address/number-string field is validated by what it is, not just by its length, and the
// published schema shows the same constraint the encoder enforces (derived from contentEncoding).
test('address and bigint fields publish and enforce format/pattern from their contentEncoding', async (): Promise<void> => {
    const codec: Codec = new Codec()
    const expected: Record<string, string> = {ipv4: 'ipv4', ipv6: 'ipv6', mac: 'mac'}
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
