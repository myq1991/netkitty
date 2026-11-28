import {test} from 'node:test'
import assert from 'node:assert'
import {Codec} from '../../src/Codec'
import {CodecSchemaValidateError} from '../../src/errors/CodecSchemaValidateError'
import {CodecDecodeResult} from '../../src/types/CodecDecodeResult'
import {CodecEncodeInput} from '../../src/types/CodecEncodeInput'
import {LoadPacket} from '../lib/Fixtures'

//An array whose items are `anyOf` variants (TCP options, GOOSE allData, Hop-by-Hop option items…): its
//path in the layer, as keys from the layer data down to the array, and the anyOf node.
type VariantSite = {layerId: string, keys: string[], node: any, root: any}

//The layers whose item variants are chosen by a field outside the item (IEC 104 information objects,
//by messageTypeId): checked frame by frame in the IEC 104 test below.
const SELECTED_OUTSIDE_THE_ITEM: string[] = ['IEC104_I_Frame']

function Resolve(root: any, node: any): any {
    if (!node || !node.$ref) return node
    return (node.$ref as string).split('/').slice(1).reduce((parent: any, key: string): any => (parent ? parent[key] : undefined), root)
}

function VariantSites(codec: Codec): VariantSite[] {
    const sites: VariantSite[] = []
    for (const {id, schema} of codec.CODEC_SCHEMAS) {
        const walk: (node: any, keys: string[]) => void = (node: any, keys: string[]): void => {
            if (!node || typeof node !== 'object' || node.$ref) return
            for (const [key, child] of Object.entries(node.properties || {})) {
                const property: any = child
                if (property && property.type === 'array' && property.items && Array.isArray(property.items.anyOf)) sites.push({layerId: id, keys: [...keys, key], node: property.items, root: schema})
                walk(property, [...keys, key])
            }
        }
        walk(schema, [])
    }
    return sites
}

//A value the schema node accepts, filled in the way an editor creates a new item of that variant.
function Valid(root: any, node0: any, key: string = '', depth: number = 0): any {
    const node: any = Resolve(root, node0)
    if (!node || depth > 6) return undefined
    if (node.const !== undefined) return node.const
    if (node.enum) return node.enum[0]
    if (node.default !== undefined) return structuredClone(node.default)
    if (node.anyOf) return Valid(root, node.anyOf[0], key, depth + 1)
    switch (node.type || (node.properties ? 'object' : undefined)) {
        case 'object': {
            const value: Record<string, any> = {}
            for (const [name, child] of Object.entries(node.properties || {})) {
                const resolved: any = Resolve(root, child)
                if (!resolved || resolved.readOnly) continue
                const item: any = Valid(root, child, name, depth + 1)
                if (item !== undefined) value[name] = item
            }
            return value
        }
        case 'array': {
            const item: any = node.items && !Array.isArray(node.items) ? Valid(root, node.items, key, depth + 1) : undefined
            return item === undefined ? [] : [item]
        }
        case 'integer':
        case 'number':
            //A type number field (TCP Default kind, Hop-by-Hop Custom type) gets a value no named variant has
            return key === 'kind' || key === 'type' ? 99 : (node.minimum !== undefined ? node.minimum : 0)
        case 'boolean':
            return false
        case 'string': {
            if (node.pattern === '^([0-9a-fA-F]{2}){1,4}$') return '80'
            if (node.format === 'hex') return '00'.repeat(Math.max(1, Math.ceil((node.minLength || 0) / 2)))
            if (node.format === 'ipv4') return '10.0.0.1'
            if (node.format === 'ipv6') return '::1'
            if (node.format === 'mac') return '00:00:00:00:00:01'
            if (node.contentEncoding === 'bigint') return '1'
            return 'a'.repeat(node.minLength || 0)
        }
    }
    return undefined
}

//Values that each break one keyword of the schema node: [what is broken, the value].
function Breaks(root: any, node0: any, depth: number = 0): [string, any][] {
    const node: any = Resolve(root, node0)
    if (!node || depth > 3) return []
    const breaks: [string, any][] = []
    const type: string | undefined = node.type || (node.properties ? 'object' : undefined)
    if (node.enum && node.const === undefined) breaks.push(['enum', typeof node.enum[0] === 'number' ? 1000000007 : '__bad__'])
    if (type === 'string') {
        breaks.push(['type', {}])
        if (node.format) breaks.push([`format ${node.format}`, node.format === 'hex' ? 'z'.repeat(Math.max(2, (Valid(root, node) || '').length)) : 'zz'])
        if (node.pattern) breaks.push(['pattern', '!!'])
        if (node.maxLength !== undefined) breaks.push(['maxLength', node.format === 'hex' ? '0'.repeat(node.maxLength + 2) : 'a'.repeat(node.maxLength + 1)])
        if (node.minLength) breaks.push(['minLength', ''])
    } else if (type === 'integer' || type === 'number') {
        breaks.push(['type', 'abc'])
        if (type === 'integer') breaks.push(['integer', 1.5])
        if (node.maximum !== undefined) breaks.push(['maximum', node.maximum + 1])
        if (node.minimum !== undefined) breaks.push(['minimum', node.minimum - 1])
    } else if (type === 'boolean') {
        breaks.push(['type', 'abc'])
    } else if (type === 'array') {
        breaks.push(['type', {x: 1}])
        if (node.items && !Array.isArray(node.items)) for (const [what, value] of Breaks(root, node.items, depth + 1)) breaks.push([`[0] ${what}`, [value]])
    } else if (type === 'object' && !node.anyOf) {
        breaks.push(['type', 'abc'])
        const valid: any = Valid(root, node)
        for (const [name, child] of Object.entries(node.properties || {})) {
            const resolved: any = Resolve(root, child)
            if (!resolved || resolved.readOnly || resolved.const !== undefined) continue
            for (const [what, value] of Breaks(root, child, depth + 1)) breaks.push([`.${name} ${what}`, {...structuredClone(valid), [name]: value}])
        }
    }
    return breaks
}

function Layer(site: VariantSite, item: any): CodecEncodeInput[] {
    const data: Record<string, any> = {}
    let node: Record<string, any> = data
    for (const key of site.keys.slice(0, -1)) node = node[key] = {}
    node[site.keys[site.keys.length - 1]] = [item]
    return [{id: site.layerId, data: data}]
}

//The validation error encode throws for the input, or undefined when it is accepted.
async function Rejection(codec: Codec, inputs: CodecEncodeInput[]): Promise<CodecSchemaValidateError | undefined> {
    try {
        await codec.encode(inputs)
        return undefined
    } catch (e) {
        if (e instanceof CodecSchemaValidateError) return e
        throw e
    }
}

// An item is validated against the variant its discriminator names and nothing else: a value its own
// variant rejects is not accepted because another variant does not declare the field (TCP options used
// to fall through to Default, so SACK blocks 'zz' or MSS 70000 were written wrong or dropped). An item
// without its discriminator, or with a value no variant has, is rejected at the discriminator.
test('every item variant rejects a value its own fields do not allow, at that field, and needs its discriminator', async (): Promise<void> => {
    const codec: Codec = new Codec()
    const failures: string[] = []
    let checked: number = 0
    const sites: VariantSite[] = VariantSites(codec).filter((site: VariantSite): boolean => !SELECTED_OUTSIDE_THE_ITEM.includes(site.layerId))
    assert.deepStrictEqual(sites.map((site: VariantSite): string => `${site.layerId}.${site.keys.join('.')}`).sort(), ['goose.goosePdu.allData', 'ipv6-hopopt.items', 'tcp.options'])
    for (const site of sites) {
        const at: string = `${site.keys.join('.')}[0]`
        for (const [index, branch0] of (site.node.anyOf as any[]).entries()) {
            const branch: any = Resolve(site.root, branch0)
            const name: string = `${site.layerId}.${at} ${branch.label}`
            const item: any = Valid(site.root, branch)
            if (await Rejection(codec, Layer(site, item))) {
                failures.push(`${name}: a valid item ${JSON.stringify(item)} is rejected`)
                continue
            }
            const discriminator: string | undefined = Object.entries(branch.properties || {}).find(([, node]: [string, any]): boolean => Resolve(site.root, node).const !== undefined)?.[0]
            const required: string | undefined = discriminator || (branch.required ? branch.required[0] : undefined)
            if (!required) failures.push(`${name} (variant ${index}): no discriminator`)
            else {
                const missing: any = structuredClone(item)
                delete missing[required]
                const error: CodecSchemaValidateError | undefined = await Rejection(codec, Layer(site, missing))
                if (!error || !error.path.startsWith(at)) failures.push(`${name}: without ${required}: ${error ? error.path : 'accepted'}`)
            }
            if (discriminator) {
                const error: CodecSchemaValidateError | undefined = await Rejection(codec, Layer(site, {...structuredClone(item), [discriminator]: '__unknown__'}))
                if (!error || error.path !== `${at}.${discriminator}`) failures.push(`${name}: ${discriminator} '__unknown__': ${error ? error.path : 'accepted'}`)
            }
            for (const [field, node] of Object.entries(branch.properties || {})) {
                const resolved: any = Resolve(site.root, node)
                if (!resolved || resolved.readOnly || resolved.const !== undefined) continue
                for (const [what, value] of Breaks(site.root, node)) {
                    checked++
                    const error: CodecSchemaValidateError | undefined = await Rejection(codec, Layer(site, {...structuredClone(item), [field]: value}))
                    if (!error) failures.push(`${name}.${field} ${what}: accepted`)
                    else if (error.layerIndex !== 0 || !error.path.startsWith(`${at}.${field}`)) failures.push(`${name}.${field} ${what}: reported at ${error.path}`)
                }
            }
        }
    }
    assert.ok(checked > 150, `only ${checked} field values checked`)
    assert.deepStrictEqual(failures, [])
})

test('TCP options: the reported path and keyword are those of the offending field', async (): Promise<void> => {
    const codec: Codec = new Codec()
    const stack: (option: any) => CodecEncodeInput[] = (option: any): CodecEncodeInput[] => [{id: 'eth', data: {}}, {id: 'ipv4', data: {sip: '10.0.0.1', dip: '10.0.0.2'}}, {id: 'tcp', data: {srcport: 1, dstport: 2, options: [{option: 'MSS', mss: 1460}, option]}}]
    const cases: [any, string, string][] = [
        [{option: 'SACK', blocks: ['zzzzzzzzzzzzzzzz']}, 'options[1].blocks[0]', 'format'],
        [{option: 'SACK', blocks: ['zz']}, 'options[1].blocks[0]', 'minLength'],
        [{option: 'SACK', blocks: ['0x0000000100000002']}, 'options[1].blocks[0]', 'maxLength'],
        [{kind: 99, data: 'zzzz'}, 'options[1].data', 'format'],
        [{kind: 99, data: '00 11'}, 'options[1].data', 'format'],
        [{kind: 300}, 'options[1].kind', 'maximum'],
        [{option: 'MSS', mss: 70000}, 'options[1].mss', 'maximum'],
        [{option: 'Window-Scale', shift: 256}, 'options[1].shift', 'maximum'],
        [{option: 'TS', tsval: -1, tsecr: 0}, 'options[1].tsval', 'minimum'],
        [{option: 'UTO', timeout: 40000, granularity: 0}, 'options[1].timeout', 'maximum'],
        [{option: 'Mss', mss: 1460}, 'options[1].option', 'const'],
        [{option: 'SACK', kind: 5}, 'options[1].kind', 'not'],
        [{option: 'TCP-AO', kind: 29, data: '00'}, 'options[1].kind', 'not'],
        [{mss: 1460}, 'options[1].option', 'required'],
        [{}, 'options[1].option', 'required']
    ]
    for (const [option, path, keyword] of cases) {
        const error: CodecSchemaValidateError | undefined = await Rejection(codec, stack(option))
        assert.ok(error, `${JSON.stringify(option)} must be rejected`)
        const primary: {keyword: string} | undefined = error.errors.find((issue: {path: string}): boolean => issue.path === error.path)
        assert.deepStrictEqual([error.layerId, error.path, primary?.keyword], ['tcp', path, keyword], JSON.stringify(option))
    }
    //The messages say what is wrong: the values a discriminator accepts, a property a variant does not have.
    const messages: [CodecEncodeInput[], string, string][] = [
        [stack({option: 'Mss', mss: 1460}), 'options[1].option', 'must be one of \'EOL\', \'NOP\', \'MSS\', \'Window-Scale\', \'SACK-Permitted\', \'SACK\', \'TS\', \'UTO\', \'TCP-AO\''],
        [stack({option: 'SACK', kind: 5}), 'options[1].kind', 'must not be present'],
        [[{id: 'eth', data: {}}, {id: 'ipv6', data: {}}, {id: 'ipv6-hopopt', data: {items: [{type: 'Foo'}]}}], 'items[0].type', 'must be one of \'Pad1\', \'PadN\', \'Tunnel-Encapsulation-Limit\', \'Router-Alert\', \'CALIPSO\', \'SMF_DPD\', \'MPL-Option\', \'ILNP-Nonce\', \'Line-Identification-Option\', \'IPv6-DFF-Header\', \'Endpoint-Identification\' or integer']
    ]
    for (const [inputs, path, message] of messages) {
        const error: CodecSchemaValidateError | undefined = await Rejection(codec, inputs)
        assert.deepStrictEqual([error?.path, error?.message], [path, message])
    }
    const goose: CodecSchemaValidateError | undefined = await Rejection(codec, [{id: 'eth', data: {}}, {id: 'goose', data: {goosePdu: {allData: [{dataType: 'Structure', value: [{dataType: 'Foo'}]}]}}}])
    assert.strictEqual(goose?.path, 'goosePdu.allData[0].value[0].dataType')
    assert.match(goose?.message ?? '', /^must be one of 'Boolean', 'INT8', .*'Unknown'$/)
    //A generic option is still written as its kind (one octet for 0 and 1), length and data.
    for (const [option, octets] of [[{kind: 30}, '1e02'], [{kind: 30, data: 'abcd'}, '1e04abcd'], [{kind: 1}, '01'], [{option: 'Window-Scale', shift: 200}, '0303c8']] as [any, string][]) {
        const {packet}: {packet: Buffer} = await codec.encode(stack(option))
        assert.strictEqual(packet.subarray(58, 58 + octets.length / 2).toString('hex'), octets, JSON.stringify(option))
    }
})

//The typeId → variant conditions IEC104_I_Frame publishes: [typeId, variant index].
function TypedVariants(schema: any): [number, number][] {
    return (schema.allOf as any[]).map((condition: any): [number, number] => [condition.if.properties.messageTypeId.const, Number(condition.then.properties.IOA.items.$ref.split('/').pop())])
}

// IEC 104 information objects carry no discriminator: the frame's messageTypeId selects the variant,
// through one standard if/then per type at the frame. Each type's object is checked against its own
// variant only (an object that fails it used to be accepted by any other variant it fitted, so M_ST_TB_1
// VTI 500 was written as 116), and the variant is the one decode produces for that type.
test('every IEC 104 information object is validated against the variant of its messageTypeId, at its field', async (): Promise<void> => {
    const codec: Codec = new Codec()
    const schema: any = codec.CODEC_SCHEMAS.find((codecSchema: {id: string}): boolean => codecSchema.id === 'IEC104_I_Frame')!.schema
    const variants: any[] = schema.properties.IOA.items.anyOf
    const typed: [number, number][] = TypedVariants(schema)
    assert.deepStrictEqual(typed.map(([, variant]: [number, number]): number => variant), variants.map((_: any, index: number): number => index), 'one condition per variant, in order')
    const labels: string[] = variants.map((variant: any): string => variant.label)
    assert.deepStrictEqual(labels.filter((label: string, index: number): boolean => labels.indexOf(label) !== index), [], 'variant labels are unique')
    const tcp: CodecEncodeInput[] = [{id: 'eth', data: {}}, {id: 'ipv4', data: {protocol: 6}}, {id: 'tcp', data: {dstport: 2404}}]
    const frame: (typeId: number, item: any) => CodecEncodeInput[] = (typeId: number, item: any): CodecEncodeInput[] => [...tcp, {id: 'IEC104_I_Frame', data: {messageTypeId: typeId, causeOfTransmission: 6, asduAddressField: 1, IOA: [item]}}]
    const failures: string[] = []
    let checked: number = 0
    for (const [typeId, index] of typed) {
        const variant: any = variants[index]
        const item: any = Valid(schema, variant)
        for (const [field, node] of Object.entries(variant.properties as Record<string, any>)) if (node.hidden) delete item[field]
        if (item.Segment !== undefined) item.LOS = item.Segment.length / 2
        const name: string = `type ${typeId} (${variant.label})`
        try {
            const {packet}: {packet: Buffer} = await codec.encode(frame(typeId, item))
            const decoded: CodecDecodeResult | undefined = (await codec.decode(packet)).find((layer: CodecDecodeResult): boolean => layer.id === 'IEC104_I_Frame')
            const fields: string = Object.keys(decoded?.data.IOA?.[0] ?? {}).sort().join(',')
            if (fields !== Object.keys(item).sort().join(',')) failures.push(`${name}: decode gives {${fields}}, the variant has {${Object.keys(item).sort().join(',')}}`)
        } catch (e) {
            failures.push(`${name}: a valid object is rejected: ${(e as Error).message}`)
            continue
        }
        for (const [field, node] of Object.entries(variant.properties as Record<string, any>)) {
            if (node.readOnly || node.const !== undefined) continue
            for (const [what, value] of Breaks(schema, node)) {
                checked++
                const error: CodecSchemaValidateError | undefined = await Rejection(codec, frame(typeId, {...structuredClone(item), [field]: value}))
                if (!error) failures.push(`${name}.${field} ${what}: accepted`)
                else if (error.layerIndex !== 3 || !error.path.startsWith(`IOA[0].${field}`)) failures.push(`${name}.${field} ${what}: reported at ${error.layerIndex}/${error.path}`)
            }
        }
    }
    assert.ok(checked > 1500, `only ${checked} field values checked`)
    assert.deepStrictEqual(failures, [])
    //A messageTypeId given as a string is converted before the type's variant is chosen.
    const step: any = {address: 1, VTI: 500, T: 0, OV: 0, BL: 0, SB: 0, NT: 0, IV: 0}
    const asString: CodecSchemaValidateError | undefined = await Rejection(codec, [...tcp, {id: 'IEC104_I_Frame', data: {messageTypeId: '5', causeOfTransmission: 6, asduAddressField: 1, IOA: [step]}}])
    assert.deepStrictEqual([asString?.path, asString?.message], ['IOA[0].VTI', 'must be <= 63'])
    //An object of another type's variant is rejected; a type without a variant is checked by the anyOf only.
    const doublePoint: CodecSchemaValidateError | undefined = await Rejection(codec, frame(1, {address: 1, DPI: 2, BL: 0, SB: 0, NT: 0, IV: 0}))
    assert.deepStrictEqual([doublePoint?.path, doublePoint?.message], ['IOA[0].SPI', 'must have required property \'SPI\''])
    assert.strictEqual(await Rejection(codec, frame(200, {address: 1, SPI: 1, BL: 0, SB: 0, NT: 0, IV: 0})), undefined)
})
