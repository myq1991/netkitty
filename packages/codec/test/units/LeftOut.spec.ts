import {test} from 'node:test'
import assert from 'node:assert'
import {AllPacketFixtureNames, LoadPacket} from '../lib/Fixtures'
import {Codec} from '../../src/Codec'
import {CodecDecodeResult} from '../../src/types/CodecDecodeResult'
import {CodecEncodeInput} from '../../src/types/CodecEncodeInput'
import {CodecEncodeResult} from '../../src/types/CodecEncodeResult'
import {CodecErrorInfo} from '../../src/types/CodecErrorInfo'
import {CodecSchema} from '../../src/types/CodecSchema'
import {NextLayer} from '../../src/types/LayerGraph'

/**
 * A field left out of an encode input is either filled (its default, or calculated) so that the layer
 * decodes back, or encode says it is not: leaving out one field never yields a frame that silently fails
 * to decode. For every fixture and every editor edge built from defaults, with the autoCalculated fields
 * left out (an editor with "auto" on), each field present is left out in turn; when encode reports
 * nothing above info for that layer, the frame must decode to the same layers, that layer with no error
 * at a path that had none.
 */

const codec: Codec = new Codec()
const SCHEMAS: {[id: string]: any} = Object.fromEntries(codec.CODEC_SCHEMAS.map((codecSchema: CodecSchema): [string, any] => [codecSchema.id, codecSchema.schema]))

type Layers = CodecEncodeInput[]

function branches(schema: any): any[] {
    return schema ? [schema, ...(schema.anyOf || []), ...(schema.oneOf || []), ...(schema.allOf || [])] : []
}

function propertyOf(schema: any, key: string): any {
    return branches(schema).map((branch: any): any => branch.properties ? branch.properties[key] : undefined).find((found: any): boolean => !!found)
}

function itemsOf(schema: any): any {
    return branches(schema).map((branch: any): any => branch.items).find((found: any): boolean => !!found && !Array.isArray(found))
}

//The paths of the fields present in `data` that a form shows (not hidden), the first item of an array only
function shownFields(schema: any, data: any, path: string = '', out: string[] = []): string[] {
    if (!schema || data === undefined || data === null) return out
    if (path && branches(schema).some((branch: any): boolean => !!branch.hidden)) return out
    if (path) out.push(path)
    if (Array.isArray(data)) {
        if (data.length && itemsOf(schema)) shownFields(itemsOf(schema), data[0], `${path}[0]`, out)
        return out
    }
    if (typeof data === 'object') for (const [key, value] of Object.entries(data)) shownFields(propertyOf(schema, key), value, path ? `${path}.${key}` : key, out)
    return out
}

//The paths of the autoCalculated fields present in `data`
function autoFields(schema: any, data: any, path: string = '', out: string[] = []): string[] {
    if (!schema || data === undefined || data === null) return out
    if (path && branches(schema).some((branch: any): boolean => !!branch.autoCalculated)) {
        out.push(path)
        return out
    }
    if (Array.isArray(data)) {
        if (itemsOf(schema)) data.forEach((item: any, index: number): string[] => autoFields(itemsOf(schema), item, `${path}[${index}]`, out))
        return out
    }
    if (typeof data === 'object') for (const [key, value] of Object.entries(data)) autoFields(propertyOf(schema, key), value, path ? `${path}.${key}` : key, out)
    return out
}

function leaveOut(data: any, path: string): void {
    const keys: string[] = path.split(/\.|(?=\[)/)
    const last: string = keys.pop()!
    const parent: any = keys.reduce((node: any, key: string): any => node === undefined || node === null ? node : (key.startsWith('[') ? node[Number(key.slice(1, -1))] : node[key]), data)
    if (parent === undefined || parent === null) return
    if (last.startsWith('[')) parent.splice(Number(last.slice(1, -1)), 1)
    else delete parent[last]
}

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

function errorPaths(layer: CodecDecodeResult): Set<string> {
    return new Set(layer.errors.filter((error: CodecErrorInfo): boolean => error.severity === undefined || error.severity === 'error').map((error: CodecErrorInfo): string => error.path))
}

test('a field left out is filled so the layer decodes back, or encode reports it', async (): Promise<void> => {
    const sources: {name: string, packet: Buffer}[] = AllPacketFixtureNames().map((name: string): {name: string, packet: Buffer} => ({name: name, packet: LoadPacket(name).buffer}))
    for (const stack of editorStacks()) sources.push({name: `edge ${stack.join('/')}`, packet: (await codec.encode(defaultInputs(stack))).packet})
    const silent: string[] = []
    let checks: number = 0
    for (const source of sources) {
        const captured: CodecDecodeResult[] = await codec.decode(source.packet)
        const layers: Layers = captured.map((layer: CodecDecodeResult): CodecEncodeInput => ({id: layer.id, data: structuredClone(layer.data)}))
        for (const layer of layers) for (const path of autoFields(SCHEMAS[layer.id], layer.data).reverse()) leaveOut(layer.data, path)
        const decoded: CodecDecodeResult[] = await codec.decode((await codec.encode(structuredClone(layers))).packet)
        const ids: string = decoded.map((layer: CodecDecodeResult): string => layer.id).join('/')
        //The autoCalculated fields of a few malformed fixtures are what holds their layers together
        if (ids !== captured.map((layer: CodecDecodeResult): string => layer.id).join('/')) continue
        for (let i: number = 0; i < layers.length; i++) {
            if (layers[i].id === 'raw' || layers[i].id === 'trailer') continue
            for (const path of shownFields(SCHEMAS[layers[i].id], layers[i].data)) {
                const edited: Layers = structuredClone(layers)
                leaveOut(edited[i].data, path)
                let result: CodecEncodeResult
                try {
                    result = await codec.encode(edited)
                } catch (e) {
                    continue
                }
                checks++
                if (result.errors.some((error: CodecErrorInfo): boolean => error.layerIndex === i && error.severity !== 'info')) continue
                const back: CodecDecodeResult[] = await codec.decode(result.packet)
                if (!back[i] || back[i].id !== layers[i].id) {
                    silent.push(`${source.name} · ${layers[i].id}.${path} left out: decodes as ${back.map((layer: CodecDecodeResult): string => layer.id).join('/')}`)
                    continue
                }
                const before: Set<string> = errorPaths(decoded[i])
                const added: CodecErrorInfo[] = back[i].errors.filter((error: CodecErrorInfo): boolean => (error.severity === undefined || error.severity === 'error') && !before.has(error.path))
                if (added.length) silent.push(`${source.name} · ${layers[i].id}.${path} left out: ${added.map((error: CodecErrorInfo): string => `${error.path}: ${error.message}`).join('; ')}`)
            }
        }
    }
    assert.ok(checks > 10000, `expected many checks, only ran ${checks}`)
    assert.deepStrictEqual(silent, [], `field(s) whose leaving out encode does not report, though the frame does not decode back:\n  ${silent.join('\n  ')}`)
})
