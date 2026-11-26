import {test} from 'node:test'
import assert from 'node:assert'
import {codec} from '../lib/RoundTrip'
import {Codec} from '../../src/Codec'
import {BaseHeader} from '../../src/abstracts/BaseHeader'
import {ProtocolJSONSchema} from '../../src/schema/ProtocolJSONSchema'
import {CodecEncodeResult} from '../../src/types/CodecEncodeResult'
import {CodecErrorInfo} from '../../src/types/CodecErrorInfo'

//Follow a local '#/…' $ref inside a protocol schema (GOOSE Structure items reference allData).
function ResolveRef(root: any, node: any): any {
    if (!node || !node.$ref) return node
    return (node.$ref as string).replace(/^#\//, '').split('/').reduce((object: any, key: string): any => (object ? object[key] : undefined), root)
}

//The sparsest input a form can submit: every object present but empty, every array holding one bare
//item per anyOf variant that carries only its const discriminators. Optional data is all absent.
function MinimalInput(root: any, node: any, depth: number = 0): any {
    node = ResolveRef(root, node)
    if (!node || depth > 4) return undefined
    if (node.type === 'object' || node.properties) {
        const object: Record<string, any> = {}
        for (const [key, child] of Object.entries(node.properties || {})) {
            const resolved: any = ResolveRef(root, child)
            if (resolved && resolved.const !== undefined) object[key] = resolved.const
            else if (resolved && (resolved.type === 'array' || resolved.type === 'object')) {
                const value: any = MinimalInput(root, resolved, depth + 1)
                if (value !== undefined) object[key] = value
            }
        }
        return object
    }
    if (node.type === 'array' && node.items) {
        const items: any = ResolveRef(root, node.items)
        const variants: any[] = items.anyOf || items.oneOf || [items]
        return variants.map((variant: any): any => MinimalInput(root, variant, depth + 1)).filter((value: any): boolean => value !== undefined)
    }
    return undefined
}

// Missing optional data must be treated as empty, never crash a field closure: an internal exception
// surfaces as an unreadable "Encode error: Cannot read properties of undefined" and leaves the layer
// half-written. Encode every protocol from {} and from its minimal per-variant input.
test('every protocol encodes sparse input without an internal exception', async (): Promise<void> => {
    const crashes: string[] = []
    for (const codecSchema of codec.CODEC_SCHEMAS) {
        for (const data of [{}, MinimalInput(codecSchema.schema, codecSchema.schema)]) {
            let result: CodecEncodeResult
            try {
                result = await codec.encode([{id: codecSchema.id, data: data}])
            } catch (e) {
                if ((e as Error).name !== 'CodecSchemaValidateError') crashes.push(`${codecSchema.id}: threw ${(e as Error).name}: ${(e as Error).message}`)
                continue
            }
            for (const error of result.errors) {
                if (/^(Encode|Decode) error:/.test(error.message)) crashes.push(`${codecSchema.id}.${error.path}: ${error.message}`)
            }
        }
    }
    assert.deepStrictEqual(crashes, [], `internal encode exceptions:\n  ${crashes.join('\n  ')}`)
})

test('TCP generic option: kind 0/1 is a single octet, a data-less kind is the bare kind+length pair', async (): Promise<void> => {
    const optionsHex: (options: any[]) => Promise<string> = async (options: any[]): Promise<string> => {
        const result: CodecEncodeResult = await codec.encode([{id: 'eth', data: {}}, {id: 'ipv4', data: {}}, {id: 'tcp', data: {options: options}}])
        assert.deepStrictEqual(result.errors.filter((error: CodecErrorInfo): boolean => error.id === 'tcp' && error.message !== 'Not Found'), [])
        return result.packet.subarray(14 + 20 + 20).toString('hex')
    }
    assert.strictEqual(await optionsHex([{kind: 1}]), await optionsHex([{option: 'NOP'}]))
    assert.strictEqual(await optionsHex([{kind: 1}]), '01000000')
    assert.strictEqual(await optionsHex([{kind: 0}]), '00000000')
    assert.strictEqual(await optionsHex([{kind: 30}]), '1e020000')
    assert.strictEqual(await optionsHex([{kind: 30, data: 'abcd'}]), '1e04abcd')
})

test('GOOSE: a Structure with no value encodes as an empty Structure', async (): Promise<void> => {
    const encode: (item: any) => Promise<CodecEncodeResult> = (item: any): Promise<CodecEncodeResult> => codec.encode([{id: 'eth', data: {}}, {id: 'goose', data: {goosePdu: {gocbRef: 'a', datSet: 'b', goID: 'c', allData: [item]}}}])
    const withoutValue: CodecEncodeResult = await encode({dataType: 'Structure'})
    const withEmptyValue: CodecEncodeResult = await encode({dataType: 'Structure', value: []})
    assert.strictEqual(withoutValue.packet.toString('hex'), withEmptyValue.packet.toString('hex'))
    assert.deepStrictEqual(withoutValue.errors.filter((error: CodecErrorInfo): boolean => /error:/.test(error.message)), [])
})

test('UDP with no IP layer beneath records a checksum error instead of throwing', async (): Promise<void> => {
    const result: CodecEncodeResult = await codec.encode([{id: 'udp', data: {}}])
    assert.strictEqual(result.packet.length, 8)
    assert.ok(result.errors.some((error: CodecErrorInfo): boolean => error.id === 'udp' && error.path === 'checksum' && /no IP layer/.test(error.message)))
})

class Throwing extends BaseHeader {
    public readonly SCHEMA: ProtocolJSONSchema = {
        type: 'object',
        properties: {
            ok: {
                type: 'integer',
                decode: (): void => this.instance.ok.setValue(this.readBytes(0, 1)[0]),
                encode: (): void => this.writeBytes(0, Buffer.from([1]))
            },
            nested: {
                type: 'object',
                properties: {
                    boom: {
                        type: 'integer',
                        decode: (): void => {
                            throw new Error('decode boom')
                        },
                        encode: (): void => {
                            throw new Error('encode boom')
                        }
                    }
                }
            },
            late: {
                type: 'integer',
                decode: (): void => {
                    this.addPostPacketDecodeHandler((): void => {
                        throw new Error('late decode boom')
                    })
                },
                encode: (): void => {
                    this.addPostPacketEncodeHandler((): void => {
                        throw new Error('late encode boom')
                    })
                }
            }
        }
    }
    public readonly id: string = 'throwing'
    public readonly name: string = 'Throwing'
    public readonly nickname: string = 'THROW'
    public readonly matchKeys: string[] = ['ethertype:88b5']

    public match(): boolean {
        return !!this.prevCodecModule && this.prevCodecModule.instance.etherType.getValue() === '88b5'
    }
}

test('an exception inside a field closure or its post handler is attributed to that field', async (): Promise<void> => {
    const throwingCodec: Codec = new Codec([Throwing as any])
    const encoded: CodecEncodeResult = await throwingCodec.encode([{id: 'eth', data: {etherType: '88b5'}}, {id: 'throwing', data: {}}])
    const encodeErrors: {path: string, message: string}[] = encoded.errors
        .filter((error: CodecErrorInfo): boolean => error.id === 'throwing')
        .map((error: CodecErrorInfo): {path: string, message: string} => ({path: error.path, message: error.message}))
    assert.deepStrictEqual(encodeErrors, [
        {path: 'nested.boom', message: 'Encode error: encode boom'},
        {path: 'late', message: 'Encode error: late encode boom'}
    ])
    const decoded: any[] = await throwingCodec.decode(encoded.packet)
    const layer: any = decoded.find((result: any): boolean => result.id === 'throwing')
    assert.deepStrictEqual(layer.errors.map((error: CodecErrorInfo): {path: string, message: string} => ({path: error.path, message: error.message})), [
        {path: 'nested.boom', message: 'Decode error: decode boom'},
        {path: 'late', message: 'Decode error: late decode boom'}
    ])
})

// Every recorded error carries a severity so a UI can tell a defaulted field from a real problem:
// decode → error; encode → info for a defaulted ('Not Found') field, warning for an adjusted/odd value
// still written, error for an internal failure or an unknown layer.
test('recorded errors carry a severity by phase and kind', async (): Promise<void> => {
    const encoded: CodecEncodeResult = await codec.encode([{id: 'eth', data: {}}, {id: 'ipv4', data: {version: 5}}, {id: 'no-such-layer', data: {}}])
    const severityOf: (id: string, message: string) => string | undefined = (id: string, message: string): string | undefined => encoded.errors.find((error: CodecErrorInfo): boolean => error.id === id && error.message === message)?.severity
    assert.strictEqual(severityOf('eth', 'Not Found'), 'info')
    assert.strictEqual(severityOf('ipv4', 'Not Found'), 'info')
    assert.strictEqual(severityOf('ipv4', 'IPv4 version should be 4'), 'warning')
    assert.strictEqual(severityOf('no-such-layer', 'Unknown protocol id: no-such-layer'), 'error')
    assert.ok(encoded.errors.every((error: CodecErrorInfo): boolean => !!error.severity))

    const bogusVersion: CodecEncodeResult = await codec.encode([{id: 'eth', data: {etherType: '0800'}}, {id: 'ipv4', data: {version: 5}}])
    const decoded: any[] = await codec.decode(bogusVersion.packet)
    const decodeErrors: CodecErrorInfo[] = decoded.flatMap((layer: any): CodecErrorInfo[] => layer.errors)
    assert.ok(decodeErrors.length > 0)
    assert.ok(decodeErrors.every((error: CodecErrorInfo): boolean => error.severity === 'error'))

    const throwing: CodecEncodeResult = await new Codec([Throwing as any]).encode([{id: 'eth', data: {etherType: '88b5'}}, {id: 'throwing', data: {}}])
    assert.ok(throwing.errors.filter((error: CodecErrorInfo): boolean => error.id === 'throwing').every((error: CodecErrorInfo): boolean => error.severity === 'error'))
})

test('a defaulted field is reported as exactly "Not Found" by every header (TLS used "Not found")', async (): Promise<void> => {
    const messages: Set<string> = new Set()
    for (const id of ['tls-alert', 'tls-appdata', 'tls-ccsp', 'tls-handshake']) {
        const result: CodecEncodeResult = await codec.encode([{id: 'eth', data: {}}, {id: 'ipv4', data: {}}, {id: 'tcp', data: {}}, {id: id, data: {}}])
        result.errors.filter((error: CodecErrorInfo): boolean => error.id === id).forEach((error: CodecErrorInfo): Set<string> => messages.add(error.message))
    }
    assert.ok(messages.has('Not Found'))
    assert.ok(!messages.has('Not found'))
})

// A field whose value selects how a layer is encoded must not accept a value that selects nothing.
// gelf.form is a closed set (decode only yields these three): an unknown form used to encode a 0-byte
// GELF layer with no error, so the layer silently vanished on re-decode.
test('GELF form is a closed enum; an unknown form is rejected instead of encoding an empty layer', async (): Promise<void> => {
    const formSchema: any = codec.CODEC_SCHEMAS.find((codecSchema: any): boolean => codecSchema.id === 'gelf')!.schema.properties!.form
    assert.deepStrictEqual(formSchema.enum, ['chunked', 'gzip', 'uncompressed'])
    const stack: (form?: string) => {id: string, data: any}[] = (form?: string): {id: string, data: any}[] => [
        {id: 'eth', data: {etherType: '0800'}}, {id: 'ipv4', data: {protocol: 17}}, {id: 'udp', data: {dstport: 12201}},
        {id: 'gelf', data: form === undefined ? {message: '7b7d'} : {form: form, message: '7b7d'}}
    ]
    for (const form of ['test', 'zlib', 'plain']) {
        await assert.rejects(codec.encode(stack(form)), (e: any): boolean => e.name === 'CodecSchemaValidateError' && e.layerId === 'gelf' && e.path === 'form')
    }
    for (const form of [undefined, 'uncompressed', 'chunked']) {
        const result: CodecEncodeResult = await codec.encode(stack(form))
        const decoded: any[] = await codec.decode(result.packet)
        assert.ok(decoded.some((layer: any): boolean => layer.id === 'gelf'), `form ${form} should re-decode as gelf`)
    }
})

// Name-valued fields whose domain is open (a known name, or the numeric code decode stores for an
// unnamed one) cannot be a hard enum; an unrecognized name is reported as an error instead of being
// silently encoded as 0.
test('TLS / IEC 104 name fields report an unknown name instead of silently encoding 0', async (): Promise<void> => {
    const tcpStack: {id: string, data: any}[] = [{id: 'eth', data: {}}, {id: 'ipv4', data: {}}, {id: 'tcp', data: {}}]
    const cases: {id: string, data: any, path: string}[] = [
        {id: 'tls-alert', data: {levelType: 'bogus'}, path: 'levelType'},
        {id: 'tls-alert', data: {descriptionType: 'bogus'}, path: 'descriptionType'},
        {id: 'tls-handshake', data: {handshakeType: 'bogus'}, path: 'handshakeType'},
        {id: 'tls-heartbeat', data: {heartbeatType: 'bogus'}, path: 'heartbeatType'},
        {id: 'IEC104_I_Frame', data: {apciType: 'bogus'}, path: 'apciType'},
        {id: 'IEC104_S_Frame', data: {apciType: 'bogus'}, path: 'apciType'},
        {id: 'IEC104_U_Frame', data: {apciType: 'bogus'}, path: 'apciType'}
    ]
    for (const {id, data, path} of cases) {
        const result: CodecEncodeResult = await codec.encode([...tcpStack, {id: id, data: data}])
        assert.ok(result.errors.some((error: CodecErrorInfo): boolean => error.id === id && error.path === path && error.severity === 'error' && /^Unknown/.test(error.message)), `${id}.${path}`)
    }
    //A numeric code (what decode stores for an unnamed value) is still encoded verbatim, unreported.
    const numeric: CodecEncodeResult = await codec.encode([...tcpStack, {id: 'tls-alert', data: {levelType: '7', descriptionType: '200'}}])
    assert.deepStrictEqual(numeric.errors.filter((error: CodecErrorInfo): boolean => error.id === 'tls-alert' && /^Unknown/.test(error.message)), [])
    assert.strictEqual(numeric.packet.subarray(54 + 5, 54 + 7).toString('hex'), '07c8')
    //The record-level TLS version is a closed set (names, or '0' for an unrecognized one).
    await assert.rejects(codec.encode([...tcpStack, {id: 'tls-alert', data: {version: 'TLS9'}}]), (e: any): boolean => e.path === 'version')
})

test('IEC 104 S-frame left without apciType encodes the S-format bit (it encoded the I-format bit)', async (): Promise<void> => {
    const encode: (data: any) => Promise<CodecEncodeResult> = (data: any): Promise<CodecEncodeResult> => codec.encode([{id: 'eth', data: {}}, {id: 'ipv4', data: {}}, {id: 'tcp', data: {}}, {id: 'IEC104_S_Frame', data: data}])
    assert.strictEqual((await encode({})).packet.toString('hex'), (await encode({apciType: 'S-Format'})).packet.toString('hex'))
    assert.strictEqual((await encode({})).packet.toString('hex') === (await encode({apciType: '0'})).packet.toString('hex'), false)
})

test('IEC 104 U-frame: an explicit controlField is kept when apciType is left out, and stays 4 octets', async (): Promise<void> => {
    const encode: (data: any) => Promise<CodecEncodeResult> = (data: any): Promise<CodecEncodeResult> => codec.encode([{id: 'eth', data: {}}, {id: 'ipv4', data: {}}, {id: 'tcp', data: {}}, {id: 'IEC104_U_Frame', data: {startByte: 104, apduLength: 4, ...data}}])
    assert.strictEqual((await encode({controlField: '43000000'})).packet.subarray(54).toString('hex'), '680443000000')
    //Both left out: the controlField default, STARTDT act.
    assert.strictEqual((await encode({})).packet.subarray(54).toString('hex'), '680407000000')
    assert.strictEqual((await encode({apciType: 'U-Format Type:Test Frame Confirmation'})).packet.subarray(54).toString('hex'), '680483000000')
})

test('encode() never changes the input objects: no schema defaults or coerced types are written back', async (): Promise<void> => {
    //tpkt/cotp/s7comm fill signature defaults; tcp.dstport is a numeric string Ajv coerces to a number.
    const input: {id: string, data: any}[] = [
        {id: 'eth', data: {}},
        {id: 'ipv4', data: {}},
        {id: 'tcp', data: {dstport: '102'}},
        {id: 'tpkt', data: {}},
        {id: 'cotp', data: {}},
        {id: 's7comm', data: {}}
    ]
    const before: string = JSON.stringify(input)
    const result: CodecEncodeResult = await codec.encode(input)
    assert.strictEqual(JSON.stringify(input), before, 'input left exactly as given')
    const redecoded: {id: string, data: any}[] = await codec.decode(result.packet)
    assert.deepStrictEqual(redecoded.map((layer: {id: string}): string => layer.id), ['eth', 'ipv4', 'tcp', 'tpkt', 'cotp', 's7comm'])
    assert.strictEqual(redecoded[2].data.dstport, 102, 'the coerced value is still what gets encoded')
    //Encoding the same input again gives the same bytes (nothing stale was replayed).
    assert.strictEqual((await codec.encode(input)).packet.toString('hex'), result.packet.toString('hex'))
})

test('an autoCalculated field given as 0 is written as 0; left out it is computed', async (): Promise<void> => {
    const stack: (udp: object) => {id: string, data: any}[] = (udp: object): {id: string, data: any}[] => [
        {id: 'eth', data: {dmac: '02:00:00:00:00:02', smac: '02:00:00:00:00:01'}},
        {id: 'ipv4', data: {sip: '10.0.0.1', dip: '10.0.0.2'}},
        {id: 'udp', data: {srcport: 1000, dstport: 2000, ...udp}},
        {id: 'raw', data: {data: '6869'}}
    ]
    const given: {id: string, data: any}[] = await codec.decode((await codec.encode(stack({checksum: 0, length: 0}))).packet)
    assert.strictEqual(given[2].data.checksum, 0, 'udp.checksum 0 is sent as 0 (no checksum)')
    assert.strictEqual(given[2].data.length, 0, 'udp.length 0 is sent as 0')
    const computed: {id: string, data: any}[] = await codec.decode((await codec.encode(stack({}))).packet)
    assert.strictEqual(computed[2].data.length, 10, 'left out, udp.length is computed')
    assert.notStrictEqual(computed[2].data.checksum, 0, 'left out, udp.checksum is computed')
})
