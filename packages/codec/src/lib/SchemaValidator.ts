import {Ajv, ErrorObject, ValidateFunction} from 'ajv'
import {Address6} from 'ip-address'
import {ProtocolJSONSchema} from '../schema/ProtocolJSONSchema'
import {CodecSchemaValidateError, CodecSchemaValidationIssue} from '../errors/CodecSchemaValidateError'
import {StringContentEncodingEnum} from './StringContentEncodingEnum'

/**
 * Dotted-quad IPv4: four 0–255 decimal octets. Leading zeros ('010') are accepted because encode
 * parses each octet as decimal (IPv4ToBuffer), so such input already encoded deterministically.
 */
const IPV4_PATTERN: RegExp = /^((25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(25[0-5]|2[0-4]\d|[01]?\d?\d)$/

/** Colon-separated 6-octet MAC (what decode emits and encode parses). */
const MAC_PATTERN: RegExp = /^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$/

/** Hex digits only (either case); the even length is checked by IsHexString. */
const HEX_DIGITS: RegExp = /^[0-9a-fA-F]*$/

/**
 * A hex byte string: an even number of hex digits, either case, nothing else (no spaces, no 0x
 * prefix). The empty string is zero bytes. This is what decode emits for every hex field, so a
 * decoded value always re-encodes; anything else used to be written in a field-dependent way
 * (cut at the first bad character, or zeroed, with an odd last digit dropped or padded in front).
 * A function rather than a grouped regex: it runs on every payload on every encode.
 */
function IsHexString(value: string): boolean {
    return value.length % 2 === 0 && HEX_DIGITS.test(value)
}

/** A BigInt-convertible integer string: decimal (optionally negative) or 0x-hex. */
const BIGINT_PATTERN: string = '^(-?[0-9]+|0[xX][0-9a-fA-F]+)$'

/** Ajv `format` name each address / hex content encoding validates against. */
const CONTENT_ENCODING_FORMATS: Record<string, string> = {
    [StringContentEncodingEnum.HEX]: 'hex',
    [StringContentEncodingEnum.IPv4]: 'ipv4',
    [StringContentEncodingEnum.IPv6]: 'ipv6',
    [StringContentEncodingEnum.MAC]: 'mac'
}

/**
 * Derive the validation keywords a string field's `contentEncoding` implies, in place: a hex/ipv4/ipv6/mac
 * field gets `format: 'hex'|'ipv4'|'ipv6'|'mac'`, a bigint field gets a numeric `pattern`. An explicit
 * `format`/`pattern` on the field is left alone. Applied to every published schema (PROTOCOL_SCHEMA)
 * and to every compiled validator, so the shape a UI sees and the shape encode enforces are the same,
 * and every hex/address field is constrained consistently without repeating the keyword per field.
 * A consumer compiling a published schema with its own Ajv registers these formats as
 * CompileSchemaValidator does.
 */
export function DeriveContentConstraints<T>(node: T): T {
    if (!node || typeof node !== 'object') return node
    if (Array.isArray(node)) {
        node.forEach((item: unknown): unknown => DeriveContentConstraints(item))
        return node
    }
    const schemaNode: Record<string, any> = node as Record<string, any>
    const encoding: unknown = schemaNode.contentEncoding
    if (typeof encoding === 'string') {
        if (CONTENT_ENCODING_FORMATS[encoding] && schemaNode.format === undefined) schemaNode.format = CONTENT_ENCODING_FORMATS[encoding]
        if (encoding === StringContentEncodingEnum.BIGINT && schemaNode.pattern === undefined) schemaNode.pattern = BIGINT_PATTERN
    }
    for (const key of ['properties', 'items', 'anyOf', 'oneOf', 'allOf', 'definitions', '$defs']) {
        const child: unknown = schemaNode[key]
        if (!child || typeof child !== 'object') continue
        if (key === 'properties' || key === 'definitions' || key === '$defs') Object.values(child as Record<string, unknown>).forEach((value: unknown): unknown => DeriveContentConstraints(value))
        else DeriveContentConstraints(child)
    }
    return node
}

//Own-property slot on each header class holding its compiled validator. Own (not inherited) so a
//custom codec extending a built-in compiles its own schema instead of reusing the base class's.
const VALIDATOR_KEY: string = '__validate'

/**
 * Compile the Ajv shape validator for a protocol schema. The schema's decode/encode closures are
 * stripped first (the same JSON round-trip that produces PROTOCOL_SCHEMA), so only the declarative
 * shell is compiled. One place for the Ajv options keeps every validator identical.
 */
export function CompileSchemaValidator(schema: ProtocolJSONSchema): ValidateFunction {
    const ajv: Ajv = new Ajv({
        strict: false,
        useDefaults: true,
        coerceTypes: true
    })
    ajv.addFormat('hex', IsHexString)
    ajv.addFormat('ipv4', IPV4_PATTERN)
    ajv.addFormat('ipv6', (value: string): boolean => Address6.isValid(value))
    ajv.addFormat('mac', MAC_PATTERN)
    return ajv.compile(DeriveContentConstraints(JSON.parse(JSON.stringify(schema))))
}

/**
 * The validator for a header class, compiled on first use and cached on that class. Compiling all
 * ~190 schemas eagerly cost ~0.5 s at `new Codec()`; lazily, a codec only pays for the protocols it
 * actually encodes.
 */
export function SchemaValidatorOf(headerClass: object, schema: ProtocolJSONSchema): ValidateFunction {
    if (Object.hasOwn(headerClass, VALIDATOR_KEY)) return (headerClass as Record<string, ValidateFunction>)[VALIDATOR_KEY]
    const validate: ValidateFunction = CompileSchemaValidator(schema)
    Object.defineProperty(headerClass, VALIDATOR_KEY, {enumerable: false, configurable: false, writable: false, value: validate})
    return validate
}

/**
 * Ajv instancePath (JSON Pointer, '/goosePdu/allData/0/dataType') → the dotted field path the codec
 * uses everywhere else for errors ('goosePdu.allData[0].dataType'). A 'required' /
 * 'additionalProperties' error points at the parent object, so the named property is appended.
 */
export function AjvErrorFieldPath(error: ErrorObject): string {
    const segments: string[] = error.instancePath
        .split('/')
        .slice(1)
        .map((segment: string): string => segment.replace(/~1/g, '/').replace(/~0/g, '~'))
    const params: Record<string, unknown> = error.params as Record<string, unknown>
    if (error.keyword === 'required' && typeof params.missingProperty === 'string') segments.push(params.missingProperty)
    if (error.keyword === 'additionalProperties' && typeof params.additionalProperty === 'string') segments.push(params.additionalProperty)
    let path: string = ''
    for (const segment of segments) {
        if (/^\d+$/.test(segment)) path += `[${segment}]`
        else path += path ? `.${segment}` : segment
    }
    return path
}

/**
 * The message for the reported failure. Ajv's, except where it does not say what is wrong:
 * - a variant discriminator (TCP `option`, GOOSE `dataType`…): every variant reports its own constant at
 *   the same field ("must be equal to constant"), so the message lists the values the variants accept;
 * - a property a variant does not allow (`{not: {}}`, a named TCP option's `kind`): "must not be present".
 */
function PrimaryMessage(primary: CodecSchemaValidationIssue, errors: CodecSchemaValidationIssue[]): string {
    if (primary.keyword === 'not' && /\/properties\/[^/]+\/not$/.test(primary.schemaPath)) return 'must not be present'
    const allowed: string[] = errors
        .filter((issue: CodecSchemaValidationIssue): boolean => issue.keyword === 'const' && issue.instancePath === primary.instancePath)
        .map((issue: CodecSchemaValidationIssue): string => (typeof issue.params.allowedValue === 'string' ? `'${issue.params.allowedValue}'` : String(issue.params.allowedValue)))
    if (allowed.length < 2) return primary.message ? primary.message : 'Unknown Error'
    const values: string = `must be one of ${[...new Set(allowed)].join(', ')}`
    //A sibling variant whose discriminator is not a constant (Hop-by-Hop Custom's numeric type) adds its own form
    return primary.keyword === 'const' ? values : `${values} or ${primary.message.replace(/^must be /, '')}`
}

/** Build the thrown error for a failed validation, carrying the layer, the field path and Ajv's errors. */
export function SchemaValidateErrorOf(layerId: string, ajvErrors: ErrorObject[] | null | undefined): CodecSchemaValidateError {
    const errors: CodecSchemaValidationIssue[] = (ajvErrors ? ajvErrors : []).map((error: ErrorObject): CodecSchemaValidationIssue => ({
        instancePath: error.instancePath,
        schemaPath: error.schemaPath,
        keyword: error.keyword,
        params: error.params as Record<string, unknown>,
        message: error.message ? error.message : '',
        path: AjvErrorFieldPath(error)
    }))
    //Report the most specific failure. Inside an anyOf (option/item variants) Ajv lists every failed
    //branch, and the first is usually just "must be equal to constant" on the variant discriminator
    //of a branch that was never meant to match; the deepest instancePath is the real offending field.
    //At equal depth a non-`const` failure wins over a sibling variant's discriminator mismatch. Ties
    //otherwise keep Ajv's order, so a plain (non-anyOf) failure reports exactly Ajv's first error.
    const score: (issue: CodecSchemaValidationIssue) => number = (issue: CodecSchemaValidationIssue): number => issue.instancePath.split('/').length * 2 + (issue.keyword === 'const' ? 0 : 1)
    const primary: CodecSchemaValidationIssue | undefined = errors.reduce((best: CodecSchemaValidationIssue | undefined, issue: CodecSchemaValidationIssue): CodecSchemaValidationIssue => (!best || score(issue) > score(best) ? issue : best), undefined)
    return new CodecSchemaValidateError(primary ? PrimaryMessage(primary, errors) : 'Unknown Error', {
        layerId: layerId,
        path: primary ? primary.path : '',
        errors: errors
    })
}
