import {Ajv, ErrorObject, ValidateFunction} from 'ajv'
import {ProtocolJSONSchema} from '../schema/ProtocolJSONSchema'
import {CodecSchemaValidateError, CodecSchemaValidationIssue} from '../errors/CodecSchemaValidateError'

//Own-property slot on each header class holding its compiled validator. Own (not inherited) so a
//custom codec extending a built-in compiles its own schema instead of reusing the base class's.
const VALIDATOR_KEY: string = '__validate'

/**
 * Compile the Ajv shape validator for a protocol schema. The schema's decode/encode closures are
 * stripped first (the same JSON round-trip that produces PROTOCOL_SCHEMA), so only the declarative
 * shell is compiled. One place for the Ajv options keeps every validator identical.
 */
export function CompileSchemaValidator(schema: ProtocolJSONSchema): ValidateFunction {
    return new Ajv({
        strict: false,
        useDefaults: true,
        coerceTypes: true
    }).compile(JSON.parse(JSON.stringify(schema)))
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
    return new CodecSchemaValidateError(primary && primary.message ? primary.message : 'Unknown Error', {
        layerId: layerId,
        path: primary ? primary.path : '',
        errors: errors
    })
}
