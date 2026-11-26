import {NetKittyError, ErrorCode} from '@netkitty/errors'

/** One Ajv validation failure, plus the dotted field path the codec uses for its other errors. */
export type CodecSchemaValidationIssue = {
    /** Ajv JSON Pointer to the offending value inside the layer's data, e.g. '/flags/rb'. */
    instancePath: string
    /** Ajv JSON Pointer to the failing keyword inside the schema. */
    schemaPath: string
    /** The failing JSON Schema keyword, e.g. 'minLength', 'enum', 'format'. */
    keyword: string
    /** Keyword-specific details from Ajv, e.g. {limit: 7}. */
    params: Record<string, unknown>
    message: string
    /** Dotted field path inside the layer, e.g. 'flags.rb' or 'options[0].kind'. */
    path: string
}

/**
 * Thrown at the encode entry point when an input fails Ajv shape validation against the header schema.
 * `layerId` / `layerIndex` name the input layer, `path` the field inside it (same dotted form as
 * `result.errors[].path`), and `errors` carries Ajv's own error objects. `message` is Ajv's message for
 * the first failure.
 */
export class CodecSchemaValidateError extends NetKittyError {
    public errno: number = ErrorCode.E_CODEC_SCHEMA_VALIDATE.errno
    public code: string = ErrorCode.E_CODEC_SCHEMA_VALIDATE.code

    /** PROTOCOL_ID of the input layer that failed validation, e.g. 'ipv4'. */
    public layerId: string = ''

    /** Index of that layer in the encode() input array; -1 when validate() was called directly. */
    public layerIndex: number = -1

    /** Dotted path of the failing field inside the layer, e.g. 'sip'. '' when the layer data itself failed. */
    public path: string = ''

    /** Every Ajv error reported for this layer (validation stops at the first failing keyword). */
    public errors: CodecSchemaValidationIssue[] = []

    constructor(message?: string, details?: {layerId?: string, layerIndex?: number, path?: string, errors?: CodecSchemaValidationIssue[]}) {
        super(message)
        if (details) {
            if (details.layerId !== undefined) this.layerId = details.layerId
            if (details.layerIndex !== undefined) this.layerIndex = details.layerIndex
            if (details.path !== undefined) this.path = details.path
            if (details.errors !== undefined) this.errors = details.errors
        }
    }
}
