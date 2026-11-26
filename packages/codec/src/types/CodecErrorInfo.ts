/**
 * How serious a recorded codec error is:
 * - `error`: the field could not be decoded/encoded as given (malformed bytes on decode; an internal
 *   failure or an unencodable value on encode, so the emitted layer may be incomplete).
 * - `warning`: encode wrote the layer but had to adjust or flag the input (value clamped to its
 *   range, a semantically odd value such as IPv4 version != 4, a checksum that could not be computed).
 * - `info`: encode used a field's default because the input left it out ("Not Found").
 */
export type CodecErrorSeverity = 'error' | 'warning' | 'info'

export type CodecErrorInfo = {
    id: string
    path: string
    message: string
    /** Always set by the built-in codec; optional in the type so hand-built entries stay valid. */
    severity?: CodecErrorSeverity
}
