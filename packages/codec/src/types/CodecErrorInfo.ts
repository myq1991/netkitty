/**
 * How serious a recorded codec error is:
 * - `error`: the field could not be decoded/encoded as given (malformed bytes on decode; an internal
 *   failure or an unencodable value on encode, so the emitted layer may be incomplete).
 * - `warning`: encode wrote the layer but had to adjust or flag the input (value clamped to its
 *   range, a semantically odd value such as IPv4 version != 4, a checksum that could not be computed).
 * - `info`: the input left a field out ("Not Found"): encode used the field's default, or wrote none for
 *   a field the protocol lets be absent.
 */
export type CodecErrorSeverity = 'error' | 'warning' | 'info'

/**
 * A kind of problem, for telling problems apart without reading `message` (whose wording may change; a
 * code does not). Problems of other kinds carry no code.
 * - `NOT_FOUND`: a field is not there: left out of an encode input, or missing from the decoded bytes
 *   (message 'Not Found').
 * - `GIVEN_DIFFERS`: a given autoCalculated length, count or checksum differs from the value encode
 *   calculates for what is written; it is written as given. `given` and `calculated` hold the two values,
 *   `tcpContinuation` says whether the PDU may go on in the next TCP segment.
 * - `REQUIRED_LEFT_OUT`: a field the protocol requires was left out of an encode input and is not written
 *   (a GOOSE goosePdu field, an SV ASDU field), so the message lacks it.
 * - `NO_OCTETS`: an encode input layer that wrote no octets, which decode cannot find.
 * - `UNKNOWN_PROTOCOL`: an encode input whose id names no codec; nothing is written for it.
 * - `EXCEPTION`: a field's decode or encode failed with an exception (message 'Decode error: …' /
 *   'Encode error: …'); the layer may be incomplete.
 */
export type CodecErrorCode = 'NOT_FOUND' | 'GIVEN_DIFFERS' | 'REQUIRED_LEFT_OUT' | 'NO_OCTETS' | 'UNKNOWN_PROTOCOL' | 'EXCEPTION'

export type CodecErrorInfo = {
    id: string
    path: string
    message: string
    /** Always set by the built-in codec; optional in the type so hand-built entries stay valid. */
    severity?: CodecErrorSeverity
    /** The kind of problem, for the kinds that have one (see CodecErrorCode); absent otherwise. */
    code?: CodecErrorCode
    /**
     * encode() result only: the index in the encode() input array of the layer the problem is about (the
     * same index a CodecSchemaValidateError gives as `layerIndex`), problems recorded after every layer
     * is encoded (checksums, lengths) included. Decode results keep each layer's problems in that layer.
     */
    layerIndex?: number
    /** GIVEN_DIFFERS only: the value given, as the field holds it (a number, or a string for a hex or text field). */
    given?: number | string
    /** GIVEN_DIFFERS only: the value encode calculates for what is written, of the same type as `given`. */
    calculated?: number | string
    /**
     * GIVEN_DIFFERS only: true when the layer rides TCP and the given length is larger than the calculated
     * one, so the rest of the PDU may follow in the next segment (the message then ends with "(over TCP,
     * the rest may follow in the next segment)"); false otherwise.
     */
    tcpContinuation?: boolean
}
