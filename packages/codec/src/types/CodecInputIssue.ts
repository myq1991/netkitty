/**
 * A rule an input breaks that its schema cannot state, found by a header's inputIssues() after the schema
 * passed: reported as a CodecSchemaValidateError, `keyword` and `params` taking the place of Ajv's.
 */
export type CodecInputIssue = {
    /** Dotted field path inside the layer, e.g. 'items'. */
    path: string
    /** A name for the rule, e.g. 'maxHeaderLength'. */
    keyword: string
    params: Record<string, unknown>
    message: string
}
