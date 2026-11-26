import {JSONSchema7} from 'json-schema'
import {ProtocolFieldJSONSchemaDefinition} from './ProtocolFieldJSONSchemaDefinition'

export interface ProtocolFieldJSONSchema extends JSONSchema7 {

    encode?: () => void | Promise<void>

    decode?: () => void | Promise<void>

    label?: string

    hidden?: boolean

    //Encode ignores this field's value: changing it never changes the encoded bytes. Set on
    //display-only projections decoded from a verbatim field (the real encode authority) and on
    //values encode always derives itself. On an object/array it covers every descendant. Standard
    //JSON Schema annotation — Ajv does not validate against it.
    readOnly?: boolean

    //Encode computes this field from the rest of the packet (length, checksum, count, offset…)
    //when the input leaves it out — or sets it to 0 where that is the field's convention — while an
    //explicit value is still written as given. Annotation only.
    autoCalculated?: boolean

    //Encode pads this variable-length field with zero bytes to a multiple of N bytes, so the bytes
    //it occupies on the wire can exceed the given value. Annotation only.
    byteAlignment?: number

    $defs?: {
        [key: string]: ProtocolFieldJSONSchemaDefinition;
    } | undefined;

    items?: ProtocolFieldJSONSchemaDefinition | ProtocolFieldJSONSchemaDefinition[] | undefined;

    additionalItems?: ProtocolFieldJSONSchemaDefinition | undefined;
    contains?: ProtocolFieldJSONSchemaDefinition | undefined;

    properties?: {
        [key: string]: ProtocolFieldJSONSchemaDefinition;
    } | undefined;
    patternProperties?: {
        [key: string]: ProtocolFieldJSONSchemaDefinition;
    } | undefined;
    additionalProperties?: ProtocolFieldJSONSchemaDefinition | boolean | undefined;
    dependencies?: {
        [key: string]: ProtocolFieldJSONSchemaDefinition | string[];
    } | undefined;
    propertyNames?: ProtocolFieldJSONSchemaDefinition | undefined;

    if?: ProtocolFieldJSONSchemaDefinition | undefined;
    then?: ProtocolFieldJSONSchemaDefinition | undefined;
    else?: ProtocolFieldJSONSchemaDefinition | undefined;

    allOf?: ProtocolFieldJSONSchemaDefinition[] | undefined;
    anyOf?: ProtocolFieldJSONSchemaDefinition[] | undefined;
    oneOf?: ProtocolFieldJSONSchemaDefinition[] | undefined;
    not?: ProtocolFieldJSONSchemaDefinition | undefined;

    definitions?: {
        [key: string]: ProtocolFieldJSONSchemaDefinition;
    } | undefined;
}
