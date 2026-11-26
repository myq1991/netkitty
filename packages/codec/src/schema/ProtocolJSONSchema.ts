import {JSONSchema7, JSONSchema7Definition} from 'json-schema'
import {ProtocolFieldJSONSchemaDefinition} from './ProtocolFieldJSONSchemaDefinition'

export interface ProtocolJSONSchema extends JSONSchema7 {
    //Optional one-line Info template for a header (Wireshark's Info column). ${dotted.field}
    //placeholders are substituted from the decoded data. Serializable (survives PROTOCOL_SCHEMA
    //stripping); read-only, never affects decode/encode.
    summary?: string
    $defs?: {
        [key: string]: JSONSchema7Definition;
    } | undefined;

    items?: ProtocolFieldJSONSchemaDefinition | ProtocolFieldJSONSchemaDefinition[] | undefined;
    additionalItems?: JSONSchema7Definition | undefined;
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
