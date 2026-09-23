package dev.fuzegate.contracts.schema;

/**
 * Declarative type of a contract member. One spec drives both strict validation ({@link
 * SchemaValidator}) and the exported JSON Schema ({@link JsonSchemaExporter}), so they cannot
 * drift.
 */
public sealed interface TypeSpec
    permits StringSpec, IntegerSpec, BooleanSpec, ArraySpec, ObjectSpec, MapSpec {

  String description();
}
