package dev.fuzegate.contracts.schema;

/**
 * A named object member.
 *
 * @param name wire name (snake_case)
 * @param type member type
 * @param required whether the member must be present (optional members are omitted, never null)
 */
public record FieldSpec(String name, TypeSpec type, boolean required) {}
