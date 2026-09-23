package dev.fuzegate.contracts.schema;

/**
 * An object used as a bounded map from identifier keys to values of one type.
 *
 * @param keys key rules (an identifier spec)
 * @param values value type
 * @param maxEntries maximum number of entries
 * @param description human-readable description
 */
public record MapSpec(StringSpec keys, TypeSpec values, int maxEntries, String description)
    implements TypeSpec {}
