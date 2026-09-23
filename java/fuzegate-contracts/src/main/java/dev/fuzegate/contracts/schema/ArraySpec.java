package dev.fuzegate.contracts.schema;

/**
 * An array member.
 *
 * @param items item type
 * @param minItems minimum item count
 * @param maxItems maximum item count
 * @param set true when the array is a set: items must be unique (by canonical bytes) and order is
 *     not significant; decoders sort items so equivalent sets have identical canonical bytes
 * @param description human-readable description
 */
public record ArraySpec(TypeSpec items, int minItems, int maxItems, boolean set, String description)
    implements TypeSpec {}
