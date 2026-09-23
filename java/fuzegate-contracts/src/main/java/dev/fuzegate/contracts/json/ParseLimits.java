package dev.fuzegate.contracts.json;

/**
 * Hard resource limits applied while tokenizing, before any schema binding. Schema-level limits
 * (per-field string length, per-array size) are usually tighter and are enforced afterwards.
 *
 * @param maxBytes maximum document size in bytes
 * @param maxDepth maximum nesting depth of objects/arrays (the root object is depth 1)
 * @param maxStringCodePoints maximum length of any string or member name, in Unicode code points
 * @param maxCollectionSize maximum members of any object or items of any array
 */
public record ParseLimits(
    int maxBytes, int maxDepth, int maxStringCodePoints, int maxCollectionSize) {

  /** Limits for untrusted agent input (ActionProposal): 64 KiB, depth 8. */
  public static final ParseLimits UNTRUSTED_INPUT = new ParseLimits(65_536, 8, 8_192, 100);

  /** Limits for trusted internal records read back from storage: 256 KiB, depth 12. */
  public static final ParseLimits TRUSTED_RECORD = new ParseLimits(262_144, 12, 16_384, 256);

  public ParseLimits {
    if (maxBytes < 2 || maxDepth < 1 || maxStringCodePoints < 1 || maxCollectionSize < 1) {
      throw new IllegalArgumentException("limits must be positive");
    }
  }
}
