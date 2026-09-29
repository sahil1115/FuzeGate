package dev.fuzegate.policy.bundle;

import dev.fuzegate.contracts.schema.WireEnum;

/**
 * Declared effect of one bundle policy. The evaluator checks the declaration against Cedar's own
 * parse when a bundle is loaded, so the change classifier can rely on it without parsing Cedar.
 */
public enum PolicyEffect implements WireEnum {
  PERMIT,
  FORBID;
}
