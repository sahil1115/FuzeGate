package dev.fuzegate.policy.bundle;

import dev.fuzegate.contracts.schema.WireEnum;

/**
 * Role of a pinned bundle verification key. An AUTHOR signature is always required; a separate
 * REVIEWER signature is additionally required to activate a bundle that may expand authority.
 */
public enum KeyRole implements WireEnum {
  AUTHOR,
  REVIEWER;
}
