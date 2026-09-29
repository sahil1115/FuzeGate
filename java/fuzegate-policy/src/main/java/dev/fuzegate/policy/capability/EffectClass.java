package dev.fuzegate.policy.capability;

import dev.fuzegate.contracts.schema.WireEnum;

/**
 * What kind of external effect an operation has, derived from the trusted registry. Reporting and
 * approval use it; a caller can never choose it.
 */
public enum EffectClass implements WireEnum {
  /** Reads protected data; no external state change. */
  READ_ONLY,
  /** Moves money or otherwise changes external state irreversibly (for reporting purposes). */
  IRREVERSIBLE_EXTERNAL_EFFECT,
  /** Releases data to a party outside the tenant's support system (a human-facing message). */
  EXTERNAL_MESSAGE,
  /** Changes code, prompts, tools, schedules or privileges FuzeGate itself relies on. */
  SELF_MODIFICATION;
}
