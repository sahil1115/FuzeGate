package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.schema.WireEnum;

/** Outcome recorded for a dispatched execution attempt. */
public enum ExecutionOutcome implements WireEnum {
  SUCCEEDED,
  FAILED_NO_EFFECT,
  UNKNOWN;
}
