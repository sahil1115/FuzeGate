package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.schema.WireEnum;

/** Persisted action execution state (ADR-0003, docs/state-machine.md). */
public enum ActionState implements WireEnum {
  PROPOSED,
  VALIDATED,
  DENIED,
  AWAITING_APPROVAL,
  READY,
  RESERVED,
  INTENT_COMMITTED,
  DISPATCHING,
  SUCCEEDED,
  FAILED_NO_EFFECT,
  UNKNOWN,
  CANCEL_REQUESTED,
  CANCELLED,
  RECONCILED;
}
