package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.schema.WireEnum;

/** Task lifecycle states (ADR-0003). Only ACTIVE permits new agent effects. */
public enum TaskLifecycleState implements WireEnum {
  DRAFT,
  ACTIVE,
  PAUSED,
  COMPLETED,
  EXPIRED,
  REVOKED;
}
