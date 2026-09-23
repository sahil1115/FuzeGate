package dev.fuzegate.domain.action;

import dev.fuzegate.contracts.schema.WireEnum;

/** Trusted components allowed to move an action between states. Agents are never actors here. */
public enum ActionActor implements WireEnum {
  BROKER,
  APPROVAL_SERVICE,
  EXECUTOR,
  RECONCILER,
  SUPERVISOR,
  /** Time-based expiry. Never allowed once intent is committed (see docs/state-machine.md). */
  EXPIRY_TIMER
}
