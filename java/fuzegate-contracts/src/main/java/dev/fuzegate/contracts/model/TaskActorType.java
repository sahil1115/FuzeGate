package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.schema.WireEnum;

/** Kinds of actors that can create, change or transition tasks. */
public enum TaskActorType implements WireEnum {
  AGENT,
  MODEL,
  TRUSTED_WORKFLOW,
  AUTHORIZED_HUMAN,
  SUPERVISOR,
  POLICY,
  SYSTEM_CLOCK;
}
