package dev.fuzegate.domain.budget;

import dev.fuzegate.contracts.model.Capability;
import java.util.List;
import java.util.Optional;

/**
 * Class of a durable external effect in the side-effect ledger. It is derived from the
 * registry-derived capabilities of the resolved action, never from a tool name or a model summary,
 * so sensitive effects are aggregated by what they do, whichever operation produced them.
 */
public enum EffectClass {
  MONEY_MOVEMENT,
  DATA_EGRESS,
  EXTERNAL_WRITE;

  /** The class of an action with these capabilities; empty when it has no external effect. */
  public static Optional<EffectClass> of(List<Capability> capabilities, boolean durable) {
    if (capabilities.contains(Capability.SPEND_MONEY)) {
      return Optional.of(MONEY_MOVEMENT);
    }
    if (capabilities.contains(Capability.DATA_EGRESS)) {
      return Optional.of(DATA_EGRESS);
    }
    return durable ? Optional.of(EXTERNAL_WRITE) : Optional.empty();
  }
}
