package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.schema.WireEnum;

/** Status of an entry in the durable effect ledger. */
public enum EffectStatus implements WireEnum {
  CONFIRMED,
  UNKNOWN,
  CONFIRMED_NONE;
}
