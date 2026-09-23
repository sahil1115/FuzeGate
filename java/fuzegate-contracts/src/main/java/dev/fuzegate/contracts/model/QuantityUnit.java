package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.schema.WireEnum;

/** Units of reserved or measured quantities. */
public enum QuantityUnit implements WireEnum {
  MONEY_MINOR_UNITS,
  COUNT,
  BYTES,
  RECIPIENTS,
  RECORDS,
  TOKENS;
}
