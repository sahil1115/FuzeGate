package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.schema.WireEnum;

/** Whether an effect can be reversed. */
public enum Reversibility implements WireEnum {
  REVERSIBLE,
  IRREVERSIBLE,
  UNKNOWN;
}
