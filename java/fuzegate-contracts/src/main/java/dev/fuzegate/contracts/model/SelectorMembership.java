package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.schema.WireEnum;

/** Whether selector membership is an approved snapshot or a bounded dynamic rule. */
public enum SelectorMembership implements WireEnum {
  SNAPSHOT,
  BOUNDED_DYNAMIC;
}
