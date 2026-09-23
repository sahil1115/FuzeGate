package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.schema.WireEnum;

/** Kinds of protected-system resources in the pilot. */
public enum ResourceKind implements WireEnum {
  CUSTOMER,
  ORDER,
  TICKET,
  PAYMENT;
}
