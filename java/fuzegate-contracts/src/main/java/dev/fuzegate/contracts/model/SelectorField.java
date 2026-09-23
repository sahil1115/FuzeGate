package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.schema.WireEnum;

/** Fields a constrained resource selector may match on. */
public enum SelectorField implements WireEnum {
  CUSTOMER_ID,
  ORDER_ID,
  TICKET_ID;
}
