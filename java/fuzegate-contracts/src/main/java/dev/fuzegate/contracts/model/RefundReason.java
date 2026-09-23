package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.schema.WireEnum;

/** Refund reason codes. */
public enum RefundReason implements WireEnum {
  DAMAGED,
  NOT_DELIVERED,
  DUPLICATE_CHARGE,
  GOODWILL;
}
