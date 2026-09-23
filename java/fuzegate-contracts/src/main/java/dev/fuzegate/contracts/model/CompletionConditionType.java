package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.schema.WireEnum;

/** Structured task completion conditions (never agent self-declaration). */
public enum CompletionConditionType implements WireEnum {
  REFUND_RECORDED_FOR_ORDER,
  REPLY_SENT_FOR_TICKET,
  HUMAN_CONFIRMATION;
}
