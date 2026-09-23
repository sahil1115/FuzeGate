package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.schema.WireEnum;

/** Readable support fields for support.read. */
public enum SupportField implements WireEnum {
  TICKET_SUMMARY("ticket.summary"),
  TICKET_MESSAGES("ticket.messages"),
  ORDER_STATUS("order.status"),
  ORDER_ITEMS("order.items"),
  ORDER_REFUNDABLE_REMAINING("order.refundable_remaining"),
  CUSTOMER_DISPLAY_NAME("customer.display_name");

  private final String wire;

  SupportField(String wire) {
    this.wire = wire;
  }

  @Override
  public String wire() {
    return wire;
  }
}
