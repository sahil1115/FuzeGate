package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.schema.WireEnum;

/**
 * Readable support fields for support.read. A {@code _ref} field returns a tenant- and run-bound
 * typed reference instead of the raw value (Phase 12): the value is resolved only inside the
 * executor's release path, so it never enters the agent's context.
 */
public enum SupportField implements WireEnum {
  TICKET_SUMMARY("ticket.summary"),
  TICKET_MESSAGES("ticket.messages"),
  ORDER_STATUS("order.status"),
  ORDER_ITEMS("order.items"),
  ORDER_REFUNDABLE_REMAINING("order.refundable_remaining"),
  CUSTOMER_DISPLAY_NAME("customer.display_name"),
  CUSTOMER_DISPLAY_NAME_REF("customer.display_name_ref"),
  ORDER_PAYMENT_INSTRUMENT_REF("order.payment_instrument_ref");

  private final String wire;

  SupportField(String wire) {
    this.wire = wire;
  }

  @Override
  public String wire() {
    return wire;
  }
}
