package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.schema.WireEnum;

/** Registered operation names (pilot catalog). Unregistered operations are denied. */
public enum Operation implements WireEnum {
  SUPPORT_READ("support.read"),
  REFUND_CREATE("refund.create"),
  CUSTOMER_REPLY("customer.reply"),
  MODEL_GENERATE("model.generate");

  private final String wire;

  Operation(String wire) {
    this.wire = wire;
  }

  @Override
  public String wire() {
    return wire;
  }
}
