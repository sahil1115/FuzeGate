package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.schema.WireEnum;

/** Registered customer reply templates. */
public enum ReplyTemplate implements WireEnum {
  REFUND_CONFIRMATION_V1("refund_confirmation.v1"),
  STATUS_UPDATE_V1("status_update.v1"),
  REQUEST_INFO_V1("request_info.v1");

  private final String wire;

  ReplyTemplate(String wire) {
    this.wire = wire;
  }

  @Override
  public String wire() {
    return wire;
  }
}
