package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.schema.WireEnum;

/** Where an outcome receipt came from. */
public enum ReceiptSource implements WireEnum {
  PROVIDER_RESPONSE,
  RECONCILIATION,
  EXECUTOR_PRE_SEND_CHECK;
}
