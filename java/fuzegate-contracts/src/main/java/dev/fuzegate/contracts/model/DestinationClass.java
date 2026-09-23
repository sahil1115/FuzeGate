package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.schema.WireEnum;

/** Classes of registered destinations. */
public enum DestinationClass implements WireEnum {
  CUSTOMER_CHANNEL,
  PAYMENT_PROVIDER,
  SUPPORT_SYSTEM,
  MODEL_PROVIDER;
}
