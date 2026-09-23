package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.schema.WireEnum;

/** Data classification labels. */
public enum DataClass implements WireEnum {
  PUBLIC,
  INTERNAL,
  CUSTOMER_PII,
  SUPPORT_CONTENT,
  PAYMENT,
  SECRET,
  UNTRUSTED_CONTENT;
}
