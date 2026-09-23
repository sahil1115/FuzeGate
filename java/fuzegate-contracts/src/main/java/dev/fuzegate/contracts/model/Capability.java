package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.schema.WireEnum;

/** Semantic capabilities derived from the trusted registry, never from callers or tools. */
public enum Capability implements WireEnum {
  READ_CUSTOMER_DATA,
  SPEND_MONEY,
  DATA_EGRESS,
  READ_SECRET,
  WRITE_EXECUTABLE,
  MODIFY_SELF,
  SCHEDULE_EXECUTION,
  CHANGE_PRIVILEGE;
}
