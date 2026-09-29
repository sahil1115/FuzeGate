package dev.fuzegate.domain.approval;

import dev.fuzegate.contracts.schema.WireEnum;

/** Key fields an approver or reviewer may be required to type back exactly (AT-APPR-05). */
public enum ConfirmationField implements WireEnum {
  /** The target resource id (for a refund, the order id). */
  TARGET,
  /** The amount with its currency, as displayed (for example {@code 45.00 USD}). */
  AMOUNT,
  /** The task id of a contract or contract change. */
  TASK,
  /** The environment of a contract or contract change. */
  ENVIRONMENT,
  /** The cumulative spend ceiling of a contract or contract change, as displayed. */
  TOTAL_SPEND;
}
