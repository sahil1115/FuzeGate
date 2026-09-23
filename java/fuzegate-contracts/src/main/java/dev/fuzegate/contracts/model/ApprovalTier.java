package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.schema.WireEnum;

/** Approval tiers (source plan section 7). */
public enum ApprovalTier implements WireEnum {
  AUTOMATIC,
  USER_CONFIRMATION,
  PRIVILEGED,
  SEPARATION_OF_DUTIES,
  DUAL_CONTROL;
}
