package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.schema.WireEnum;

/** Obligations attached to an allow decision. */
public enum ObligationType implements WireEnum {
  EXACT_ACTION_APPROVAL,
  DUAL_CONTROL,
  TYPED_CONFIRMATION,
  SEPARATION_OF_DUTIES,
  DATA_RELEASE_REVIEW,
  OUTPUT_BUFFERING;
}
