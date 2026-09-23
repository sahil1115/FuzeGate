package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.schema.WireEnum;

/** Response-release status, independent of the execution outcome. */
public enum ReleaseStatus implements WireEnum {
  NOT_APPLICABLE,
  PENDING,
  RELEASED,
  WITHHELD;
}
