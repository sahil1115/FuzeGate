package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.schema.WireEnum;

/** Task change request status. */
public enum ChangeRequestStatus implements WireEnum {
  PROPOSED,
  APPROVED,
  REJECTED,
  SUPERSEDED,
  WITHDRAWN;
}
