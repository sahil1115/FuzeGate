package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.schema.WireEnum;

/** Budget dimensions reserved atomically before dispatch. */
public enum ReservationDimension implements WireEnum {
  TENANT,
  USER,
  RUN,
  TOOL,
  DESTINATION,
  TASK,
  ROOT_LINEAGE;
}
