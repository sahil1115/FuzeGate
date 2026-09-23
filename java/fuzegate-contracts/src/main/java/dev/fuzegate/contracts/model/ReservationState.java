package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.schema.WireEnum;

/** Reservation lifecycle. HELD_UNKNOWN is never released by expiry. */
public enum ReservationState implements WireEnum {
  HELD,
  HELD_UNKNOWN,
  SETTLED,
  RELEASED;
}
