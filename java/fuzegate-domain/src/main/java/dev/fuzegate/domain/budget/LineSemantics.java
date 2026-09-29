package dev.fuzegate.domain.budget;

import dev.fuzegate.contracts.model.QuantityUnit;

/**
 * How a reserved quantity is accounted when the reservation ends (ADR-0011). The database applies
 * exactly these rules when a reservation is settled or released; no caller writes counters.
 */
public enum LineSemantics {
  /** Returned on release; the measured amount (at most the reserved one) is consumed on settle. */
  CONSUMABLE,
  /** A request or iteration: consumed whatever the outcome, even when nothing was sent. */
  REQUEST,
  /** A concurrency gauge: returned on every terminal outcome, never consumed. */
  GAUGE;

  public static LineSemantics of(QuantityUnit unit) {
    return switch (unit) {
      case IN_FLIGHT -> GAUGE;
      case COUNT -> REQUEST;
      default -> CONSUMABLE;
    };
  }
}
