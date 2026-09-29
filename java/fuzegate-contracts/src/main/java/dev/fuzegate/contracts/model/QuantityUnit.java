package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.schema.WireEnum;

/**
 * Units of reserved or measured quantities. How a unit is accounted is fixed by the budget ledger
 * (ADR-0011): consumable units are returned on release and consumed on settlement; COUNT (requests
 * or iterations) is consumed whatever the outcome; IN_FLIGHT is a concurrency gauge returned on
 * every terminal outcome.
 */
public enum QuantityUnit implements WireEnum {
  MONEY_MINOR_UNITS,
  COUNT,
  BYTES,
  RECIPIENTS,
  RECORDS,
  TOKENS,
  /** Concurrent actions holding a reservation (a gauge). */
  IN_FLIGHT,
  /** Durable external effects. */
  EFFECTS,
  /** Irreversible durable external effects. */
  IRREVERSIBLE_EFFECTS;
}
