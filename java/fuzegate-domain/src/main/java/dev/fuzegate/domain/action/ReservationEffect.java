package dev.fuzegate.domain.action;

/** What a transition does to the action's budget reservation. */
public enum ReservationEffect {
  NONE,
  /** Reserve trusted upper bounds atomically (Phase 6). */
  HOLD,
  /** Known no effect: release reserved capacity. */
  RELEASE,
  /** Known effect: settle to measured usage. */
  SETTLE,
  /** Possible effect: keep the full upper bound held (HELD_UNKNOWN); never released by expiry. */
  HOLD_UNKNOWN,
  /** Reconciliation outcome decides: settle on confirmed effect, release on confirmed none. */
  RESOLVE
}
