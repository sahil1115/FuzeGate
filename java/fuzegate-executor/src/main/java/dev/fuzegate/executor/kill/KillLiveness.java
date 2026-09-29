package dev.fuzegate.executor.kill;

import dev.fuzegate.contracts.model.TenantId;

/**
 * The executor's mandatory kill-state check (GNG-07, AT-TASK-26). The dispatcher cannot be built
 * without one, and there is no permissive implementation: anything other than {@link Live} at
 * exactly the generation an envelope was bound to denies the dispatch. Phase 8 reads the tenant
 * kill generation from the database; Phase 11 adds the supervisor's expiring lease behind the same
 * interface (a LIVE state without a current lease is {@link Unleased}). The final check is repeated
 * under lock by the dispatch fence, and once more immediately before the send.
 */
@FunctionalInterface
public interface KillLiveness {

  /** The tenant's current kill state; implementations never throw (failures are Unavailable). */
  KillState current(TenantId tenant);

  /** Kill state. */
  sealed interface KillState permits Live, Unleased, Halted, Unavailable {}

  /**
   * Dispatch may proceed for envelopes bound to this generation.
   *
   * @param generation current kill generation
   */
  record Live(long generation) implements KillState {}

  /**
   * LIVE at this generation, but the supervisor's lease on it is not current (Phase 11): the kill
   * path cannot vouch for it, so dispatch is denied until the lease is renewed.
   *
   * @param generation current kill generation
   */
  record Unleased(long generation) implements KillState {}

  /**
   * The tenant is halted.
   *
   * @param generation current kill generation
   * @param reason stable reason code
   */
  record Halted(long generation, String reason) implements KillState {}

  /**
   * The kill state cannot be established (missing, unreadable): deny.
   *
   * @param reason stable reason code
   */
  record Unavailable(String reason) implements KillState {}
}
