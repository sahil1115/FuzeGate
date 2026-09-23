package dev.fuzegate.domain.action;

import static dev.fuzegate.contracts.model.ActionState.AWAITING_APPROVAL;
import static dev.fuzegate.contracts.model.ActionState.CANCELLED;
import static dev.fuzegate.contracts.model.ActionState.CANCEL_REQUESTED;
import static dev.fuzegate.contracts.model.ActionState.DENIED;
import static dev.fuzegate.contracts.model.ActionState.DISPATCHING;
import static dev.fuzegate.contracts.model.ActionState.FAILED_NO_EFFECT;
import static dev.fuzegate.contracts.model.ActionState.INTENT_COMMITTED;
import static dev.fuzegate.contracts.model.ActionState.PROPOSED;
import static dev.fuzegate.contracts.model.ActionState.READY;
import static dev.fuzegate.contracts.model.ActionState.RECONCILED;
import static dev.fuzegate.contracts.model.ActionState.RESERVED;
import static dev.fuzegate.contracts.model.ActionState.SUCCEEDED;
import static dev.fuzegate.contracts.model.ActionState.UNKNOWN;
import static dev.fuzegate.contracts.model.ActionState.VALIDATED;
import static dev.fuzegate.domain.action.ActionActor.BROKER;
import static dev.fuzegate.domain.action.ActionActor.EXECUTOR;
import static dev.fuzegate.domain.action.ActionActor.EXPIRY_TIMER;
import static dev.fuzegate.domain.action.ActionActor.RECONCILER;
import static dev.fuzegate.domain.action.ActionActor.SUPERVISOR;

import dev.fuzegate.contracts.model.ActionState;
import java.util.List;

/**
 * Enumerated crash windows: the persisted state a crash can leave behind and the only recovery
 * transitions allowed from it (docs/state-machine.md). Recovery reuses the same action,
 * reservation, intent (execution attempt) and provider idempotency key; it never re-authorizes a
 * new effect and never generates a fresh provider key while an outcome is uncertain.
 */
public enum CrashWindow {
  CW01_AFTER_PROPOSAL(
      PROPOSED,
      "Proposal recorded; crash before validation. Re-run validation.",
      List.of(r(VALIDATED, BROKER), r(DENIED, BROKER))),
  CW02_AFTER_VALIDATION(
      VALIDATED,
      "Validated; crash before approval request or readiness. Re-evaluate.",
      List.of(r(AWAITING_APPROVAL, BROKER), r(READY, BROKER), r(DENIED, BROKER))),
  CW03_AWAITING_APPROVAL(
      AWAITING_APPROVAL,
      "Approval pending; broker or approval service crash.",
      List.of(r(READY, BROKER), r(DENIED, BROKER), r(DENIED, EXPIRY_TIMER))),
  CW04_DURING_RESERVATION(
      READY,
      "Reservation transaction rolled back by the crash. Retry or expire.",
      List.of(r(RESERVED, BROKER), r(CANCELLED, EXPIRY_TIMER))),
  CW05_BEFORE_INTENT_COMMIT(
      RESERVED,
      "Reserved; crash before durable intent commit. Re-check then commit, or expire and release.",
      List.of(r(INTENT_COMMITTED, BROKER), r(CANCELLED, EXPIRY_TIMER))),
  CW06_BEFORE_CLAIM(
      INTENT_COMMITTED,
      "Intent and outbox committed; crash before a fenced claim. Re-claim the same intent with"
          + " fencing, or cancel: no claim means nothing was sent.",
      List.of(r(DISPATCHING, EXECUTOR), r(CANCELLED, SUPERVISOR), r(CANCELLED, BROKER))),
  CW07_CLAIMED_BEFORE_SEND(
      DISPATCHING,
      "Fenced claim held; executor crashed. Whether a request left is unknown: treat as UNKNOWN.",
      List.of(r(UNKNOWN, RECONCILER))),
  CW08_IN_FLIGHT(
      DISPATCHING,
      "Request sent; timeout or crash before a response. UNKNOWN until reconciled.",
      List.of(r(UNKNOWN, EXECUTOR), r(UNKNOWN, RECONCILER))),
  CW09_BEFORE_RECEIPT(
      DISPATCHING,
      "Provider applied the effect; crash before the receipt was persisted.",
      List.of(r(UNKNOWN, RECONCILER))),
  CW10_RECONCILIATION(
      UNKNOWN,
      "Reconciler crash mid-lookup. Stays UNKNOWN; only authoritative evidence resolves it.",
      List.of(r(RECONCILED, RECONCILER))),
  CW11_AFTER_SUCCESS(
      SUCCEEDED,
      "Effect recorded; crash before settlement or response release. No state change: settlement and release are retried idempotently; client retries return the existing action.",
      List.of()),
  CW12_DURING_CANCELLATION(
      CANCEL_REQUESTED,
      "Crash while cancelling; re-query the job by its recorded id.",
      List.of(
          r(CANCELLED, RECONCILER),
          r(SUCCEEDED, RECONCILER),
          r(FAILED_NO_EFFECT, RECONCILER),
          r(UNKNOWN, RECONCILER)));

  private final ActionState state;
  private final String description;

  // Immutable: always a List.of(...) of records.
  @SuppressWarnings("ImmutableEnumChecker")
  private final List<Recovery> recoveries;

  CrashWindow(ActionState state, String description, List<Recovery> recoveries) {
    this.state = state;
    this.description = description;
    this.recoveries = recoveries;
  }

  public ActionState state() {
    return state;
  }

  public String description() {
    return description;
  }

  public List<Recovery> recoveries() {
    return recoveries;
  }

  private static Recovery r(ActionState to, ActionActor actor) {
    return new Recovery(to, actor);
  }

  /**
   * An allowed recovery transition.
   *
   * @param to target state
   * @param actor actor performing the recovery
   */
  public record Recovery(ActionState to, ActionActor actor) {}
}
