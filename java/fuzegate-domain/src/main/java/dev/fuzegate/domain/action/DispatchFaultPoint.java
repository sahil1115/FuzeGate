package dev.fuzegate.domain.action;

import static dev.fuzegate.contracts.model.ActionState.CANCELLED;
import static dev.fuzegate.contracts.model.ActionState.DISPATCHING;
import static dev.fuzegate.contracts.model.ActionState.INTENT_COMMITTED;
import static dev.fuzegate.contracts.model.ActionState.READY;
import static dev.fuzegate.contracts.model.ActionState.RESERVED;
import static dev.fuzegate.contracts.model.ActionState.SUCCEEDED;
import static dev.fuzegate.contracts.model.ActionState.UNKNOWN;

import dev.fuzegate.contracts.model.ActionState;
import java.util.Optional;

/**
 * Every fault point before and after each durable commit and transport boundary of the dispatch
 * path (Phase 9, ADR-0014), with the durable state a fault there leaves and the only recovery that
 * state allows. Recovery works from durable records alone: it reuses the same action, reservation,
 * intent, outbox entry and downstream key, never re-authorizes a new effect, never fabricates an
 * outcome, never releases a reservation while an effect is possible and never resends.
 *
 * <p>The fence is the only path to a send, and the executor sends only after the fence's commit was
 * acknowledged. So a fault at or before the fence commit leaves "nothing was sent", and a fault
 * after it leaves "the request may have left".
 */
public enum DispatchFaultPoint {
  F01_RESERVATION_ROLLED_BACK(
      CrashWindow.CW04_DURING_RESERVATION,
      READY,
      false,
      Recovery.RETRY_SAME_ACTION,
      "The reservation transaction did not commit: nothing is held. Retry reserves once."),
  F02_RESERVATION_COMMITTED(
      CrashWindow.CW05_BEFORE_INTENT_COMMIT,
      RESERVED,
      false,
      Recovery.RETRY_COMMIT_OR_EXPIRE,
      "Reserved; no intent. Commit the intent (same intent id) or let expiry release it."),
  F03_INTENT_COMMIT_ROLLED_BACK(
      CrashWindow.CW05_BEFORE_INTENT_COMMIT,
      RESERVED,
      false,
      Recovery.RETRY_COMMIT_OR_EXPIRE,
      "The atomic commit rolled back: no attempt, claim, intent or outbox entry exists."),
  F04_EVIDENCE_APPEND_FAILED(
      CrashWindow.CW05_BEFORE_INTENT_COMMIT,
      RESERVED,
      false,
      Recovery.RETRY_COMMIT_OR_EXPIRE,
      "The evidence journal refused the append: the whole commit rolled back with it."),
  F05_INTENT_COMMIT_REPLY_LOST(
      CrashWindow.CW06_BEFORE_CLAIM,
      INTENT_COMMITTED,
      false,
      Recovery.RETRY_COMMIT_IS_IDEMPOTENT,
      "Committed, reply lost: the same commit returns ALREADY_COMMITTED and adds nothing."),
  F06_CLAIM_ROLLED_BACK(
      CrashWindow.CW06_BEFORE_CLAIM,
      INTENT_COMMITTED,
      false,
      Recovery.CLAIM_AGAIN,
      "The outbox claim did not commit: the entry is still claimable."),
  F07_CLAIMED_BEFORE_FENCE(
      CrashWindow.CW06_BEFORE_CLAIM,
      INTENT_COMMITTED,
      false,
      Recovery.REQUEUE_AFTER_LEASE,
      "Claimed (or claim reply lost); the worker died before the fence. After the lease the entry"
          + " is requeued with a new fencing token; the old token can never fence."),
  F08_FENCE_ROLLED_BACK(
      CrashWindow.CW06_BEFORE_CLAIM,
      INTENT_COMMITTED,
      false,
      Recovery.REQUEUE_AFTER_LEASE,
      "The fence did not commit: nothing was sent."),
  F09_FENCE_REPLY_LOST(
      CrashWindow.CW07_CLAIMED_BEFORE_SEND,
      DISPATCHING,
      true,
      Recovery.MARK_UNKNOWN_AFTER_LEASE,
      "Fenced, reply lost: the executor does not send without the acknowledgement, but the"
          + " durable state cannot tell, so it becomes UNKNOWN."),
  F10_FENCED_BEFORE_SEND(
      CrashWindow.CW07_CLAIMED_BEFORE_SEND,
      DISPATCHING,
      true,
      Recovery.MARK_UNKNOWN_AFTER_LEASE,
      "Fenced; the executor died before or while sending. UNKNOWN; never resent."),
  F11_SENT_RESPONSE_LOST(
      CrashWindow.CW08_IN_FLIGHT,
      DISPATCHING,
      true,
      Recovery.EXECUTOR_RECORDS_UNKNOWN,
      "Sent; the response was lost or timed out. The executor records UNKNOWN; never resent."),
  F12_RESPONSE_BEFORE_OUTCOME_COMMIT(
      CrashWindow.CW09_BEFORE_RECEIPT,
      DISPATCHING,
      true,
      Recovery.MARK_UNKNOWN_AFTER_LEASE,
      "The provider answered; the executor died before its outcome committed. UNKNOWN until"
          + " reconciliation; a late outcome is kept as a receipt without changing the state."),
  F13_OUTCOME_REPLY_LOST(
      CrashWindow.CW11_AFTER_SUCCESS,
      SUCCEEDED,
      true,
      Recovery.NOTHING_TO_DO,
      "The provider's outcome is durable; the caller treats its own lost reply as UNKNOWN and"
          + " reads the durable record. Nothing is fabricated or repeated."),
  F14_TASK_CHANGED_AFTER_COMMIT(
      CrashWindow.CW06_BEFORE_CLAIM,
      INTENT_COMMITTED,
      false,
      Recovery.ABANDON_AND_RELEASE,
      "A pause, new version, kill or expiry committed after the intent: the fence refuses it"
          + " forever, and recovery cancels the never-sent intent and releases its reservation."),
  F15_RECOVERY_REPLY_LOST(
      CrashWindow.CW10_RECONCILIATION,
      UNKNOWN,
      true,
      Recovery.NOTHING_TO_DO,
      "Recovery committed, reply lost: running it again finds nothing to do.");

  /** The only recovery a fault point's durable state allows. */
  public enum Recovery {
    /** Nothing durable changed: the same action is retried from the start of its step. */
    RETRY_SAME_ACTION(Optional.empty()),
    /** Commit the intent with the same intent id, or let expiry cancel and release. */
    RETRY_COMMIT_OR_EXPIRE(Optional.of(INTENT_COMMITTED)),
    /** Repeating the committed commit returns ALREADY_COMMITTED and writes nothing. */
    RETRY_COMMIT_IS_IDEMPOTENT(Optional.empty()),
    /** Claim the entry (a fresh fencing token). */
    CLAIM_AGAIN(Optional.of(DISPATCHING)),
    /** After the lease: back to PENDING with the next token; the old owner can never fence. */
    REQUEUE_AFTER_LEASE(Optional.of(DISPATCHING)),
    /** After the lease: DISPATCHING -> UNKNOWN by the reconciler; the reservation stays held. */
    MARK_UNKNOWN_AFTER_LEASE(Optional.of(UNKNOWN)),
    /** The executor itself records DISPATCHING -> UNKNOWN; the reservation stays held. */
    EXECUTOR_RECORDS_UNKNOWN(Optional.of(UNKNOWN)),
    /** INTENT_COMMITTED -> CANCELLED (never fenced, so never sent); the reservation is released. */
    ABANDON_AND_RELEASE(Optional.of(CANCELLED)),
    /** The durable state is final or already recovered. */
    NOTHING_TO_DO(Optional.empty());

    private final Optional<ActionState> next;

    Recovery(Optional<ActionState> next) {
      this.next = next;
    }

    /** The action state this recovery moves to, if it moves the action at all. */
    public Optional<ActionState> next() {
      return next;
    }
  }

  private final CrashWindow window;
  private final ActionState durableState;
  private final boolean mayHaveSent;
  private final Recovery recovery;
  private final String description;

  DispatchFaultPoint(
      CrashWindow window,
      ActionState durableState,
      boolean mayHaveSent,
      Recovery recovery,
      String description) {
    this.window = window;
    this.durableState = durableState;
    this.mayHaveSent = mayHaveSent;
    this.recovery = recovery;
    this.description = description;
  }

  /** The state-machine crash window this fault point falls in. */
  public CrashWindow window() {
    return window;
  }

  /** The action state a fault here leaves durably. */
  public ActionState durableState() {
    return durableState;
  }

  /** Whether a request may have reached the provider (so nothing may be released or resent). */
  public boolean mayHaveSent() {
    return mayHaveSent;
  }

  public Recovery recovery() {
    return recovery;
  }

  public String description() {
    return description;
  }
}
