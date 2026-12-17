package dev.fuzegate.broker.action;

import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.ActionState;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.function.BooleanSupplier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The broker's background steps (Phase 10), one bounded tick at a time: release holds whose
 * authority ended, continue approved and interrupted refunds from their durable state, recover and
 * reconcile uncertain outcomes, apply ledger outcomes, and release or withhold responses.
 *
 * <p>While the platform's sensitive dispatch guard is closed the tick starts nothing new: no stale
 * sweep, no continuation and no response release. Recovery, reconciliation and settlement of work
 * that already happened still run (plan PHASE 3): they only look outcomes up and apply them, and
 * never send anything. Component tests call {@link #tick} with their own permit.
 */
public final class BrokerWorkers {

  private static final Logger LOG = LoggerFactory.getLogger(BrokerWorkers.class);

  private final RefundTransaction transaction;
  private final Optional<ReplyTransaction> replies;
  private final StaleAuthoritySweeper stale;
  private final Reconciler reconciler;
  private final Settlement settlement;
  private final ActionStore store;
  private final BooleanSupplier permit;
  private final ScanWindow refundWindow = new ScanWindow();
  private final ScanWindow replyWindow = new ScanWindow();

  public BrokerWorkers(
      RefundTransaction transaction,
      StaleAuthoritySweeper stale,
      Reconciler reconciler,
      Settlement settlement,
      ActionStore store,
      BooleanSupplier permit) {
    this(transaction, Optional.empty(), stale, reconciler, settlement, store, permit);
  }

  /** With the reply transaction (Phase 12). */
  public BrokerWorkers(
      RefundTransaction transaction,
      Optional<ReplyTransaction> replies,
      StaleAuthoritySweeper stale,
      Reconciler reconciler,
      Settlement settlement,
      ActionStore store,
      BooleanSupplier permit) {
    this.transaction = transaction;
    this.replies = replies;
    this.stale = stale;
    this.reconciler = reconciler;
    this.settlement = settlement;
    this.store = store;
    this.permit = permit;
  }

  /** One unit of worker work that may fail. */
  @FunctionalInterface
  private interface Work {
    void run() throws SQLException;
  }

  /** Runs {@code work}; a failure is logged by class name and reported as false. */
  private static boolean attempt(String step, Work work) {
    try {
      work.run();
      return true;
    } catch (SQLException | RuntimeException e) {
      LOG.warn("broker worker step failed: step={} error={}", step, e.getClass().getSimpleName());
      return false;
    }
  }

  /**
   * One bounded pass. Returns false when the guard is closed or when any step or action failed. A
   * failure of one action or step never stops the others (plan PHASE 2). With the guard closed only
   * reconciliation and settlement run (plan PHASE 3).
   */
  public boolean tick(int limit) {
    boolean open = permit.getAsBoolean();
    boolean clean = true;
    if (open) {
      clean &= attempt("stale", () -> stale.sweep(limit));
      clean &= advanceRefunds(limit);
      if (replies.isPresent()) {
        clean &= advanceReplies(limit);
      }
    }
    clean &= attempt("reconcile", () -> reconciler.sweep(limit));
    clean &= attempt("settle", () -> settlement.settleDue(limit));
    if (open) {
      clean &= attempt("release", () -> settlement.releaseDue(limit));
    }
    return open && clean;
  }

  /**
   * Advances each due refund on its own; false when the scan or any action failed. Successive scans
   * rotate through every waiting refund (plan PHASE 4).
   */
  private boolean advanceRefunds(int limit) {
    List<ActionId> due = new ArrayList<>();
    if (!attempt(
        "advance-refunds",
        () ->
            due.addAll(
                store.inStates(
                    dev.fuzegate.contracts.model.Operation.REFUND_CREATE,
                    List.of(ActionState.AWAITING_APPROVAL, ActionState.READY, ActionState.RESERVED),
                    limit,
                    refundWindow.offset())))) {
      return false;
    }
    refundWindow.scanned(due.size(), limit);
    boolean clean = true;
    for (ActionId action : due) {
      clean &= attempt("advance-refund", () -> transaction.advance(action));
    }
    return clean;
  }

  /**
   * Advances each due reply on its own; false when the scan or any action failed. Successive scans
   * rotate through every waiting reply (plan PHASE 4).
   */
  private boolean advanceReplies(int limit) {
    List<ActionId> due = new ArrayList<>();
    if (!attempt(
        "advance-replies",
        () ->
            due.addAll(
                store.inStates(
                    dev.fuzegate.contracts.model.Operation.CUSTOMER_REPLY,
                    List.of(ActionState.AWAITING_APPROVAL, ActionState.READY, ActionState.RESERVED),
                    limit,
                    replyWindow.offset())))) {
      return false;
    }
    replyWindow.scanned(due.size(), limit);
    boolean clean = true;
    for (ActionId action : due) {
      clean &= attempt("advance-reply", () -> replies.get().advance(action));
    }
    return clean;
  }
}
