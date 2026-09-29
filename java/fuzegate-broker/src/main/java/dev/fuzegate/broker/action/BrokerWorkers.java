package dev.fuzegate.broker.action;

import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.ActionState;
import java.sql.SQLException;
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
 * <p>The tick does nothing while the platform's sensitive dispatch guard is closed, which it is in
 * every running service until Phase 11's independent kill path exists; component tests call {@link
 * #tick} with their own permit. Settlement and reconciliation of work that already happened are the
 * same steps with or without new effects: they never send anything.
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

  /** One bounded pass; false when the guard is closed and nothing ran. */
  public boolean tick(int limit) {
    if (!permit.getAsBoolean()) {
      return false;
    }
    try {
      stale.sweep(limit);
      for (ActionId action :
          store.inStates(
              List.of(ActionState.AWAITING_APPROVAL, ActionState.READY, ActionState.RESERVED),
              limit)) {
        transaction.advance(action);
      }
      if (replies.isPresent()) {
        for (ActionId action :
            store.inStates(
                dev.fuzegate.contracts.model.Operation.CUSTOMER_REPLY,
                List.of(ActionState.AWAITING_APPROVAL, ActionState.READY, ActionState.RESERVED),
                limit)) {
          replies.get().advance(action);
        }
      }
      reconciler.sweep(limit);
      settlement.settleDue(limit);
      settlement.releaseDue(limit);
      return true;
    } catch (SQLException | RuntimeException e) {
      LOG.warn("broker worker tick failed: {}", e.getClass().getSimpleName());
      return false;
    }
  }
}
