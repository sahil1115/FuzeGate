package dev.fuzegate.broker.action;

import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.domain.execution.RefundServices;
import dev.fuzegate.domain.execution.ReplyServices;
import dev.fuzegate.domain.idempotency.DownstreamKey;
import dev.fuzegate.platform.metrics.SafeMetrics;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.Map;
import java.util.Optional;
import javax.sql.DataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Resolves restore recovery holds from the provider's own records (Phase 17, ADR-0023). After a
 * restore, a held action's rows cannot say whether it had an effect: its intent, fence or receipt
 * may have been lost. This step asks the provider, through the credential-owning executor, what it
 * holds for the action's committed downstream key, and records the answer in the database, which
 * decides:
 *
 * <ul>
 *   <li>a completed refund or delivered reply that matches the action: EFFECT_CONFIRMED (the effect
 *       keeps its budget; nothing is ever sent again);
 *   <li>nothing for the key: NO_EFFECT, but only once the absence window after the declaration has
 *       passed (the database refuses earlier); a failed refund is treated the same way;
 *   <li>a pending job, a mismatch or no answer: the hold stays OPEN and the fence stays up.
 * </ul>
 *
 * It never sends, retries or cancels anything at the provider.
 */
public final class RecoveryHoldReconciler {

  private static final Logger LOG = LoggerFactory.getLogger(RecoveryHoldReconciler.class);

  /** What one pass did. */
  public record Pass(int confirmed, int noEffect, int open) {}

  private final DataSource dataSource;
  private final ExecutorPort executor;
  private final ActionStore store;
  private final SafeMetrics metrics;

  public RecoveryHoldReconciler(
      DataSource dataSource, ExecutorPort executor, ActionStore store, SafeMetrics metrics) {
    this.dataSource = dataSource;
    this.executor = executor;
    this.store = store;
    this.metrics = metrics;
  }

  /** Up to {@code limit} open holds. */
  public Pass sweep(int limit) throws SQLException {
    int confirmed = 0;
    int noEffect = 0;
    int open = 0;
    java.util.List<Map<String, Object>> holds;
    try (Connection c = dataSource.getConnection()) {
      holds =
          ActionStore.all(
              c,
              "select action_id, tenant_id, operation, downstream_key, absence_conclusive"
                  + " from fuzegate.recovery_holds_to_look_up(?)",
              limit);
    }
    for (Map<String, Object> hold : holds) {
      String answer = resolve(hold);
      switch (answer) {
        case "EFFECT_CONFIRMED" -> confirmed++;
        case "NO_EFFECT" -> noEffect++;
        default -> open++;
      }
    }
    return new Pass(confirmed, noEffect, open);
  }

  private String resolve(Map<String, Object> hold) throws SQLException {
    String action = (String) hold.get("action_id");
    TenantId tenant = new TenantId((String) hold.get("tenant_id"));
    DownstreamKey key = new DownstreamKey((String) hold.get("downstream_key"));
    boolean reply = "customer.reply".equals(hold.get("operation"));
    Optional<ResolvedAction> resolved = store.resolvedAction(new ActionId(action));
    String outcome;
    String reference = null;
    Long amount = null;
    String currency = null;
    if (reply) {
      ExecutorPort.ReplyLookup lookup =
          executor.lookupReply(new ReplyServices.LookupRequest(tenant, key));
      if (!(lookup instanceof ExecutorPort.ReplyFound found)) {
        return counted("UNAVAILABLE");
      }
      if (found.answer() instanceof ReplyServices.Delivered delivered) {
        outcome = "EFFECT_CONFIRMED";
        reference = delivered.reply().value();
        amount = 0L;
        currency = "XXX";
      } else {
        outcome = "NO_EFFECT";
      }
    } else {
      ExecutorPort.Lookup lookup = executor.lookup(new RefundServices.LookupRequest(tenant, key));
      if (!(lookup instanceof ExecutorPort.Found found)) {
        return counted("UNAVAILABLE");
      }
      switch (found.answer()) {
        case RefundServices.Completed done -> {
          if (resolved.isPresent() && !Reconciler.matches(resolved.get(), done)) {
            LOG.warn("recovery evidence does not match the held action: action={}", action);
            return counted("MISMATCH");
          }
          outcome = "EFFECT_CONFIRMED";
          reference = done.refund().value();
          amount = done.amount().minorUnits();
          currency = done.amount().currency();
        }
        case RefundServices.Pending _ -> {
          return counted("NOT_CONCLUSIVE");
        }
        case RefundServices.Failed _, RefundServices.Absent _ -> outcome = "NO_EFFECT";
      }
    }
    if ("NO_EFFECT".equals(outcome) && !Boolean.TRUE.equals(hold.get("absence_conclusive"))) {
      return counted("NOT_CONCLUSIVE");
    }
    String recorded;
    try (Connection c = dataSource.getConnection()) {
      recorded =
          ActionStore.text(
              c,
              "select fuzegate.recovery_resolve_hold(?, ?, ?, ?, ?)",
              action,
              outcome,
              reference,
              amount,
              currency);
    }
    return counted(
        "EFFECT_CONFIRMED".equals(recorded) || "NO_EFFECT".equals(recorded)
            ? recorded
            : "NOT_CONCLUSIVE");
  }

  private String counted(String outcome) {
    metrics.increment(SafeMetrics.Metric.RECOVERY_HOLD_LOOKUPS, outcome);
    return outcome;
  }
}
