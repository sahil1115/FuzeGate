package dev.fuzegate.broker.action;

import dev.fuzegate.broker.intent.DispatchRecovery;
import dev.fuzegate.contracts.action.OutcomeReceipt;
import dev.fuzegate.contracts.action.RefundCreateArguments;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.ExecutionOutcome;
import dev.fuzegate.contracts.model.ExternalRef;
import dev.fuzegate.contracts.model.IntentId;
import dev.fuzegate.contracts.model.Quantity;
import dev.fuzegate.contracts.model.QuantityUnit;
import dev.fuzegate.contracts.model.ReceiptId;
import dev.fuzegate.contracts.model.ReceiptSource;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.ResourceRef;
import dev.fuzegate.domain.execution.RefundServices;
import dev.fuzegate.domain.idempotency.DownstreamKey;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import javax.sql.DataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Reconciliation of uncertain outcomes (Phase 10), under the broker's service authority, never the
 * agent's and never through a new effect:
 *
 * <ol>
 *   <li>recovery first: a lapsed claim or an undispatchable entry is requeued, abandoned (never
 *       fenced: nothing was sent, the hold is released) or marked UNKNOWN (fenced, no outcome);
 *   <li>then each UNKNOWN refund is looked up at the provider by its committed downstream key,
 *       through the credential-owning executor, and classified:
 *       <ul>
 *         <li>a completed refund for exactly this order, amount and payment: SUCCEEDED;
 *         <li>a failed job: FAILED_NO_EFFECT;
 *         <li>a pending asynchronous job: its id, owner, cancellability and deadline are recorded
 *             durably; it stays UNKNOWN (OVERDUE past its deadline) with the full hold kept;
 *         <li>no refund: FAILED_NO_EFFECT only once no request can still start executing (the
 *             fence's time plus the executor's send window plus a skew margin, which the provider
 *             enforces through the request deadline); before that it stays UNKNOWN;
 *         <li>no answer, or evidence that does not match the action: stays UNKNOWN, held.
 *       </ul>
 * </ol>
 *
 * The reconciliation receipt is recorded with the RECONCILER transition in one database function;
 * the ledger follows it in {@link Settlement}. Nothing here resends: an ambiguous effect is never
 * blindly retried, and there is no claim of exactly-once execution beyond the provider's own key.
 * Task completion, expiry or revocation do not stop this: outstanding UNKNOWN work is reconciled
 * under this separate authority, and the task's reconciliation status stays OUTSTANDING until then.
 */
public final class Reconciler {

  private static final Logger LOG = LoggerFactory.getLogger(Reconciler.class);

  /** The executor's send window (its request deadline after the fence). */
  static final Duration SEND_WINDOW = Duration.ofSeconds(15);

  /** Clock-skew and provider-transaction margin before an absent refund is conclusive. */
  static final Duration ABSENCE_MARGIN = Duration.ofSeconds(60);

  /** What one reconciliation attempt came to. */
  public enum Result {
    RECONCILED_SUCCEEDED,
    RECONCILED_NO_EFFECT,
    JOB_PENDING,
    JOB_OVERDUE,
    ABSENT_NOT_YET_CONCLUSIVE,
    EVIDENCE_MISMATCH,
    PROVIDER_UNAVAILABLE,
    NOT_RECONCILABLE
  }

  private final DataSource dataSource;
  private final DispatchRecovery recovery;
  private final ExecutorPort executor;
  private final ActionStore store;
  private final Clock clock;
  private final ScanWindow refundWindow = new ScanWindow();
  private final ScanWindow replyWindow = new ScanWindow();

  public Reconciler(
      DataSource dataSource,
      DispatchRecovery recovery,
      ExecutorPort executor,
      ActionStore store,
      Clock clock) {
    this.dataSource = dataSource;
    this.recovery = recovery;
    this.executor = executor;
    this.store = store;
    this.clock = clock;
  }

  /**
   * Recovery, then up to {@code limit} UNKNOWN refunds and replies. Successive sweeps rotate
   * through every UNKNOWN action (plan PHASE 4), so ones that cannot be resolved yet do not hide
   * newer ones.
   */
  public List<Result> sweep(int limit) throws SQLException {
    recovery.sweep(limit);
    List<Result> results = new ArrayList<>();
    List<ActionId> refunds =
        store.inStates(
            dev.fuzegate.contracts.model.Operation.REFUND_CREATE,
            List.of(dev.fuzegate.contracts.model.ActionState.UNKNOWN),
            limit,
            refundWindow.offset());
    refundWindow.scanned(refunds.size(), limit);
    for (ActionId action : refunds) {
      results.add(reconcile(action));
    }
    List<ActionId> replies =
        store.inStates(
            dev.fuzegate.contracts.model.Operation.CUSTOMER_REPLY,
            List.of(dev.fuzegate.contracts.model.ActionState.UNKNOWN),
            limit,
            replyWindow.offset());
    replyWindow.scanned(replies.size(), limit);
    for (ActionId action : replies) {
      results.add(reconcileReply(action));
    }
    return results;
  }

  /**
   * One UNKNOWN reply (Phase 12): looked up at the sink by its committed key, through the executor.
   * A delivered reply to exactly this ticket is SUCCEEDED; no reply is FAILED_NO_EFFECT only once
   * no request can still start at the sink; anything else stays UNKNOWN. Nothing is ever resent.
   */
  public Result reconcileReply(ActionId action) throws SQLException {
    Map<String, Object> row;
    try (Connection c = dataSource.getConnection()) {
      row =
          ActionStore.one(
              c,
              "select a.state, a.tenant_id, o.intent_id, d.fenced_at, k.downstream_key"
                  + " from fuzegate.actions a"
                  + " join fuzegate.dispatch_outbox o on o.action_id = a.action_id"
                  + " join fuzegate.executor_dispatches d on d.intent_id = o.intent_id"
                  + " join fuzegate.idempotency_records k on k.action_id = a.action_id"
                  + " where a.action_id = ?",
              action.value());
    }
    Optional<ResolvedAction> resolved = store.resolvedAction(action);
    if (row == null
        || !"UNKNOWN".equals(row.get("state"))
        || resolved.isEmpty()
        || !(resolved.get().arguments()
            instanceof dev.fuzegate.contracts.action.CustomerReplyArguments reply)) {
      return Result.NOT_RECONCILABLE;
    }
    String intent = (String) row.get("intent_id");
    Instant fencedAt = ((Timestamp) row.get("fenced_at")).toInstant();
    ExecutorPort.ReplyLookup lookup =
        executor.lookupReply(
            new dev.fuzegate.domain.execution.ReplyServices.LookupRequest(
                resolved.get().identity().tenant(),
                new DownstreamKey((String) row.get("downstream_key"))));
    if (!(lookup instanceof ExecutorPort.ReplyFound found)) {
      return Result.PROVIDER_UNAVAILABLE;
    }
    return switch (found.answer()) {
      case dev.fuzegate.domain.execution.ReplyServices.Delivered d -> {
        if (!d.ticket().equals(reply.ticketId())) {
          LOG.warn("reconciliation evidence does not match the reply: action={}", action.value());
          yield Result.EVIDENCE_MISMATCH;
        }
        yield record(
            resolved.get(),
            intent,
            ExecutionOutcome.SUCCEEDED,
            Optional.of(d.reply()),
            Optional.of(new Quantity(QuantityUnit.BYTES, d.bytes(), Optional.empty())));
      }
      case dev.fuzegate.domain.execution.ReplyServices.Absent _ -> {
        Instant conclusive = fencedAt.plus(SEND_WINDOW).plus(ABSENCE_MARGIN);
        if (clock.instant().isBefore(conclusive)) {
          yield Result.ABSENT_NOT_YET_CONCLUSIVE;
        }
        yield record(
            resolved.get(),
            intent,
            ExecutionOutcome.FAILED_NO_EFFECT,
            Optional.empty(),
            Optional.empty());
      }
    };
  }

  /** One UNKNOWN refund. */
  public Result reconcile(ActionId action) throws SQLException {
    Map<String, Object> row;
    try (Connection c = dataSource.getConnection()) {
      row =
          ActionStore.one(
              c,
              "select a.state, a.tenant_id, o.intent_id, d.fenced_at, k.downstream_key"
                  + " from fuzegate.actions a"
                  + " join fuzegate.dispatch_outbox o on o.action_id = a.action_id"
                  + " join fuzegate.executor_dispatches d on d.intent_id = o.intent_id"
                  + " join fuzegate.idempotency_records k on k.action_id = a.action_id"
                  + " where a.action_id = ?",
              action.value());
    }
    Optional<ResolvedAction> resolved = store.resolvedAction(action);
    if (row == null || !"UNKNOWN".equals(row.get("state")) || resolved.isEmpty()) {
      return Result.NOT_RECONCILABLE;
    }
    String intent = (String) row.get("intent_id");
    Instant fencedAt = ((Timestamp) row.get("fenced_at")).toInstant();
    ExecutorPort.Lookup lookup =
        executor.lookup(
            new RefundServices.LookupRequest(
                resolved.get().identity().tenant(),
                new DownstreamKey((String) row.get("downstream_key"))));
    if (!(lookup instanceof ExecutorPort.Found found)) {
      return Result.PROVIDER_UNAVAILABLE;
    }
    return switch (found.answer()) {
      case RefundServices.Completed done -> {
        if (!matches(resolved.get(), done)) {
          LOG.warn("reconciliation evidence does not match the action: action={}", action.value());
          yield Result.EVIDENCE_MISMATCH;
        }
        yield record(
            resolved.get(),
            intent,
            ExecutionOutcome.SUCCEEDED,
            Optional.of(done.refund()),
            Optional.of(
                new Quantity(
                    QuantityUnit.MONEY_MINOR_UNITS,
                    done.amount().minorUnits(),
                    Optional.of(done.amount().currency()))));
      }
      case RefundServices.Failed failed ->
          record(
              resolved.get(),
              intent,
              ExecutionOutcome.FAILED_NO_EFFECT,
              Optional.of(failed.refund()),
              Optional.empty());
      case RefundServices.Pending pending -> job(action, intent, pending);
      case RefundServices.Absent _ -> {
        Instant conclusive = fencedAt.plus(SEND_WINDOW).plus(ABSENCE_MARGIN);
        if (clock.instant().isBefore(conclusive)) {
          yield Result.ABSENT_NOT_YET_CONCLUSIVE;
        }
        yield record(
            resolved.get(),
            intent,
            ExecutionOutcome.FAILED_NO_EFFECT,
            Optional.empty(),
            Optional.empty());
      }
    };
  }

  /** The provider's completed refund is this action's: same order, amount and payment. */
  static boolean matches(ResolvedAction action, RefundServices.Completed done) {
    RefundCreateArguments args = (RefundCreateArguments) action.arguments();
    return args.orderId().equals(done.order())
        && args.amount().equals(done.amount())
        && action.targets().contains(new ResourceRef(ResourceKind.PAYMENT, done.payment()));
  }

  private Result job(ActionId action, String intent, RefundServices.Pending pending)
      throws SQLException {
    try (Connection c = dataSource.getConnection()) {
      String recorded =
          ActionStore.text(
              c,
              "select fuzegate.record_provider_job(?, ?, ?, ?)",
              intent,
              pending.jobId(),
              pending.cancellable(),
              Timestamp.from(pending.deadline()));
      if ("JOB_CONFLICT".equals(recorded)) {
        return Result.EVIDENCE_MISMATCH;
      }
      String status =
          ActionStore.text(c, "select fuzegate.observe_provider_job(?, 'PENDING')", action.value());
      return "OVERDUE".equals(status) ? Result.JOB_OVERDUE : Result.JOB_PENDING;
    }
  }

  private Result record(
      ResolvedAction action,
      String intent,
      ExecutionOutcome outcome,
      Optional<ExternalRef> correlation,
      Optional<Quantity> measured)
      throws SQLException {
    long generation =
        store.action(action.actionId()).flatMap(ActionStore.ActionRow::generation).orElseThrow();
    OutcomeReceipt receipt =
        new OutcomeReceipt(
            new ReceiptId("rcp-" + UUID.randomUUID()),
            new IntentId(intent),
            action.actionId(),
            action.actionDigest(),
            action.identity().tenant(),
            action.task(),
            generation,
            outcome,
            ReceiptSource.RECONCILIATION,
            correlation,
            Optional.empty(),
            measured,
            clock.instant().truncatedTo(ChronoUnit.MILLIS));
    String answer;
    try (Connection c = dataSource.getConnection()) {
      answer =
          ActionStore.text(
              c,
              "select fuzegate.record_reconciliation(?, ?, ?, ?)",
              intent,
              outcome.name(),
              receipt.id().value(),
              CanonicalJson.bytes(receipt.toJson()));
    }
    if (!"RECONCILED".equals(answer) && !"ALREADY_RECONCILED".equals(answer)) {
      LOG.info(
          "reconciliation not recorded: action={} answer={}", action.actionId().value(), answer);
      return Result.NOT_RECONCILABLE;
    }
    return outcome == ExecutionOutcome.SUCCEEDED
        ? Result.RECONCILED_SUCCEEDED
        : Result.RECONCILED_NO_EFFECT;
  }
}
