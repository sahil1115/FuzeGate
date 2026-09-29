package dev.fuzegate.broker.action;

import dev.fuzegate.broker.budget.JdbcBudgetLedger;
import dev.fuzegate.broker.task.TaskAssignments;
import dev.fuzegate.contracts.action.Decision;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.ActionState;
import dev.fuzegate.contracts.model.DecisionOutcome;
import dev.fuzegate.domain.task.TaskReferenceResolver;
import dev.fuzegate.domain.task.TaskRejection;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Clock;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import javax.sql.DataSource;

/**
 * Releases holds whose authority ended before anything was committed (Phase 10; Checkpoint C2
 * observation R4). A READY or RESERVED refund whose task is no longer ACTIVE at the bound version
 * and generation, whose run or assignment ended, whose tenant is no longer LIVE, or whose approval
 * grant was revoked can never commit: it is cancelled now, and a RESERVED hold is released in the
 * same transaction, instead of waiting for its TTL. Nothing here touches an action with a committed
 * intent: a possibly sent or UNKNOWN effect keeps its full hold until reconciliation.
 */
public final class StaleAuthoritySweeper {

  private final DataSource dataSource;
  private final ActionStore store;
  private final TaskAssignments tasks;
  private final JdbcBudgetLedger ledger;
  private final Clock clock;

  public StaleAuthoritySweeper(
      DataSource dataSource,
      ActionStore store,
      TaskAssignments tasks,
      JdbcBudgetLedger ledger,
      Clock clock) {
    this.dataSource = dataSource;
    this.store = store;
    this.tasks = tasks;
    this.ledger = ledger;
    this.clock = clock;
  }

  /** Cancels up to {@code limit} uncommitted refunds whose authority ended; how many. */
  public int sweep(int limit) throws SQLException {
    int cancelled = 0;
    for (ActionId action :
        store.inStates(List.of(ActionState.READY, ActionState.RESERVED), limit)) {
      Optional<String> ended = ended(action);
      if (ended.isEmpty()) {
        continue;
      }
      Optional<ActionStore.ActionRow> row = store.action(action);
      if (row.isEmpty()) {
        continue;
      }
      String reason = RefundTransaction.reasonCode("AUTHORITY_ENDED_" + ended.get());
      boolean done;
      try {
        done =
            switch (row.get().state()) {
              case READY -> store.move(action, ActionState.READY, ActionState.CANCELLED, reason);
              case RESERVED ->
                  ledger.cancelBeforeIntent(action, reason) instanceof JdbcBudgetLedger.Applied;
              default -> false;
            };
      } catch (SQLException e) {
        // Phase 17: the database refuses a "no effect" end for an action held after a restore
        // until the provider's records settle it. Skip it; the others are still swept.
        if (!String.valueOf(e.getMessage()).contains("FG-RECOVERY-HELD")) {
          throw e;
        }
        done = false;
      }
      if (done) {
        cancelled++;
      }
    }
    return cancelled;
  }

  /** Why the action's authority ended, or empty while it may still commit. */
  Optional<String> ended(ActionId action) throws SQLException {
    Optional<ActionStore.ActionRow> row = store.action(action);
    Optional<ResolvedAction> resolved = store.resolvedAction(action);
    if (row.isEmpty() || resolved.isEmpty() || row.get().generation().isEmpty()) {
      return Optional.of("UNBOUND");
    }
    ResolvedAction a = resolved.get();
    Optional<TaskAssignments.CurrentTask> task =
        tasks.current(a.identity().tenant(), a.task().taskId());
    if (task.isEmpty()) {
      return Optional.of(TaskRejection.TASK_MISSING.name());
    }
    Optional<TaskRejection> stale =
        TaskReferenceResolver.checkCurrent(
            a.task(), row.get().generation().get(), task.get().snapshot(), clock.instant());
    if (stale.isPresent()) {
      return Optional.of(stale.get().name());
    }
    Optional<ActionStore.RunRow> run = store.run(a.identity().run());
    if (run.isEmpty() || !run.get().active()) {
      return Optional.of("RUN");
    }
    if (!assigned(a)) {
      return Optional.of("ASSIGNMENT");
    }
    if (store.liveKillGeneration(a.identity().tenant()).isEmpty()) {
      return Optional.of("KILL");
    }
    Optional<Decision> decision = store.latestDecision(action);
    if (decision.isEmpty() || decision.get().outcome() == DecisionOutcome.DENY) {
      return Optional.of("DECISION");
    }
    if (decision.get().outcome() == DecisionOutcome.REQUIRE_APPROVAL) {
      Optional<ActionStore.ApprovalRow> approval = store.latestApproval(action);
      if (approval.isEmpty()
          || !"APPROVED".equals(approval.get().status())
          || approval.get().grant().isEmpty()
          || approval.get().revoked()) {
        return Optional.of("GRANT");
      }
    }
    return Optional.empty();
  }

  private boolean assigned(ResolvedAction a) throws SQLException {
    try (Connection c = dataSource.getConnection()) {
      Map<String, Object> row =
          ActionStore.one(
              c,
              "select 1 as bound from fuzegate.task_bindings where tenant_id = ? and task_id = ?"
                  + " and workload_id = ? and run_id = ? and revoked_at is null limit 1",
              a.identity().tenant().value(),
              a.task().taskId().value(),
              a.identity().workload().value(),
              a.identity().run().value());
      return row != null;
    }
  }
}
