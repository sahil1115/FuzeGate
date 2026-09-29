package dev.fuzegate.broker.action;

import dev.fuzegate.broker.identity.AuthenticatedRun;
import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.action.ActionStatusView;
import dev.fuzegate.contracts.action.RefundResult;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.ActionState;
import dev.fuzegate.contracts.model.ReleaseStatus;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.Map;
import java.util.Optional;
import javax.sql.DataSource;

/**
 * Agent-facing status polling (Phase 10). A poll never continues, retries or dispatches effects;
 * current release checks may record trusted labels or tripwires. It returns the recorded state, a
 * reason code derived from the state alone (never an internal reason, a grant, an approver or a
 * provider detail), and the result only when the response was RELEASED by the release step and
 * current release rules permit this return.
 *
 * <p>Only the caller that proposed the action sees it: the same tenant, initiating principal and
 * workload as its idempotency record, and the same run once it is bound. Anything else is
 * indistinguishable from an action that does not exist.
 */
public final class ActionStatuses {

  private final DataSource dataSource;
  private final Settlement.ReleaseCheck check;

  public ActionStatuses(DataSource dataSource, Settlement.ReleaseCheck check) {
    this.dataSource = dataSource;
    this.check = java.util.Objects.requireNonNull(check, "current release check");
  }

  public Optional<ActionStatusView> status(AuthenticatedRun run, ActionId action)
      throws SQLException {
    Map<String, Object> row;
    try (Connection c = dataSource.getConnection()) {
      row =
          ActionStore.one(
              c,
              "select a.state, a.release_status, x.release_status as response,"
                  + " x.result_body, ra.canonical_body is null as unbound,"
                  + " coalesce(convert_from(ra.canonical_body, 'UTF8')::jsonb"
                  + " -> 'identity' ->> 'run_id', '') as bound_run"
                  + " from fuzegate.actions a"
                  + " join fuzegate.idempotency_records r on r.action_id = a.action_id"
                  + " left join fuzegate.resolved_actions ra on ra.action_id = a.action_id"
                  + " left join fuzegate.action_responses x on x.action_id = a.action_id"
                  + " where a.action_id = ? and r.tenant_id = ? and r.principal_id = ?"
                  + " and r.workload_id = ?",
              action.value(),
              run.tenant().value(),
              run.principal().value(),
              run.workload().value());
    }
    if (row == null) {
      return Optional.empty();
    }
    if (!Boolean.TRUE.equals(row.get("unbound"))
        && !run.run().value().equals(row.get("bound_run"))) {
      return Optional.empty();
    }
    ActionState state = ActionState.valueOf((String) row.get("state"));
    ReleaseStatus release = ReleaseStatus.valueOf((String) row.get("release_status"));
    Optional<RefundResult> result = Optional.empty();
    if (release == ReleaseStatus.RELEASED
        && "RELEASED".equals(row.get("response"))
        && row.get("result_body") != null) {
      result =
          Optional.of(
              Contracts.parseTrusted(
                  (byte[]) row.get("result_body"), RefundResult.SCHEMA, RefundResult::fromFields));
      boolean withheld;
      try {
        withheld = check.withhold(action, result.orElseThrow()).isPresent();
      } catch (Exception e) {
        withheld = true;
      }
      if (withheld) {
        result = Optional.empty();
        // Effective response status only. Preserve the historical release evidence and effect.
        release = ReleaseStatus.WITHHELD;
      }
    }
    return Optional.of(
        new ActionStatusView(action, state, release, reason(state, release), result));
  }

  /** A reason derived from the recorded state only (no internal detail is disclosed). */
  static Optional<String> reason(ActionState state, ReleaseStatus release) {
    if (release == ReleaseStatus.WITHHELD) {
      return Optional.of("RESPONSE_WITHHELD");
    }
    return switch (state) {
      case AWAITING_APPROVAL -> Optional.of("APPROVAL_PENDING");
      case DENIED -> Optional.of("ACTION_DENIED");
      case CANCELLED -> Optional.of("ACTION_CANCELLED");
      case FAILED_NO_EFFECT -> Optional.of("NO_EFFECT");
      case UNKNOWN -> Optional.of("OUTCOME_UNKNOWN");
      default -> Optional.empty();
    };
  }
}
