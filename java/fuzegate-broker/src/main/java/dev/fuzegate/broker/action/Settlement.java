package dev.fuzegate.broker.action;

import dev.fuzegate.broker.budget.JdbcBudgetLedger;
import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.action.OutcomeReceipt;
import dev.fuzegate.contracts.action.RefundCreateArguments;
import dev.fuzegate.contracts.action.RefundResult;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.ExecutionOutcome;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.QuantityUnit;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import javax.sql.DataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Steps 13-15 after the executor's receipt (Phase 10): the budget ledger follows each recorded
 * outcome, then the response of an established, settled effect is released or withheld.
 *
 * <ul>
 *   <li>SUCCEEDED: the hold is settled at the measured amount (never above what was reserved);
 *   <li>FAILED_NO_EFFECT, CANCELLED, DENIED: the hold is released (no effect happened);
 *   <li>UNKNOWN: the full upper bound stays held (HELD_UNKNOWN) until reconciliation;
 *   <li>RECONCILED: settled or released by the authoritative reconciliation receipt only.
 * </ul>
 *
 * Every step is idempotent: the ledger's own state machine refuses a second resolution, and the
 * response is recorded once. Releasing a response never changes the effect: a failed or refused
 * release records WITHHELD, the action stays SUCCEEDED, and a client retry returns the existing
 * action without executing again.
 */
public final class Settlement {

  private static final Logger LOG = LoggerFactory.getLogger(Settlement.class);

  /**
   * The current release rule for one established result: empty to release, or the stable reason to
   * withhold it. Phase 12 adds the trusted output checks; Phase 10 releases the bounded, trusted
   * refund reference and amount unless a check says otherwise.
   */
  @FunctionalInterface
  public interface ReleaseCheck {
    Optional<String> withhold(ActionId action, RefundResult result) throws Exception;

    ReleaseCheck NONE = (action, result) -> Optional.empty();
  }

  private final DataSource dataSource;
  private final JdbcBudgetLedger ledger;
  private final ActionStore store;
  private final ReleaseCheck check;

  public Settlement(
      DataSource dataSource, JdbcBudgetLedger ledger, ActionStore store, ReleaseCheck check) {
    this.dataSource = dataSource;
    this.ledger = ledger;
    this.store = store;
    this.check = check;
  }

  /** Applies the ledger outcome of up to {@code limit} recorded outcomes; how many changed. */
  public int settleDue(int limit) throws SQLException {
    List<Map<String, Object>> due;
    try (Connection c = dataSource.getConnection()) {
      due =
          ActionStore.all(
              c,
              "select a.action_id, a.state, r.state as reservation from fuzegate.actions a"
                  + " join fuzegate.reservations r on r.action_id = a.action_id"
                  + " where a.operation in ('refund.create', 'customer.reply')"
                  + " and ((r.state = 'HELD' and a.state in"
                  + " ('SUCCEEDED', 'FAILED_NO_EFFECT', 'UNKNOWN', 'CANCELLED', 'DENIED',"
                  + " 'RECONCILED')) or (r.state = 'HELD_UNKNOWN' and a.state = 'RECONCILED'))"
                  + " order by a.updated_at, a.action_id limit ?",
              limit);
    }
    int changed = 0;
    for (Map<String, Object> row : due) {
      ActionId action = new ActionId((String) row.get("action_id"));
      if (settle(action, (String) row.get("state"), (String) row.get("reservation"))) {
        changed++;
      }
    }
    return changed;
  }

  private boolean settle(ActionId action, String state, String reservation) throws SQLException {
    JdbcBudgetLedger.Resolution applied =
        switch (state) {
          case "SUCCEEDED" -> ledger.settle(action, spent(action), OptionalLong.of(1));
          case "FAILED_NO_EFFECT", "CANCELLED", "DENIED" -> ledger.release(action);
          case "UNKNOWN" -> ledger.holdUnknown(action);
          case "RECONCILED" -> reconciled(action, reservation);
          default -> new JdbcBudgetLedger.Refused("NOT_SETTLEABLE");
        };
    if (!(applied instanceof JdbcBudgetLedger.Applied)) {
      LOG.info("ledger outcome not applied: action={} result={}", action.value(), applied);
      return false;
    }
    return true;
  }

  /** A reconciled action: first held for the uncertainty it had, then resolved by the receipt. */
  private JdbcBudgetLedger.Resolution reconciled(ActionId action, String reservation)
      throws SQLException {
    if ("HELD".equals(reservation)) {
      JdbcBudgetLedger.Resolution held = ledger.holdUnknown(action);
      if (!(held instanceof JdbcBudgetLedger.Applied)) {
        return held;
      }
    }
    Optional<OutcomeReceipt> receipt = receipt(action, "RECONCILIATION");
    if (receipt.isEmpty()) {
      return new JdbcBudgetLedger.Refused("NO_RECONCILIATION_RECEIPT");
    }
    return receipt.get().outcome() == ExecutionOutcome.SUCCEEDED
        ? ledger.settle(action, spent(action), OptionalLong.of(1))
        : ledger.release(action);
  }

  /**
   * The measured amount of the established effect: the receipt's money quantity when it has one,
   * otherwise the requested amount (the adapter accepts a success only when the provider echoes the
   * order and amount it was asked for).
   */
  private Optional<Money> spent(ActionId action) throws SQLException {
    Optional<OutcomeReceipt> receipt = successReceipt(action);
    if (receipt.isPresent() && receipt.get().measured().isPresent()) {
      var q = receipt.get().measured().get();
      if (q.unit() == QuantityUnit.MONEY_MINOR_UNITS && q.currency().isPresent()) {
        return Optional.of(new Money(q.amount(), q.currency().get()));
      }
    }
    // A reply (Phase 12) moves no money: nothing to settle but its counts.
    return store
        .resolvedAction(action)
        .filter(a -> a.arguments() instanceof RefundCreateArguments)
        .map(a -> ((RefundCreateArguments) a.arguments()).amount());
  }

  // ------------------------------------------------------------------------ response release

  /** Releases or withholds up to {@code limit} settled, established results; how many. */
  public int releaseDue(int limit) throws SQLException {
    List<ActionId> due = new ArrayList<>();
    try (Connection c = dataSource.getConnection()) {
      for (Map<String, Object> row :
          ActionStore.all(
              c,
              "select a.action_id from fuzegate.actions a"
                  + " join fuzegate.reservations r on r.action_id = a.action_id"
                  + " where a.operation = 'refund.create' and a.state in ('SUCCEEDED', 'RECONCILED')"
                  + " and r.state = 'SETTLED' and not exists (select 1 from"
                  + " fuzegate.action_responses x where x.action_id = a.action_id)"
                  + " order by a.updated_at, a.action_id limit ?",
              limit)) {
        due.add(new ActionId((String) row.get("action_id")));
      }
    }
    int done = 0;
    for (ActionId action : due) {
      if (release(action).isPresent()) {
        done++;
      }
    }
    return done;
  }

  /**
   * Releases one result, or withholds it when it cannot be built or the current release rule says
   * so. Returns the recorded status (RELEASED/WITHHELD, or ALREADY_...), empty when not releasable.
   */
  public Optional<String> release(ActionId action) throws SQLException {
    Optional<RefundResult> result = result(action);
    String status;
    String reason;
    byte[] body = null;
    if (result.isEmpty()) {
      status = "WITHHELD";
      reason = "RESULT_UNAVAILABLE";
    } else {
      Optional<String> withheld;
      try {
        withheld = check.withhold(action, result.get());
      } catch (Exception e) {
        withheld = Optional.of("RELEASE_CHECK_FAILED");
      }
      if (withheld.isPresent()) {
        status = "WITHHELD";
        reason = RefundTransaction.reasonCode(withheld.get());
      } else {
        status = "RELEASED";
        reason = "RELEASE_CHECKS_PASSED";
        body = CanonicalJson.bytes(result.get().toJson());
      }
    }
    String recorded = store.releaseResponse(action, status, reason, body);
    if (recorded == null || "NOT_RELEASABLE".equals(recorded) || "NO_ACTION".equals(recorded)) {
      return Optional.empty();
    }
    return Optional.of(recorded);
  }

  /** The bounded, trusted result: the provider's refund reference and the settled amount. */
  private Optional<RefundResult> result(ActionId action) throws SQLException {
    Optional<OutcomeReceipt> receipt = successReceipt(action);
    Optional<ResolvedAction> resolved = store.resolvedAction(action);
    if (receipt.isEmpty() || receipt.get().providerCorrelation().isEmpty() || resolved.isEmpty()) {
      return Optional.empty();
    }
    Optional<Money> amount = spent(action);
    return amount.map(a -> new RefundResult(receipt.get().providerCorrelation().get(), a));
  }

  private Optional<OutcomeReceipt> successReceipt(ActionId action) throws SQLException {
    try (Connection c = dataSource.getConnection()) {
      Map<String, Object> row =
          ActionStore.one(
              c,
              "select canonical_body from fuzegate.outcome_receipts where action_id = ?"
                  + " and outcome = 'SUCCEEDED' order by recorded_at desc, receipt_id desc limit 1",
              action.value());
      return row == null
          ? Optional.empty()
          : Optional.of(parse((byte[]) row.get("canonical_body")));
    }
  }

  private Optional<OutcomeReceipt> receipt(ActionId action, String source) throws SQLException {
    try (Connection c = dataSource.getConnection()) {
      Map<String, Object> row =
          ActionStore.one(
              c,
              "select canonical_body from fuzegate.outcome_receipts where action_id = ?"
                  + " and source = ? order by recorded_at desc, receipt_id desc limit 1",
              action.value(),
              source);
      return row == null
          ? Optional.empty()
          : Optional.of(parse((byte[]) row.get("canonical_body")));
    }
  }

  private static OutcomeReceipt parse(byte[] body) {
    return Contracts.parseTrusted(body, OutcomeReceipt.SCHEMA, OutcomeReceipt::fromFields);
  }
}
