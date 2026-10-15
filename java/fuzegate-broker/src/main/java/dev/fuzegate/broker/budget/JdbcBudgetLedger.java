package dev.fuzegate.broker.budget;

import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.action.Reservation;
import dev.fuzegate.contracts.action.ReservationLine;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.ExternalRef;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.QuantityUnit;
import dev.fuzegate.contracts.model.ReservationDimension;
import dev.fuzegate.contracts.model.ReservationId;
import dev.fuzegate.contracts.model.ReservationState;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.ResourceRef;
import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.domain.adapter.AdapterSupport;
import dev.fuzegate.domain.budget.BudgetLine;
import dev.fuzegate.domain.budget.BudgetPeriod;
import dev.fuzegate.domain.budget.BudgetRejection;
import dev.fuzegate.domain.budget.CostDeclaration;
import dev.fuzegate.domain.budget.ReservationPlan;
import dev.fuzegate.domain.budget.ReservationPlanner;
import java.sql.Array;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;
import javax.sql.DataSource;

/**
 * The PostgreSQL budget ledger (migration V6, ADR-0011). It is the only writer of reservations and
 * side-effect ledger entries. It never writes a counter: reserved and consumed amounts change only
 * in database triggers, which also refuse to exceed a limit.
 *
 * <p>{@link #reserve} is one explicit READ COMMITTED transaction:
 *
 * <ol>
 *   <li>lock the READY action and check its trusted binding;
 *   <li>check the task (ACTIVE, current version and generation, wall time);
 *   <li>plan the lines from trusted inputs only ({@link ReservationPlanner});
 *   <li>create missing accounts at their policy limit, then lock every account in one deterministic
 *       order ({@code account_id}, C collation);
 *   <li>check every line against the account limit and the task contract's ceiling;
 *   <li>move the action to RESERVED and write the reservation, its lines (which charge the
 *       accounts) and the side-effect ledger entry.
 * </ol>
 *
 * A serialization failure or deadlock retries the whole transaction a bounded number of times. No
 * network call is ever made inside it.
 */
public final class JdbcBudgetLedger {

  static final int MAX_ATTEMPTS = 3;
  private static final String SERIALIZATION_FAILURE = "40001";
  private static final String DEADLOCK = "40P01";

  private final DataSource dataSource;

  public JdbcBudgetLedger(DataSource dataSource) {
    this.dataSource = dataSource;
  }

  /**
   * What to reserve for.
   *
   * @param action the trusted resolved action (its row must be READY)
   * @param support the adapter's reviewed support declaration
   * @param cost the adapter's reviewed cost declaration
   * @param recipient the trusted recipient reference, if the effect has one
   */
  public record ReservationRequest(
      ResolvedAction action,
      AdapterSupport support,
      CostDeclaration cost,
      Optional<ExternalRef> recipient) {}

  /** Outcome of a reservation attempt. */
  public sealed interface ReserveOutcome permits Reserved, AlreadyReserved, Denied {}

  /**
   * Capacity was reserved and the action is RESERVED.
   *
   * @param reservation the reservation id
   * @param expiresAt when an unused hold may be cancelled (before intent only)
   */
  public record Reserved(ReservationId reservation, Instant expiresAt) implements ReserveOutcome {}

  /**
   * The action already holds a reservation (a retry of the same action reserves nothing more).
   *
   * @param reservation the existing reservation
   * @param state its state
   */
  public record AlreadyReserved(ReservationId reservation, ReservationState state)
      implements ReserveOutcome {}

  /**
   * Nothing was reserved and the action is unchanged.
   *
   * @param reason stable reason
   */
  public record Denied(BudgetRejection reason) implements ReserveOutcome {}

  /** Outcome of settling, releasing, holding or reconciling a reservation. */
  public sealed interface Resolution permits Applied, Unchanged, Refused {}

  /**
   * The reservation moved to this state.
   *
   * @param state new state
   */
  public record Applied(ReservationState state) implements Resolution {}

  /**
   * It was already in the requested state (idempotent repeat; nothing applied twice).
   *
   * @param state its state
   */
  public record Unchanged(ReservationState state) implements Resolution {}

  /**
   * The move is not allowed now; nothing changed.
   *
   * @param reason stable reason code
   */
  public record Refused(String reason) implements Resolution {}

  // ------------------------------------------------------------------------------ reservation

  public ReserveOutcome reserve(ReservationRequest request) {
    for (int attempt = 1; ; attempt++) {
      try (Connection c = dataSource.getConnection()) {
        c.setAutoCommit(false);
        c.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
        try {
          ReserveOutcome outcome = reserveOnce(c, request);
          if (outcome instanceof Reserved) {
            c.commit();
          } else {
            c.rollback();
          }
          return outcome;
        } catch (SQLException e) {
          c.rollback();
          if ((retryable(e) || ClaimLockWait.is(e)) && attempt < MAX_ATTEMPTS) {
            backOff(attempt);
            continue;
          }
          if (LimitRefused.is(e)) {
            return new Denied(BudgetRejection.COMPANY_LIMIT_EXCEEDED);
          }
          return new Denied(BudgetRejection.BUDGET_UNAVAILABLE);
        } catch (RuntimeException e) {
          c.rollback();
          return new Denied(BudgetRejection.BUDGET_UNAVAILABLE);
        }
      } catch (SQLException e) {
        return new Denied(BudgetRejection.BUDGET_UNAVAILABLE); // FS-03: no new metered work
      }
    }
  }

  private ReserveOutcome reserveOnce(Connection c, ReservationRequest request) throws SQLException {
    ResolvedAction action = request.action();
    Instant now = databaseNow(c);

    // 1. The action: READY, and bound exactly as the trusted resolved action says.
    Map<String, Object> row =
        one(
            c,
            "select state, tenant_id, operation, task_id, contract_version, contract_digest,"
                + " lifecycle_generation, action_digest from fuzegate.actions"
                + " where action_id = ? for update",
            action.actionId().value());
    if (row == null) {
      return new Denied(BudgetRejection.ACTION_NOT_READY);
    }
    if (!"READY".equals(row.get("state"))) {
      Map<String, Object> existing =
          one(
              c,
              "select reservation_id, state from fuzegate.reservations where action_id = ?",
              action.actionId().value());
      return existing == null
          ? new Denied(BudgetRejection.ACTION_NOT_READY)
          : new AlreadyReserved(
              new ReservationId((String) existing.get("reservation_id")),
              ReservationState.valueOf((String) existing.get("state")));
    }
    TaskBindingRef task = action.task();
    if (!action.identity().tenant().value().equals(row.get("tenant_id"))
        || !action.operation().wire().equals(row.get("operation"))
        || !task.taskId().value().equals(row.get("task_id"))
        || task.contractVersion() != ((Number) row.get("contract_version")).longValue()
        || !task.contractDigest().value().equals(row.get("contract_digest"))
        || !action.actionDigest().value().equals(row.get("action_digest"))) {
      return new Denied(BudgetRejection.ACTION_NOT_READY);
    }
    long generation = ((Number) row.get("lifecycle_generation")).longValue();

    // 2. The task: ACTIVE at the action's version and generation, inside its wall time.
    Map<String, Object> taskRow =
        one(
            c,
            "select t.lifecycle_state, t.lifecycle_generation, t.current_contract_version,"
                + " t.root_task_id, v.canonical_body from fuzegate.tasks t"
                + " join fuzegate.task_contract_versions v on v.task_id = t.task_id"
                + " and v.contract_version = t.current_contract_version where t.task_id = ?",
            task.taskId().value());
    if (taskRow == null
        || !"ACTIVE".equals(taskRow.get("lifecycle_state"))
        || ((Number) taskRow.get("lifecycle_generation")).longValue() != generation
        || ((Number) taskRow.get("current_contract_version")).longValue()
            != task.contractVersion()) {
      return new Denied(BudgetRejection.TASK_STATE_CHANGED);
    }
    TaskContract contract =
        Contracts.parseTrusted(
            (byte[]) taskRow.get("canonical_body"), TaskContract.SCHEMA, TaskContract::fromFields);
    Map<String, Object> activation =
        one(
            c,
            "select min(occurred_at) as activated_at from fuzegate.task_lifecycle_events"
                + " where task_id = ? and to_state = 'ACTIVE'",
            task.taskId().value());
    if (activation == null || activation.get("activated_at") == null) {
      return new Denied(BudgetRejection.TASK_STATE_CHANGED);
    }
    Instant activatedAt = ((Timestamp) activation.get("activated_at")).toInstant();
    Instant deadline =
        min(
            activatedAt.plusSeconds(contract.ceilings().maxDurationSeconds()),
            contract.validity().expiresAt());
    if (now.isBefore(contract.validity().notBefore()) || !now.isBefore(deadline)) {
      return new Denied(BudgetRejection.TASK_TIME_EXCEEDED);
    }

    // 3. The plan, from trusted inputs only.
    ReservationPlan plan;
    switch (ReservationPlanner.plan(
        action, contract, request.support(), request.cost(), request.recipient())) {
      case ReservationPlanner.Rejected rejected -> {
        return new Denied(rejected.reason());
      }
      case ReservationPlanner.Planned planned -> plan = planned.plan();
    }
    if (!plan.rootTask().value().equals(taskRow.get("root_task_id"))) {
      return new Denied(BudgetRejection.DELEGATION_UNSUPPORTED);
    }
    String tenant = action.identity().tenant().value();
    Map<String, Object> settings =
        one(
            c,
            "select reservation_ttl_seconds, max_consecutive_no_progress"
                + " from fuzegate.budget_settings where tenant_id = ?",
            tenant);
    if (settings == null) {
      return new Denied(BudgetRejection.BUDGET_NOT_CONFIGURED);
    }

    // 4. Accounts: create missing ones at their policy limit, then lock all in one order.
    List<Charge> charges = new ArrayList<>();
    for (BudgetLine line : plan.lines()) {
      Map<String, Object> policy =
          one(
              c,
              "select period, limit_amount from fuzegate.budget_policies where tenant_id = ?"
                  + " and dimension = ? and unit = ? and currency = ?",
              tenant,
              line.dimension().wire(),
              line.unit().wire(),
              line.currencyColumn());
      if (policy == null) {
        return new Denied(BudgetRejection.BUDGET_NOT_CONFIGURED);
      }
      String period = BudgetPeriod.valueOf((String) policy.get("period")).accountPeriod(now);
      long policyLimit = ((Number) policy.get("limit_amount")).longValue();
      long startLimit =
          line.taskCeiling().isPresent()
              ? Math.min(policyLimit, line.taskCeiling().getAsLong())
              : policyLimit;
      charges.add(new Charge(line, accountId(tenant, line, period), period, startLimit));
    }
    charges.sort(Comparator.comparing(Charge::accountId));
    for (Charge charge : charges) {
      update(
          c,
          "insert into fuzegate.budget_accounts (account_id, tenant_id, dimension, dim_key, unit,"
              + " currency, period, limit_amount) values (?, ?, ?, ?, ?, ?, ?, ?)"
              // No conflict target: the account id and the (tenant, dimension, key, unit,
              // currency, period) key are equivalent unique keys, and a target on one of them
              // lets a concurrent creator fail on the other with 23505 (defect B2-D1).
              + " on conflict do nothing",
          charge.accountId(),
          tenant,
          charge.line().dimension().wire(),
          charge.line().key(),
          charge.line().unit().wire(),
          charge.line().currencyColumn(),
          charge.period(),
          charge.limit());
    }
    Map<String, long[]> accounts = new HashMap<>();
    try (PreparedStatement lock =
        c.prepareStatement(
            "select account_id, limit_amount, reserved_amount, consumed_amount"
                + " from fuzegate.lock_budget_accounts(?)")) {
      Array ids =
          c.createArrayOf("text", charges.stream().map(Charge::accountId).toArray(String[]::new));
      lock.setArray(1, ids);
      try (ResultSet rows = lock.executeQuery()) {
        while (rows.next()) {
          accounts.put(
              rows.getString(1), new long[] {rows.getLong(2), rows.getLong(3), rows.getLong(4)});
        }
      }
    }

    // 5. Run progress and recipient novelty (read under the task and run account locks).
    update(
        c,
        "insert into fuzegate.run_progress (run_id, tenant_id) values (?, ?)"
            + " on conflict (run_id) do nothing",
        action.identity().run().value(),
        tenant);
    Map<String, Object> progress =
        one(
            c,
            "select consecutive_no_progress from fuzegate.run_progress where run_id = ?",
            action.identity().run().value());
    if (((Number) progress.get("consecutive_no_progress")).intValue()
        >= ((Number) settings.get("max_consecutive_no_progress")).intValue()) {
      return new Denied(BudgetRejection.NO_PROGRESS_LIMIT);
    }

    // 6. Every line must fit both its account limit and the contract's ceiling.
    List<Charge> checked = new ArrayList<>();
    for (Charge charge : charges) {
      BudgetLine line = charge.line();
      if (line.recipientLine() && confirmedRecipient(c, plan, line)) {
        // An effect to this recipient is CONFIRMED in this lineage, and a confirmation is final:
        // the recipient is already consumed. A merely pending or UNKNOWN effect is not enough,
        // because its hold may still be released; this reservation then counts it again.
        line = line.withAmount(0);
      }
      long[] account = accounts.get(charge.accountId());
      long effective =
          line.taskCeiling().isPresent()
              ? Math.min(account[0], line.taskCeiling().getAsLong())
              : account[0];
      if (!fits(account[1], account[2], line.amount(), effective)) {
        return new Denied(
            line.dimension() == ReservationDimension.TASK
                    || line.dimension() == ReservationDimension.ROOT_LINEAGE
                ? BudgetRejection.TASK_LIMIT_EXCEEDED
                : BudgetRejection.COMPANY_LIMIT_EXCEEDED);
      }
      checked.add(new Charge(line, charge.accountId(), charge.period(), effective));
    }

    // 7. Commit the hold: action RESERVED, reservation, lines (which charge), ledger entry.
    transition(c, action.actionId(), "READY", "RESERVED", "BROKER", "BUDGET_RESERVED");
    ReservationId reservationId = new ReservationId("rsv-" + UUID.randomUUID());
    Instant createdAt = now.truncatedTo(ChronoUnit.MILLIS);
    Instant expiresAt =
        createdAt.plus(
            Duration.ofSeconds(((Number) settings.get("reservation_ttl_seconds")).longValue()));
    Reservation body =
        new Reservation(
            reservationId,
            action.actionId(),
            action.actionDigest(),
            action.identity().tenant(),
            task,
            plan.rootTask(),
            checked.stream()
                .map(
                    ch ->
                        new ReservationLine(
                            ch.line().dimension(), ch.line().key(), ch.line().quantity()))
                .toList(),
            ReservationState.HELD,
            createdAt,
            expiresAt);
    update(
        c,
        "insert into fuzegate.reservations (reservation_id, action_id, tenant_id, task_id,"
            + " contract_version, contract_digest, root_task_id, state, expires_at,"
            + " canonical_body, run_id, principal_id, workload_id, lifecycle_generation,"
            + " max_attempts, task_deadline) values (?, ?, ?, ?, ?, ?, ?, 'HELD', ?, ?, ?, ?, ?,"
            + " ?, ?, ?)",
        reservationId.value(),
        action.actionId().value(),
        tenant,
        task.taskId().value(),
        task.contractVersion(),
        task.contractDigest().value(),
        plan.rootTask().value(),
        Timestamp.from(expiresAt),
        CanonicalJson.bytes(body.toJson()),
        action.identity().run().value(),
        action.identity().initiatingPrincipal().value(),
        action.identity().workload().value(),
        generation,
        plan.maxAttempts(),
        Timestamp.from(deadline));
    // The ledger entry comes first: the database checks recipient lines against it (V7).
    if (plan.effectClass().isPresent()) {
      insertLedgerEntry(c, plan, reservationId);
    }
    // LUW-P2: a refund reservation owns both target claims or it does not exist. The identifiers
    // come from the trusted resolved action; a refusal returns here and the whole reservation
    // transaction (the READY -> RESERVED move included) is rolled back by the caller. The database
    // also refuses to commit a refund reservation without its two claims (V26), so omission cannot
    // reserve even if this step were skipped.
    if (action.operation() == Operation.REFUND_CREATE) {
      Optional<TargetKeys> keys = TargetKeys.of(action);
      if (keys.isEmpty()) {
        return new Denied(BudgetRejection.TARGET_UNRESOLVABLE);
      }
      switch (claimTargets(c, reservationId, action, keys.get())) {
        case "CLAIMED" -> {}
        case "BLOCKED" -> {
          return new Denied(BudgetRejection.TARGET_REFUND_UNRESOLVED);
        }
        default -> {
          return new Denied(BudgetRejection.TARGET_UNRESOLVABLE);
        }
      }
    }
    for (Charge charge : checked) {
      update(
          c,
          "insert into fuzegate.reservation_lines (reservation_id, account_id, dimension, unit,"
              + " semantics, amount, effective_limit) values (?, ?, ?, ?, ?, ?, ?)",
          reservationId.value(),
          charge.accountId(),
          charge.line().dimension().wire(),
          charge.line().unit().wire(),
          charge.line().semantics().name(),
          charge.line().amount(),
          charge.limit());
    }
    return new Reserved(reservationId, expiresAt);
  }

  /**
   * The order, payment and destination a refund names, from its trusted resolved action: exactly
   * one ORDER and exactly one PAYMENT target and a destination, all non-empty (LUW-P2, fail
   * closed).
   */
  private record TargetKeys(String destination, String order, String payment) {
    static Optional<TargetKeys> of(ResolvedAction action) {
      String order = null;
      String payment = null;
      int orders = 0;
      int payments = 0;
      for (ResourceRef ref : action.targets()) {
        if (ref.kind() == ResourceKind.ORDER) {
          orders++;
          order = ref.id().value();
        } else if (ref.kind() == ResourceKind.PAYMENT) {
          payments++;
          payment = ref.id().value();
        }
      }
      Optional<String> destination = action.destination().map(d -> d.id().value());
      if (orders != 1 || payments != 1 || destination.isEmpty()) {
        return Optional.empty();
      }
      if (order.isBlank() || payment.isBlank() || destination.get().isBlank()) {
        return Optional.empty();
      }
      return Optional.of(new TargetKeys(destination.get(), order, payment));
    }
  }

  /** CLAIMED, BLOCKED or INVALID from the database's single writer of target claims (V26). */
  private static String claimTargets(
      Connection c, ReservationId reservation, ResolvedAction action, TargetKeys keys)
      throws SQLException {
    try (PreparedStatement claim =
        c.prepareStatement("select fuzegate.claim_refund_targets(?, ?, ?, ?, ?, ?)")) {
      claim.setString(1, reservation.value());
      claim.setString(2, action.actionId().value());
      claim.setString(3, action.identity().tenant().value());
      claim.setString(4, keys.destination());
      claim.setString(5, keys.order());
      claim.setString(6, keys.payment());
      try (ResultSet rows = claim.executeQuery()) {
        return rows.next() ? rows.getString(1) : "INVALID";
      }
    }
  }

  private static void insertLedgerEntry(
      Connection c, ReservationPlan plan, ReservationId reservation) throws SQLException {
    ResolvedAction action = plan.action();
    try (PreparedStatement insert =
        c.prepareStatement(
            "insert into fuzegate.side_effect_ledger (action_id, reservation_id, tenant_id,"
                + " root_task_id, task_id, contract_version, run_id, principal_id, workload_id,"
                + " operation, effect_class, capabilities, destination_id, recipient_digest,"
                + " amount_minor, currency, records, irreversible, status) values (?, ?, ?, ?,"
                + " ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'RESERVED')")) {
      int i = 1;
      insert.setString(i++, action.actionId().value());
      insert.setString(i++, reservation.value());
      insert.setString(i++, action.identity().tenant().value());
      insert.setString(i++, plan.rootTask().value());
      insert.setString(i++, action.task().taskId().value());
      insert.setLong(i++, action.task().contractVersion());
      insert.setString(i++, action.identity().run().value());
      insert.setString(i++, action.identity().initiatingPrincipal().value());
      insert.setString(i++, action.identity().workload().value());
      insert.setString(i++, action.operation().wire());
      insert.setString(i++, plan.effectClass().orElseThrow().name());
      insert.setArray(
          i++,
          c.createArrayOf("text", action.capabilities().stream().map(cap -> cap.wire()).toArray()));
      insert.setString(i++, plan.destination().map(d -> d.value()).orElse(null));
      insert.setString(i++, plan.recipient().map(d -> d.value()).orElse(null));
      if (plan.spend().isPresent()) {
        insert.setLong(i++, plan.spend().get().minorUnits());
        insert.setString(i++, plan.spend().get().currency());
      } else {
        insert.setNull(i++, java.sql.Types.BIGINT);
        insert.setNull(i++, java.sql.Types.VARCHAR);
      }
      insert.setLong(i++, plan.records());
      insert.setBoolean(i, plan.irreversible());
      insert.executeUpdate();
    }
  }

  /**
   * Whether an effect to the plan's recipient is already CONFIRMED in this line's task or root
   * lineage (read under the lineage's RECIPIENTS account lock). Only a confirmation is final;
   * pending and UNKNOWN effects never exempt another reservation (ADR-0011 section 4).
   */
  private static boolean confirmedRecipient(Connection c, ReservationPlan plan, BudgetLine line)
      throws SQLException {
    return plan.recipient().isPresent()
        && confirmedElsewhere(
            c,
            plan.action().identity().tenant().value(),
            line.dimension(),
            line.key(),
            plan.recipient().get().value(),
            plan.action().actionId().value());
  }

  /** Whether another action's effect to {@code recipient} is CONFIRMED in this lineage. */
  static boolean confirmedElsewhere(
      Connection c,
      String tenant,
      ReservationDimension dimension,
      String key,
      String recipient,
      String action)
      throws SQLException {
    String column = dimension == ReservationDimension.TASK ? "task_id" : "root_task_id";
    return one(
            c,
            "select 1 as confirmed from fuzegate.side_effect_ledger where tenant_id = ? and "
                + column
                + " = ? and recipient_digest = ? and status = 'CONFIRMED' and action_id <> ?"
                + " limit 1",
            tenant,
            key,
            recipient,
            action)
        != null;
  }

  // ------------------------------------------------------------------------------ outcomes

  /** Releases the hold of an action whose state establishes that no effect happened. */
  public Resolution release(ActionId action) {
    return resolve(action, ReservationState.RELEASED, Optional.empty(), OptionalLong.empty());
  }

  /** Keeps the full upper bound held for an UNKNOWN outcome (never released by expiry). */
  public Resolution holdUnknown(ActionId action) {
    return resolve(action, ReservationState.HELD_UNKNOWN, Optional.empty(), OptionalLong.empty());
  }

  /**
   * Settles a confirmed effect at its measured amounts, which may not exceed what was reserved. For
   * a reservation held for an UNKNOWN outcome this is reconciliation: it applies only with an
   * authoritative reconciliation receipt, as the database checks.
   */
  public Resolution settle(ActionId action, Optional<Money> spent, OptionalLong records) {
    return resolve(action, ReservationState.SETTLED, spent, records);
  }

  private Resolution resolve(
      ActionId action, ReservationState target, Optional<Money> spent, OptionalLong records) {
    for (int attempt = 1; ; attempt++) {
      try (Connection c = dataSource.getConnection()) {
        c.setAutoCommit(false);
        try {
          Resolution result = resolveOnce(c, action, target, spent, records);
          if (result instanceof Applied) {
            c.commit();
          } else {
            c.rollback();
          }
          return result;
        } catch (SQLException e) {
          c.rollback();
          if (retryable(e) && attempt < MAX_ATTEMPTS) {
            backOff(attempt);
            continue;
          }
          return new Refused(
              "23514".equals(e.getSQLState())
                  ? "NOT_ALLOWED_IN_ACTION_STATE"
                  : "LEDGER_UNAVAILABLE");
        }
      } catch (SQLException e) {
        return new Refused("LEDGER_UNAVAILABLE");
      }
    }
  }

  private static Resolution resolveOnce(
      Connection c,
      ActionId action,
      ReservationState target,
      Optional<Money> spent,
      OptionalLong records)
      throws SQLException {
    Map<String, Object> r =
        one(
            c,
            "select reservation_id, state from fuzegate.reservations where action_id = ?"
                + " for update",
            action.value());
    if (r == null) {
      return new Refused("NO_RESERVATION");
    }
    ReservationState state = ReservationState.valueOf((String) r.get("state"));
    if (state == target) {
      return new Unchanged(state);
    }
    if (state == ReservationState.SETTLED || state == ReservationState.RELEASED) {
      return new Refused("ALREADY_" + state.name()); // never settled or released twice
    }
    String reservation = (String) r.get("reservation_id");
    if (target == ReservationState.SETTLED) {
      // Lock every account this reservation charges, in the global order, before deciding what
      // it consumes: concurrent settlements to one recipient then see each other's confirmation.
      List<String> ids =
          all(
                  c,
                  "select account_id from fuzegate.reservation_lines where reservation_id = ?",
                  reservation)
              .stream()
              .map(row -> (String) row.get("account_id"))
              .toList();
      try (PreparedStatement lock =
          c.prepareStatement("select account_id from fuzegate.lock_budget_accounts(?)")) {
        lock.setArray(1, c.createArrayOf("text", ids.toArray(String[]::new)));
        lock.executeQuery().close();
      }
      Optional<String> measured = recordMeasured(c, action, reservation, spent, records);
      if (measured.isPresent()) {
        return new Refused(measured.get());
      }
    }
    update(
        c,
        "update fuzegate.reservations set state = ? where reservation_id = ?",
        target.name(),
        reservation);
    return new Applied(target);
  }

  /**
   * Records measured amounts on consumable lines; nothing may exceed what was reserved. A recipient
   * line consumes nothing when another action already CONFIRMED an effect to the same recipient in
   * that lineage (the recipient is counted once); otherwise it consumes its full amount. Callers
   * hold the reservation's account locks.
   */
  private static Optional<String> recordMeasured(
      Connection c,
      ActionId action,
      String reservation,
      Optional<Money> spent,
      OptionalLong records)
      throws SQLException {
    Map<String, Object> effect =
        one(
            c,
            "select tenant_id, recipient_digest from fuzegate.side_effect_ledger"
                + " where action_id = ?",
            action.value());
    List<Map<String, Object>> lines =
        all(
            c,
            "select l.account_id, l.dimension, l.unit, l.amount, a.currency, a.dim_key"
                + " from fuzegate.reservation_lines l"
                + " join fuzegate.budget_accounts a on a.account_id = l.account_id"
                + " where l.reservation_id = ? and l.semantics = 'CONSUMABLE'",
            reservation);
    for (Map<String, Object> line : lines) {
      QuantityUnit unit = QuantityUnit.valueOf((String) line.get("unit"));
      long reserved = ((Number) line.get("amount")).longValue();
      OptionalLong measured = OptionalLong.empty();
      if (unit == QuantityUnit.MONEY_MINOR_UNITS && spent.isPresent()) {
        if (!spent.get().currency().equals(line.get("currency"))) {
          return Optional.of("CURRENCY_MISMATCH");
        }
        measured = OptionalLong.of(spent.get().minorUnits());
      } else if (unit == QuantityUnit.RECORDS && records.isPresent()) {
        measured = records;
      } else if (unit == QuantityUnit.RECIPIENTS
          && reserved > 0
          && effect != null
          && effect.get("recipient_digest") != null
          && confirmedElsewhere(
              c,
              (String) effect.get("tenant_id"),
              ReservationDimension.valueOf((String) line.get("dimension")),
              (String) line.get("dim_key"),
              (String) effect.get("recipient_digest"),
              action.value())) {
        measured = OptionalLong.of(0); // the recipient is already counted in this lineage
      }
      if (measured.isPresent()) {
        if (measured.getAsLong() < 0 || measured.getAsLong() > reserved) {
          return Optional.of("EXCEEDS_RESERVATION"); // hold and reconcile, never over-settle
        }
        update(
            c,
            "update fuzegate.reservation_lines set settled_amount = ?"
                + " where reservation_id = ? and account_id = ?",
            measured.getAsLong(),
            reservation,
            line.get("account_id"));
      }
    }
    return Optional.empty();
  }

  /**
   * Cancels a RESERVED action before any execution intent exists and releases its hold, in one
   * transaction. {@code expired} records the expiry timer as the actor.
   */
  public Resolution cancelBeforeIntent(ActionId action, boolean expired) {
    return cancelBeforeIntent(
        action,
        expired,
        expired ? "EXPIRY_TIMER" : "BROKER",
        expired ? "RESERVATION_EXPIRED" : "CANCELLED_BEFORE_INTENT");
  }

  /**
   * Cancels a RESERVED action before any execution intent exists, as the broker, recording why its
   * authority ended (Phase 10: a task change, an invalidated or revoked approval, a refused commit;
   * Checkpoint C2 observation R4). Nothing was ever sent, so the hold is released.
   */
  public Resolution cancelBeforeIntent(ActionId action, String reason) {
    return cancelBeforeIntent(action, false, "BROKER", reason);
  }

  private Resolution cancelBeforeIntent(
      ActionId action, boolean expired, String actor, String reason) {
    try (Connection c = dataSource.getConnection()) {
      c.setAutoCommit(false);
      try {
        Map<String, Object> row =
            one(
                c,
                "select a.state, r.expires_at <= now() as past_ttl from fuzegate.actions a"
                    + " join fuzegate.reservations r on r.action_id = a.action_id"
                    + " where a.action_id = ? for update of a",
                action.value());
        if (row == null || !"RESERVED".equals(row.get("state"))) {
          c.rollback();
          return new Refused("NOT_CANCELLABLE_AFTER_INTENT");
        }
        if (expired && !Boolean.TRUE.equals(row.get("past_ttl"))) {
          c.rollback();
          return new Refused("NOT_EXPIRED");
        }
        transition(c, action, "RESERVED", "CANCELLED", actor, reason);
        Resolution released =
            resolveOnce(
                c, action, ReservationState.RELEASED, Optional.empty(), OptionalLong.empty());
        if (!(released instanceof Applied)) {
          c.rollback();
          return released;
        }
        c.commit();
        return released;
      } catch (SQLException e) {
        c.rollback();
        return new Refused("LEDGER_UNAVAILABLE");
      }
    } catch (SQLException e) {
      return new Refused("LEDGER_UNAVAILABLE");
    }
  }

  /**
   * Cancels up to {@code maxRows} holds whose TTL passed before an execution intent was committed.
   * A reservation whose action reached INTENT_COMMITTED or later is never touched: a TTL never
   * reclaims capacity that an effect may be using.
   */
  public int expireStale(int maxRows) {
    List<String> candidates;
    try (Connection c = dataSource.getConnection()) {
      candidates =
          all(
                  c,
                  "select r.action_id from fuzegate.reservations r join fuzegate.actions a"
                      + " on a.action_id = r.action_id where r.state = 'HELD'"
                      + " and a.state = 'RESERVED' and r.expires_at <= now()"
                      + " order by r.expires_at limit ?",
                  maxRows)
              .stream()
              .map(row -> (String) row.get("action_id"))
              .toList();
    } catch (SQLException e) {
      return 0;
    }
    int cancelled = 0;
    for (String action : candidates) {
      if (cancelBeforeIntent(new ActionId(action), true) instanceof Applied) {
        cancelled++;
      }
    }
    return cancelled;
  }

  // ------------------------------------------------------------------------------ helpers

  private static void transition(
      Connection c, ActionId action, String from, String to, String actor, String reason)
      throws SQLException {
    int moved =
        update(
            c,
            "update fuzegate.actions set state = ?, state_version = state_version + 1,"
                + " updated_at = now() where action_id = ? and state = ?",
            to,
            action.value(),
            from);
    if (moved != 1) {
      throw new SQLException("action moved concurrently", SERIALIZATION_FAILURE);
    }
    update(
        c,
        "insert into fuzegate.action_state_history (action_id, seq, from_state, to_state, actor,"
            + " reason_code, occurred_at) select ?, coalesce(max(seq), 0) + 1, ?, ?, ?, ?, now()"
            + " from fuzegate.action_state_history where action_id = ?",
        action.value(),
        from,
        to,
        actor,
        reason,
        action.value());
  }

  static String accountId(String tenant, BudgetLine line, String period) {
    return tenant
        + "|"
        + line.dimension().wire()
        + "|"
        + line.key()
        + "|"
        + line.unit().wire()
        + "|"
        + line.currencyColumn()
        + "|"
        + period;
  }

  /** Whether reserving {@code amount} keeps reserved + consumed within {@code limit}. */
  static boolean fits(long reserved, long consumed, long amount, long limit) {
    try {
      return Math.addExact(Math.addExact(reserved, consumed), amount) <= limit;
    } catch (ArithmeticException overflow) {
      return false;
    }
  }

  private static Instant databaseNow(Connection c) throws SQLException {
    return ((Timestamp) one(c, "select now() as now").get("now")).toInstant();
  }

  private static Instant min(Instant a, Instant b) {
    return a.isBefore(b) ? a : b;
  }

  private static boolean retryable(SQLException e) {
    return SERIALIZATION_FAILURE.equals(e.getSQLState()) || DEADLOCK.equals(e.getSQLState());
  }

  private static void backOff(int attempt) {
    try {
      Thread.sleep(ThreadLocalRandom.current().nextLong(5, 20L * attempt + 5));
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    }
  }

  private static Map<String, Object> one(Connection c, String sql, Object... args)
      throws SQLException {
    List<Map<String, Object>> rows = all(c, sql, args);
    return rows.isEmpty() ? null : rows.get(0);
  }

  private static List<Map<String, Object>> all(Connection c, String sql, Object... args)
      throws SQLException {
    try (PreparedStatement s = c.prepareStatement(sql)) {
      bind(s, args);
      try (ResultSet rows = s.executeQuery()) {
        List<Map<String, Object>> result = new ArrayList<>();
        int columns = rows.getMetaData().getColumnCount();
        while (rows.next()) {
          Map<String, Object> row = new HashMap<>();
          for (int i = 1; i <= columns; i++) {
            row.put(rows.getMetaData().getColumnLabel(i), rows.getObject(i));
          }
          result.add(row);
        }
        return result;
      }
    }
  }

  private static int update(Connection c, String sql, Object... args) throws SQLException {
    try (PreparedStatement s = c.prepareStatement(sql)) {
      bind(s, args);
      return s.executeUpdate();
    }
  }

  private static void bind(PreparedStatement s, Object... args) throws SQLException {
    for (int i = 0; i < args.length; i++) {
      s.setObject(i + 1, args[i]);
    }
  }

  /**
   * One planned line with the account it charges and the limit that applies to it (the start limit
   * while planning; the effective limit, including the contract ceiling, once checked).
   */
  private record Charge(BudgetLine line, String accountId, String period, long limit) {}

  /**
   * A claim lock wait that outlasted the function's two-second bound (V26, SQLSTATE 55P03). It is
   * retried only here, by the reservation's existing bounded attempts; no other lock timeout is
   * ever set in this class.
   */
  private static final class ClaimLockWait {
    static boolean is(SQLException e) {
      return "55P03".equals(e.getSQLState())
          && e.getMessage() != null
          && e.getMessage().contains("refund claim lock wait expired");
    }
  }

  /** A database refusal of a line that would exceed a limit (defence in depth). */
  private static final class LimitRefused {
    static boolean is(SQLException e) {
      return "23514".equals(e.getSQLState())
          && e.getMessage() != null
          && e.getMessage().contains("budget exceeded");
    }
  }
}
