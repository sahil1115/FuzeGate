package dev.fuzegate.broker.budget;

import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.ReservationState;
import dev.fuzegate.contracts.model.TenantId;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import javax.sql.DataSource;

/**
 * Operator-readable budget state (ADR-0011): account limits and usage, and every reservation whose
 * outcome is uncertain. It reads the V6 views, which operators and the supervisor may SELECT; the
 * counters behind them are not writable by any runtime role or through the views.
 */
public final class BudgetStatusReader {

  private final DataSource dataSource;

  public BudgetStatusReader(DataSource dataSource) {
    this.dataSource = dataSource;
  }

  /**
   * One budget account.
   *
   * @param accountId account id
   * @param dimension dimension
   * @param key dimension key
   * @param unit unit
   * @param currency currency ({@code -} for non-money)
   * @param period window key
   * @param limit limit
   * @param reserved outstanding reservations (including UNKNOWN holds)
   * @param consumed settled usage
   * @param available remaining capacity
   */
  public record AccountStatus(
      String accountId,
      String dimension,
      String key,
      String unit,
      String currency,
      String period,
      long limit,
      long reserved,
      long consumed,
      long available) {}

  /**
   * A reservation whose effect may have happened but is not settled.
   *
   * @param action action
   * @param reservationState reservation state
   * @param actionState action state
   * @param taskId task
   * @param amountMinor reserved money, if any
   * @param currency its currency
   * @param reservedAt when it was reserved
   * @param pastTtl whether its TTL has passed (it stays held regardless)
   */
  public record UncertainOutcome(
      ActionId action,
      ReservationState reservationState,
      String actionState,
      String taskId,
      Optional<Long> amountMinor,
      Optional<String> currency,
      Instant reservedAt,
      boolean pastTtl) {}

  public List<AccountStatus> accounts(TenantId tenant) throws SQLException {
    List<AccountStatus> result = new ArrayList<>();
    try (Connection c = dataSource.getConnection();
        PreparedStatement s =
            c.prepareStatement(
                "select account_id, dimension, dim_key, unit, currency, period, limit_amount,"
                    + " reserved_amount, consumed_amount, available_amount"
                    + " from fuzegate.budget_account_status where tenant_id = ?"
                    + " order by account_id")) {
      s.setString(1, tenant.value());
      try (ResultSet rows = s.executeQuery()) {
        while (rows.next()) {
          result.add(
              new AccountStatus(
                  rows.getString(1),
                  rows.getString(2),
                  rows.getString(3),
                  rows.getString(4),
                  rows.getString(5),
                  rows.getString(6),
                  rows.getLong(7),
                  rows.getLong(8),
                  rows.getLong(9),
                  rows.getLong(10)));
        }
      }
    }
    return result;
  }

  public List<UncertainOutcome> uncertainOutcomes(TenantId tenant) throws SQLException {
    List<UncertainOutcome> result = new ArrayList<>();
    try (Connection c = dataSource.getConnection();
        PreparedStatement s =
            c.prepareStatement(
                "select action_id, reservation_state, action_state, task_id, amount_minor,"
                    + " currency, created_at, past_ttl from fuzegate.unknown_outcomes"
                    + " where tenant_id = ? order by created_at")) {
      s.setString(1, tenant.value());
      try (ResultSet rows = s.executeQuery()) {
        while (rows.next()) {
          long amount = rows.getLong(5);
          boolean noAmount = rows.wasNull();
          result.add(
              new UncertainOutcome(
                  new ActionId(rows.getString(1)),
                  ReservationState.valueOf(rows.getString(2)),
                  rows.getString(3),
                  rows.getString(4),
                  noAmount ? Optional.empty() : Optional.of(amount),
                  Optional.ofNullable(rows.getString(6)),
                  rows.getTimestamp(7).toInstant(),
                  rows.getBoolean(8)));
        }
      }
    }
    return result;
  }
}
