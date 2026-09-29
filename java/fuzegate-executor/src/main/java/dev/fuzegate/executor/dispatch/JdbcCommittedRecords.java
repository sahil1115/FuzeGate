package dev.fuzegate.executor.dispatch;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.domain.idempotency.DownstreamKey;
import dev.fuzegate.domain.idempotency.IdempotencyRecord;
import dev.fuzegate.domain.idempotency.IdempotencyRecords;
import dev.fuzegate.domain.idempotency.IdempotencyScope;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Optional;
import javax.sql.DataSource;

/**
 * The executor's read-only view of committed idempotency records (ADR-0010): the send path's only
 * source of a downstream key. Same query as the broker's store: a separate autocommit read that
 * also requires the record's action row to carry the record's request.
 */
final class JdbcCommittedRecords implements IdempotencyRecords {

  private final DataSource dataSource;

  JdbcCommittedRecords(DataSource dataSource) {
    this.dataSource = dataSource;
  }

  @Override
  public Optional<Committed> committed(IdempotencyScope scope) {
    try (Connection c = dataSource.getConnection()) {
      c.setAutoCommit(true);
      try (PreparedStatement select =
          c.prepareStatement(
              "select r.request_digest, r.action_id, r.downstream_key, r.created_at,"
                  + " r.resend_deadline, r.expires_at, clock_timestamp() as read_at"
                  + " from fuzegate.idempotency_records r join fuzegate.actions a"
                  + " on a.action_id = r.action_id and a.tenant_id = r.tenant_id"
                  + " and a.operation = r.operation and a.request_digest = r.request_digest"
                  + " where r.tenant_id = ? and r.principal_id = ? and r.workload_id = ?"
                  + " and r.operation = ? and r.idempotency_key = ?")) {
        select.setString(1, scope.tenant().value());
        select.setString(2, scope.principal().value());
        select.setString(3, scope.workload().value());
        select.setString(4, scope.operation().wire());
        select.setString(5, scope.key().value());
        try (ResultSet rows = select.executeQuery()) {
          if (!rows.next()) {
            return Optional.empty();
          }
          return Optional.of(
              new Committed(
                  new IdempotencyRecord(
                      scope,
                      new Digest(rows.getString("request_digest")),
                      new ActionId(rows.getString("action_id")),
                      new DownstreamKey(rows.getString("downstream_key")),
                      rows.getTimestamp("created_at").toInstant(),
                      rows.getTimestamp("resend_deadline").toInstant(),
                      rows.getTimestamp("expires_at").toInstant()),
                  rows.getTimestamp("read_at").toInstant()));
        }
      }
    } catch (SQLException e) {
      throw new IllegalStateException("idempotency store unavailable", e);
    }
  }
}
