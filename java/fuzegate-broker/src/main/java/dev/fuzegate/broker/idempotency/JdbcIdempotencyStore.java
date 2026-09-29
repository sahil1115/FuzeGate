package dev.fuzegate.broker.idempotency;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.RequestId;
import dev.fuzegate.domain.idempotency.DownstreamKey;
import dev.fuzegate.domain.idempotency.IdempotencyClaim;
import dev.fuzegate.domain.idempotency.IdempotencyRecord;
import dev.fuzegate.domain.idempotency.IdempotencyRecords;
import dev.fuzegate.domain.idempotency.IdempotencyRetention;
import dev.fuzegate.domain.idempotency.IdempotencyScope;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.Optional;
import java.util.UUID;
import javax.sql.DataSource;

/**
 * PostgreSQL idempotency records (migration V5, ADR-0010). A claim either creates the PROPOSED
 * action and its record, with a fresh stable downstream key, in one explicit transaction, or
 * returns what already exists for the scope:
 *
 * <ul>
 *   <li>same scope + same canonical request digest: the existing action and downstream key;
 *   <li>same scope + different digest: a conflict (nothing about the existing record is returned).
 * </ul>
 *
 * Concurrent first uses of one key converge on one record: the losing insert does nothing, rolls
 * back its action and reads the winner's. The record is written before any transport attempt, and
 * the database refuses updates, early deletes and execution intents with any other key.
 *
 * <p>{@link #committed} is the send path's only source of a downstream key: a separate autocommit
 * read (so only committed records are visible) that also requires the record's action row to carry
 * the same tenant, operation and request digest, and returns the database clock for the resend
 * window.
 */
public final class JdbcIdempotencyStore implements IdempotencyRecords {

  private static final String UNIQUE_VIOLATION = "23505";
  private static final int MAX_ATTEMPTS = 3;

  private final DataSource dataSource;
  private final SecureRandom random;

  public JdbcIdempotencyStore(DataSource dataSource, SecureRandom random) {
    this.dataSource = dataSource;
    this.random = random;
  }

  public IdempotencyClaim claim(
      IdempotencyScope scope,
      RequestId requestId,
      Digest requestDigest,
      IdempotencyRetention retention) {
    try {
      for (int attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
        Optional<IdempotencyRecord> existing = find(scope);
        if (existing.isPresent()) {
          return existing.get().requestDigest().equals(requestDigest)
              ? new IdempotencyClaim.Existing(existing.get())
              : new IdempotencyClaim.Conflict();
        }
        Optional<IdempotencyRecord> created = create(scope, requestId, requestDigest, retention);
        if (created.isPresent()) {
          return new IdempotencyClaim.Created(created.get());
        }
      }
    } catch (SQLException e) {
      throw new IllegalStateException("idempotency store unavailable", e);
    }
    throw new IllegalStateException("idempotency claim did not converge");
  }

  /** The record for a scope, if one exists. */
  public Optional<IdempotencyRecord> find(IdempotencyScope scope) throws SQLException {
    try (Connection c = dataSource.getConnection();
        PreparedStatement select =
            c.prepareStatement(
                "select request_digest, action_id, downstream_key, created_at, resend_deadline,"
                    + " expires_at from fuzegate.idempotency_records where tenant_id = ? and"
                    + " principal_id = ? and workload_id = ? and operation = ? and"
                    + " idempotency_key = ?")) {
      bindScope(select, scope, 1);
      try (ResultSet rows = select.executeQuery()) {
        return rows.next() ? Optional.of(record(scope, rows)) : Optional.empty();
      }
    }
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
        bindScope(select, scope, 1);
        try (ResultSet rows = select.executeQuery()) {
          if (!rows.next()) {
            return Optional.empty();
          }
          return Optional.of(
              new Committed(record(scope, rows), instant(rows.getTimestamp("read_at"))));
        }
      }
    } catch (SQLException e) {
      throw new IllegalStateException("idempotency store unavailable", e);
    }
  }

  /** Removes up to {@code maxRows} expired records whose outcome is certain. */
  public int purgeExpired(int maxRows) {
    try (Connection c = dataSource.getConnection();
        PreparedStatement purge =
            c.prepareStatement("select fuzegate.purge_idempotency_records(?)")) {
      purge.setInt(1, maxRows);
      try (ResultSet rows = purge.executeQuery()) {
        rows.next();
        return rows.getInt(1);
      }
    } catch (SQLException e) {
      throw new IllegalStateException("idempotency purge failed", e);
    }
  }

  private Optional<IdempotencyRecord> create(
      IdempotencyScope scope,
      RequestId requestId,
      Digest requestDigest,
      IdempotencyRetention retention)
      throws SQLException {
    ActionId actionId = new ActionId("act-" + UUID.randomUUID());
    DownstreamKey key = DownstreamKey.generate(random);
    try (Connection c = dataSource.getConnection()) {
      c.setAutoCommit(false);
      try {
        try (PreparedStatement action =
            c.prepareStatement(
                "insert into fuzegate.actions (action_id, tenant_id, operation, request_id,"
                    + " idempotency_key, request_digest, state) values (?, ?, ?, ?, ?, ?,"
                    + " 'PROPOSED')")) {
          action.setString(1, actionId.value());
          action.setString(2, scope.tenant().value());
          action.setString(3, scope.operation().wire());
          action.setString(4, requestId.value());
          action.setString(5, scope.key().value());
          action.setString(6, requestDigest.value());
          action.executeUpdate();
        }
        try (PreparedStatement insert =
            c.prepareStatement(
                "insert into fuzegate.idempotency_records (tenant_id, principal_id, workload_id,"
                    + " operation, idempotency_key, request_digest, action_id, downstream_key,"
                    + " created_at, resend_deadline, expires_at) values (?, ?, ?, ?, ?, ?, ?, ?,"
                    + " now(), now() + make_interval(secs => ?::double precision),"
                    + " now() + make_interval(secs => ?::double precision))"
                    + " on conflict (tenant_id, principal_id, workload_id, operation,"
                    + " idempotency_key) do nothing"
                    + " returning created_at, resend_deadline, expires_at")) {
          int i = bindScope(insert, scope, 1);
          insert.setString(i++, requestDigest.value());
          insert.setString(i++, actionId.value());
          insert.setString(i++, key.value());
          insert.setLong(i++, retention.resendWindow().toSeconds());
          insert.setLong(i, retention.retention().toSeconds());
          try (ResultSet rows = insert.executeQuery()) {
            if (!rows.next()) {
              c.rollback(); // someone else claimed the scope first; their record wins
              return Optional.empty();
            }
            IdempotencyRecord record =
                new IdempotencyRecord(
                    scope,
                    requestDigest,
                    actionId,
                    key,
                    rows.getTimestamp("created_at").toInstant(),
                    rows.getTimestamp("resend_deadline").toInstant(),
                    rows.getTimestamp("expires_at").toInstant());
            c.commit();
            return Optional.of(record);
          }
        }
      } catch (SQLException e) {
        c.rollback();
        if (UNIQUE_VIOLATION.equals(e.getSQLState())) {
          return Optional.empty(); // retried by the caller
        }
        throw e;
      }
    }
  }

  private static int bindScope(PreparedStatement statement, IdempotencyScope scope, int from)
      throws SQLException {
    int i = from;
    statement.setString(i++, scope.tenant().value());
    statement.setString(i++, scope.principal().value());
    statement.setString(i++, scope.workload().value());
    statement.setString(i++, scope.operation().wire());
    statement.setString(i++, scope.key().value());
    return i;
  }

  private static IdempotencyRecord record(IdempotencyScope scope, ResultSet rows)
      throws SQLException {
    return new IdempotencyRecord(
        scope,
        new Digest(rows.getString("request_digest")),
        new ActionId(rows.getString("action_id")),
        new DownstreamKey(rows.getString("downstream_key")),
        instant(rows.getTimestamp("created_at")),
        instant(rows.getTimestamp("resend_deadline")),
        instant(rows.getTimestamp("expires_at")));
  }

  private static java.time.Instant instant(Timestamp timestamp) {
    return timestamp.toInstant();
  }
}
