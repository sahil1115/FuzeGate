package dev.fuzegate.control.store;

import dev.fuzegate.identity.VerifiedToken;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Types;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Optional;
import javax.sql.DataSource;

/**
 * Shared single use of control-plane tokens (D-G3-01 slice A, ADR-0024): trusted-workflow tokens
 * and broker-to-control service tokens are recorded in PostgreSQL ({@code consumed_tokens}), keyed
 * by verified issuer, audience and token id, and judged on the database clock. The database is the
 * only replay guard: there is no in-memory pre-check and no in-memory fallback.
 *
 * <p>Consumption runs in its own short transaction, after every other token check and before any
 * business work. The request may proceed only on {@link Outcome#CONSUMED}, which is returned only
 * after the commit was confirmed. A failure before the commit was sent means the token was not
 * consumed ({@link Outcome#UNAVAILABLE}). A failed or unanswered commit is {@link
 * Outcome#UNCERTAIN}: the token may or may not be spent, so the request is refused and the caller
 * must retry its operation with a fresh token.
 */
public final class TokenConsumption {

  /** Statement bound for one consumption, in seconds (the function's lock wait is 5 s). */
  static final int QUERY_TIMEOUT_SECONDS = 10;

  /** The result of one consumption attempt. */
  public enum Outcome {
    /** Recorded and committed: this is the token's only acceptance. */
    CONSUMED,
    /** Already consumed (by any replica). */
    REPLAYED,
    /** Expired on the database clock. */
    EXPIRED,
    /** Issued or valid only in the future on the database clock. */
    NOT_YET_VALID,
    /** Lifetime above the maximum. */
    LIFETIME_TOO_LONG,
    /** Not an audience this store serves. */
    WRONG_AUDIENCE,
    /** Not a token type this store serves. */
    WRONG_TYPE,
    /** Malformed identifiers or times. */
    INVALID,
    /** The store failed before a commit was sent: nothing was consumed. */
    UNAVAILABLE,
    /** The commit failed or went unanswered: whether the token is spent is unknown. */
    UNCERTAIN;

    /** Whether the request may proceed. */
    public boolean accepted() {
      return this == CONSUMED;
    }
  }

  private final DataSource dataSource;

  public TokenConsumption(DataSource dataSource) {
    this.dataSource = dataSource;
  }

  /**
   * Records single use of a token that passed every other check.
   *
   * @param token the verified token
   * @param tokenType its verified JOSE type (the verifier's profile type)
   */
  public Outcome consume(VerifiedToken token, String tokenType) {
    Connection c;
    try {
      c = dataSource.getConnection();
    } catch (SQLException e) {
      return Outcome.UNAVAILABLE;
    }
    try {
      String answer;
      try {
        c.setAutoCommit(false);
        c.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
        try (PreparedStatement s =
            c.prepareStatement(
                "select fuzegate.consume_control_token(?, ?, ?, ?, ?, ?, ?) as outcome")) {
          s.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
          s.setString(1, token.issuer());
          s.setString(2, token.audience());
          s.setString(3, tokenType);
          s.setString(4, token.tokenId());
          s.setObject(5, utc(token.issuedAt()));
          Optional<Instant> notBefore = token.notBefore();
          if (notBefore.isPresent()) {
            s.setObject(6, utc(notBefore.get()));
          } else {
            s.setNull(6, Types.TIMESTAMP_WITH_TIMEZONE);
          }
          s.setObject(7, utc(token.expiresAt()));
          try (ResultSet r = s.executeQuery()) {
            answer = r.next() ? r.getString("outcome") : null;
          }
        }
      } catch (SQLException e) {
        // No commit was sent: the server rolls the transaction back, so nothing was consumed.
        rollbackQuietly(c);
        return Outcome.UNAVAILABLE;
      }
      Outcome outcome = parse(answer);
      if (outcome != Outcome.CONSUMED) {
        // Nothing was written; end the transaction without asserting anything else.
        rollbackQuietly(c);
        return outcome;
      }
      try {
        c.commit();
      } catch (SQLException e) {
        return Outcome.UNCERTAIN;
      }
      return Outcome.CONSUMED;
    } finally {
      try {
        c.close();
      } catch (SQLException ignored) {
        // The outcome is already decided; a failing close changes nothing about it.
      }
    }
  }

  /**
   * Deletes at most {@code limit} safely expired consumption records (see migration V22); never an
   * unexpired one.
   */
  public int purge(int limit) {
    try (Connection c = dataSource.getConnection();
        PreparedStatement s = c.prepareStatement("select fuzegate.purge_control_tokens(?) as n")) {
      s.setQueryTimeout(QUERY_TIMEOUT_SECONDS);
      s.setInt(1, limit);
      try (ResultSet r = s.executeQuery()) {
        return r.next() ? r.getInt("n") : 0;
      }
    } catch (SQLException e) {
      throw new Transactions.StoreException(e);
    }
  }

  private static Outcome parse(String answer) {
    if (answer == null) {
      return Outcome.UNAVAILABLE;
    }
    try {
      Outcome outcome = Outcome.valueOf(answer);
      return outcome == Outcome.UNAVAILABLE || outcome == Outcome.UNCERTAIN
          ? Outcome.INVALID
          : outcome;
    } catch (IllegalArgumentException e) {
      return Outcome.INVALID;
    }
  }

  private static OffsetDateTime utc(Instant instant) {
    return instant.atOffset(ZoneOffset.UTC);
  }

  private static void rollbackQuietly(Connection c) {
    try {
      c.rollback();
    } catch (SQLException ignored) {
      // The connection is discarded; an uncommitted transaction never commits.
    }
  }
}
