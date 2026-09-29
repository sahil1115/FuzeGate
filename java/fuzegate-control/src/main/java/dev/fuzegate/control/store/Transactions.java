package dev.fuzegate.control.store;

import java.sql.Connection;
import java.sql.SQLException;
import javax.sql.DataSource;

/**
 * Explicit JDBC transactions (READ COMMITTED) for the control service. A serialization failure or
 * deadlock (40001, 40P01) retries the whole transaction a bounded number of times; no external
 * effect ever runs inside the body. Any other failure rolls back.
 */
public final class Transactions {

  /** Transaction body. */
  @FunctionalInterface
  public interface Work<T> {
    T run(Connection connection) throws SQLException;
  }

  static final int MAX_ATTEMPTS = 3;

  private final DataSource dataSource;

  public Transactions(DataSource dataSource) {
    this.dataSource = dataSource;
  }

  public <T> T run(Work<T> work) {
    SQLException last = null;
    for (int attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
      try (Connection connection = dataSource.getConnection()) {
        connection.setAutoCommit(false);
        connection.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
        try {
          T result = work.run(connection);
          connection.commit();
          return result;
        } catch (SQLException | RuntimeException e) {
          rollbackQuietly(connection);
          throw e;
        }
      } catch (SQLException e) {
        if (!retryable(e)) {
          throw new StoreException(e);
        }
        last = e;
      }
    }
    throw new StoreException(last);
  }

  static boolean retryable(SQLException e) {
    return "40001".equals(e.getSQLState()) || "40P01".equals(e.getSQLState());
  }

  private static void rollbackQuietly(Connection connection) {
    try {
      connection.rollback();
    } catch (SQLException ignored) {
      // The connection is discarded; the original failure is what matters.
    }
  }

  /** The database is unavailable or refused a statement; the request fails closed. */
  public static final class StoreException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    StoreException(SQLException cause) {
      super("control store unavailable (SQLState " + cause.getSQLState() + ")", cause);
    }

    public String sqlState() {
      return ((SQLException) getCause()).getSQLState();
    }
  }
}
