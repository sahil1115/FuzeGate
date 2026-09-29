package dev.fuzegate.e2e;

import java.io.PrintWriter;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.logging.Logger;
import javax.sql.DataSource;

/**
 * TEST-ONLY fault injection for Checkpoint B2: a {@link DataSource} that wraps a real PostgreSQL
 * data source and, by a fixed schedule, fails, disconnects or pauses a connection at a named point.
 * It lives only in the e2e test sources; no production class knows about it, and nothing in a
 * service build can enable it.
 *
 * <p>Points are a SQL fragment (matched case-insensitively against a prepared statement's text when
 * it executes), {@link #COMMIT} (any commit), or {@link #commitOf(String)} (the commit of a
 * transaction that ran a statement containing the fragment; Phase 9). Each rule fires on the n-th
 * time its point is reached (1-based) for {@code times} consecutive occurrences, which makes every
 * schedule reproducible. Everything that happens is appended to {@link #events()}.
 */
final class FaultingDataSource implements DataSource {

  static final String COMMIT = "<commit>";

  static final String COMMIT_OF = "<commit-of>";

  /** The commit of a transaction that ran a statement containing {@code fragment}. */
  static String commitOf(String fragment) {
    return COMMIT_OF + fragment;
  }

  private static boolean matches(Rule rule, String lower) {
    boolean commit = lower.startsWith(COMMIT);
    if (rule.point.startsWith(COMMIT_OF)) {
      return commit && lower.contains(rule.point.substring(COMMIT_OF.length()));
    }
    if (rule.point.equals(COMMIT)) {
      return commit;
    }
    return !commit && lower.contains(rule.point);
  }

  /** What a rule does when it fires. */
  enum Action {
    /** Throw an SQLException with the rule's SQLState before the statement runs. */
    THROW,
    /** Terminate this connection's server backend (a real disconnect), then run the statement. */
    DISCONNECT,
    /** Let the point run (the commit completes), then throw as if the reply was lost. */
    LOSE_REPLY,
    /** Block until {@link Rule#release()} (a barrier for deterministic interleavings). */
    PAUSE,
    /**
     * Let the point run (the commit completes, or the statement ran), then block until {@link
     * Rule#release()}.
     */
    PAUSE_AFTER
  }

  /** One scheduled fault. */
  static final class Rule {
    final String point;
    final Action action;
    final int firstOccurrence;
    final int times;
    final String sqlState;
    final AtomicInteger seen = new AtomicInteger();
    final java.util.concurrent.CountDownLatch reached = new java.util.concurrent.CountDownLatch(1);
    final java.util.concurrent.CountDownLatch released = new java.util.concurrent.CountDownLatch(1);

    Rule(String point, Action action, int firstOccurrence, int times, String sqlState) {
      this.point = point.toLowerCase(Locale.ROOT);
      this.action = action;
      this.firstOccurrence = firstOccurrence;
      this.times = times;
      this.sqlState = sqlState;
    }

    boolean fires(int occurrence) {
      return occurrence >= firstOccurrence && occurrence < firstOccurrence + times;
    }

    /** Waits until a PAUSE rule has been reached. */
    boolean awaitReached(long seconds) throws InterruptedException {
      return reached.await(seconds, java.util.concurrent.TimeUnit.SECONDS);
    }

    void release() {
      released.countDown();
    }

    @Override
    public String toString() {
      return action
          + " at "
          + point
          + " #"
          + firstOccurrence
          + "x"
          + times
          + (sqlState == null ? "" : " " + sqlState);
    }
  }

  private final DataSource delegate;
  private final String name;
  private final List<Rule> rules = new CopyOnWriteArrayList<>();
  private final List<String> events = new CopyOnWriteArrayList<>();

  FaultingDataSource(String name, DataSource delegate) {
    this.name = name;
    this.delegate = delegate;
  }

  Rule schedule(String point, Action action, int firstOccurrence, int times, String sqlState) {
    Rule rule = new Rule(point, action, firstOccurrence, times, sqlState);
    rules.add(rule);
    return rule;
  }

  List<String> events() {
    return List.copyOf(events);
  }

  List<Rule> rules() {
    return List.copyOf(rules);
  }

  private void reach(Connection real, String text) throws SQLException {
    String lower = text.toLowerCase(Locale.ROOT);
    for (Rule rule : rules) {
      if (rule.action == Action.LOSE_REPLY
          || rule.action == Action.PAUSE_AFTER
          || !matches(rule, lower)) {
        continue; // counted after their point runs
      }
      int occurrence = rule.seen.incrementAndGet();
      if (!rule.fires(occurrence)) {
        continue;
      }
      events.add(name + ": " + rule + " fired (occurrence " + occurrence + ")");
      switch (rule.action) {
        case THROW -> throw new SQLException("injected fault at " + rule.point, rule.sqlState);
        case DISCONNECT -> {
          try (Statement s = real.createStatement()) {
            s.execute("select pg_terminate_backend(pg_backend_pid())");
          } catch (SQLException expected) {
            events.add(name + ": backend terminated (" + expected.getSQLState() + ")");
          }
        }
        case PAUSE -> {
          rule.reached.countDown();
          try {
            if (!rule.released.await(120, java.util.concurrent.TimeUnit.SECONDS)) {
              throw new SQLException("pause never released", "57014");
            }
          } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new SQLException("interrupted", "57014");
          }
        }
        case LOSE_REPLY, PAUSE_AFTER -> {
          // handled after the point runs
        }
      }
    }
  }

  private void afterPoint(String text) throws SQLException {
    String lower = text.toLowerCase(Locale.ROOT);
    for (Rule rule : rules) {
      boolean after = rule.action == Action.LOSE_REPLY || rule.action == Action.PAUSE_AFTER;
      if (!after || !matches(rule, lower)) {
        continue;
      }
      int occurrence = rule.seen.incrementAndGet();
      if (!rule.fires(occurrence)) {
        continue;
      }
      events.add(name + ": " + rule + " fired (occurrence " + occurrence + ")");
      if (rule.action == Action.LOSE_REPLY) {
        throw new SQLException("injected: reply lost after " + rule.point, "08006");
      }
      rule.reached.countDown();
      try {
        if (!rule.released.await(120, java.util.concurrent.TimeUnit.SECONDS)) {
          throw new SQLException("pause never released", "57014");
        }
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        throw new SQLException("interrupted", "57014");
      }
    }
  }

  @Override
  public Connection getConnection() throws SQLException {
    return wrap(delegate.getConnection());
  }

  @Override
  public Connection getConnection(String user, String password) throws SQLException {
    return wrap(delegate.getConnection(user, password));
  }

  private Connection wrap(Connection real) {
    // The statements of the current transaction, for commitOf points.
    StringBuilder transaction = new StringBuilder();
    InvocationHandler handler =
        (proxy, method, args) -> {
          String m = method.getName();
          if (m.equals("commit")) {
            String point = COMMIT + " " + transaction;
            transaction.setLength(0);
            reach(real, point);
            invoke(real, method, args);
            afterPoint(point);
            return null;
          }
          if (m.equals("rollback") || m.equals("setAutoCommit")) {
            transaction.setLength(0);
          }
          if (m.equals("prepareStatement") && args != null && args[0] instanceof String sql) {
            PreparedStatement statement = (PreparedStatement) invoke(real, method, args);
            return wrapStatement(real, statement, sql, transaction);
          }
          return invoke(real, method, args);
        };
    return (Connection)
        Proxy.newProxyInstance(
            Connection.class.getClassLoader(), new Class<?>[] {Connection.class}, handler);
  }

  private PreparedStatement wrapStatement(
      Connection real, PreparedStatement statement, String sql, StringBuilder transaction) {
    InvocationHandler handler =
        (proxy, method, args) -> {
          String m = method.getName();
          if (m.equals("execute") || m.equals("executeQuery") || m.equals("executeUpdate")) {
            transaction.append(sql.toLowerCase(Locale.ROOT)).append(';');
            reach(real, sql);
            try {
              Object result = invoke(statement, method, args);
              // Phase 11: after-point rules on a statement fragment fire once it has run.
              afterPoint(sql);
              return result;
            } catch (SQLException e) {
              // Every database error is evidence (which statement, which SQLState).
              String first =
                  e.getMessage() == null ? "" : e.getMessage().lines().findFirst().orElse("");
              events.add(
                  name
                      + ": "
                      + e.getSQLState()
                      + " on "
                      + sql.substring(0, Math.min(60, sql.length()))
                      + " | "
                      + first);
              throw e;
            }
          }
          return invoke(statement, method, args);
        };
    return (PreparedStatement)
        Proxy.newProxyInstance(
            PreparedStatement.class.getClassLoader(),
            new Class<?>[] {PreparedStatement.class},
            handler);
  }

  private static Object invoke(Object target, Method method, Object[] args) throws Throwable {
    try {
      return method.invoke(target, args);
    } catch (InvocationTargetException e) {
      throw e.getCause();
    }
  }

  @Override
  public PrintWriter getLogWriter() throws SQLException {
    return delegate.getLogWriter();
  }

  @Override
  public void setLogWriter(PrintWriter out) throws SQLException {
    delegate.setLogWriter(out);
  }

  @Override
  public void setLoginTimeout(int seconds) throws SQLException {
    delegate.setLoginTimeout(seconds);
  }

  @Override
  public int getLoginTimeout() throws SQLException {
    return delegate.getLoginTimeout();
  }

  @Override
  public Logger getParentLogger() {
    return Logger.getLogger(FaultingDataSource.class.getName());
  }

  @Override
  public <T> T unwrap(Class<T> type) throws SQLException {
    throw new SQLException("not a wrapper");
  }

  @Override
  public boolean isWrapperFor(Class<?> type) {
    return false;
  }

  /** A readable fault schedule, for the evidence file. */
  List<String> schedule() {
    List<String> out = new ArrayList<>();
    rules.forEach(r -> out.add(name + ": " + r));
    return out;
  }
}
