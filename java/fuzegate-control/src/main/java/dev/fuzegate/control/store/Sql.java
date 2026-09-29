package dev.fuzegate.control.store;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/** Small prepared-statement helpers; values are always bound, never concatenated. */
public final class Sql {

  private Sql() {}

  public static int update(Connection c, String sql, Object... args) throws SQLException {
    try (PreparedStatement s = prepare(c, sql, args)) {
      return s.executeUpdate();
    }
  }

  public static List<Map<String, Object>> rows(Connection c, String sql, Object... args)
      throws SQLException {
    try (PreparedStatement s = prepare(c, sql, args);
        ResultSet r = s.executeQuery()) {
      List<Map<String, Object>> out = new ArrayList<>();
      int columns = r.getMetaData().getColumnCount();
      while (r.next()) {
        Map<String, Object> row = new LinkedHashMap<>();
        for (int i = 1; i <= columns; i++) {
          row.put(r.getMetaData().getColumnLabel(i), r.getObject(i));
        }
        out.add(row);
      }
      return out;
    }
  }

  public static Optional<Map<String, Object>> row(Connection c, String sql, Object... args)
      throws SQLException {
    List<Map<String, Object>> rows = rows(c, sql, args);
    if (rows.size() > 1) {
      throw new IllegalStateException("expected at most one row");
    }
    return rows.stream().findFirst();
  }

  public static long count(Connection c, String sql, Object... args) throws SQLException {
    return ((Number) row(c, sql, args).orElseThrow().values().iterator().next()).longValue();
  }

  public static boolean bool(Connection c, String sql, Object... args) throws SQLException {
    return Boolean.TRUE.equals(row(c, sql, args).orElseThrow().values().iterator().next());
  }

  /** The database clock (transaction start), truncated to milliseconds. */
  public static Instant now(Connection c) throws SQLException {
    Object value =
        row(c, "select date_trunc('milliseconds', now()) as now").orElseThrow().get("now");
    return ((Timestamp) value).toInstant();
  }

  public static Instant instant(Object value) {
    return ((Timestamp) value).toInstant();
  }

  private static PreparedStatement prepare(Connection c, String sql, Object... args)
      throws SQLException {
    PreparedStatement s = c.prepareStatement(sql);
    try {
      for (int i = 0; i < args.length; i++) {
        Object value = args[i];
        if (value instanceof Instant instant) {
          s.setTimestamp(i + 1, Timestamp.from(instant));
        } else {
          s.setObject(i + 1, value);
        }
      }
      return s;
    } catch (SQLException | RuntimeException e) {
      s.close();
      throw e;
    }
  }
}
