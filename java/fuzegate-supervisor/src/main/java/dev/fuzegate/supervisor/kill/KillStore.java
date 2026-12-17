package dev.fuzegate.supervisor.kill;

import java.sql.Array;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import javax.sql.DataSource;

/**
 * The supervisor's database path (V13), through its own role and its own connection pool, which may
 * use the connection slots PostgreSQL reserves for it. Kill state is changed only through the
 * owner-run kill functions, which carry their own lock and statement timeouts; none of them appends
 * to the task evidence journal (Checkpoint C2 observation R2).
 */
public final class KillStore {

  /** What a kill function reported. */
  public record Engaged(String outcome, Long generation, Instant engagedAt) {}

  /** A recorded kill: its first engagement event. */
  public record KillRecord(
      String killId,
      String tenant,
      String scope,
      String scopeId,
      Long generation,
      String kind,
      String actor,
      String reason,
      Instant recordedAt) {}

  /** A containment event (without its hash chain fields). */
  public record Event(
      long seq,
      String kind,
      String actor,
      String actorType,
      String reason,
      String detail,
      Instant recordedAt) {}

  /** A registered operator. */
  public record Operator(
      String issuer,
      String subject,
      String tenant,
      String operatorId,
      boolean mayKill,
      boolean mayRecover) {}

  /** A task whose stop was not reported yet at its current generation. */
  public record TaskStop(
      String tenant, String taskId, String state, long generation, Instant changedAt) {}

  /** Current kill state of a tenant. */
  public record KillState(String state, long generation, boolean leased) {}

  private final DataSource dataSource;

  public KillStore(DataSource dataSource) {
    this.dataSource = Objects.requireNonNull(dataSource, "dataSource");
  }

  public Engaged engageTenant(
      String killId, String tenant, String actor, String reason, Instant latchedAt)
      throws SQLException {
    return engaged(
        "select * from fuzegate.engage_tenant_kill(?, ?, ?, ?, ?)",
        killId,
        tenant,
        actor,
        reason,
        OffsetDateTime.ofInstant(latchedAt, ZoneOffset.UTC));
  }

  public Engaged engageRun(
      String killId, String tenant, String run, String actor, String reason, Instant latchedAt)
      throws SQLException {
    return engaged(
        "select * from fuzegate.engage_run_kill(?, ?, ?, ?, ?, ?)",
        killId,
        tenant,
        run,
        actor,
        reason,
        OffsetDateTime.ofInstant(latchedAt, ZoneOffset.UTC));
  }

  /**
   * The commit of a kill write failed or went unanswered: the kill may or may not be recorded. It
   * is never treated as written; the kill stays latched and the (idempotent) write is repeated.
   */
  public static final class CommitUncertainException extends SQLException {
    private static final long serialVersionUID = 1L;

    CommitUncertainException(SQLException cause) {
      super("kill write commit outcome unknown", cause.getSQLState(), cause);
    }
  }

  /**
   * Runs a kill function in an explicit transaction, so a failure before the commit (nothing
   * recorded) is told apart from a failed or unanswered commit ({@link CommitUncertainException}).
   */
  private Engaged engaged(String sql, Object... args) throws SQLException {
    Connection c = dataSource.getConnection();
    try {
      c.setAutoCommit(false);
      Engaged engaged;
      try (PreparedStatement s = c.prepareStatement(sql)) {
        bind(s, args);
        try (ResultSet r = s.executeQuery()) {
          r.next();
          long generation = r.getLong(2);
          engaged =
              new Engaged(
                  r.getString(1), r.wasNull() ? null : generation, r.getTimestamp(3).toInstant());
        }
      } catch (SQLException | RuntimeException e) {
        try {
          c.rollback();
        } catch (SQLException ignored) {
          // An uncommitted transaction never commits; the original failure is what matters.
        }
        throw e;
      }
      try {
        c.commit();
      } catch (SQLException e) {
        throw new CommitUncertainException(e);
      }
      return engaged;
    } finally {
      try {
        c.close();
      } catch (SQLException ignored) {
        // The outcome is already decided; a failing close changes nothing about it.
      }
    }
  }

  /**
   * Whether a human recovered the tenant after this tenant kill was recorded: the kill's own
   * engagement event followed (later in the tenant's chain) by a recovery from that kill's
   * generation or later. Empty when the database cannot be asked.
   */
  public Optional<Boolean> recoveredAfter(String killId) {
    try (Connection c = dataSource.getConnection();
        PreparedStatement s =
            c.prepareStatement(
                "select exists (select 1 from fuzegate.containment_events k"
                    + " join fuzegate.containment_events r on r.tenant_id = k.tenant_id"
                    + " and r.kind = 'KILL_RECOVERED' and r.seq > k.seq"
                    + " and (r.detail->>'recovered_from_generation')::bigint >= k.kill_generation"
                    + " where k.kill_id = ? and k.scope = 'TENANT'"
                    + " and k.kind in ('KILL_ENGAGED', 'KILL_ALREADY_HALTED')) as recovered")) {
      s.setString(1, killId);
      try (ResultSet r = s.executeQuery()) {
        return r.next() ? Optional.of(r.getBoolean("recovered")) : Optional.empty();
      }
    } catch (SQLException | RuntimeException e) {
      return Optional.empty();
    }
  }

  /** Revokes the kill scope's unexecuted authority; the recorded result (a JSON object). */
  public String revoke(String killId, String actor) throws SQLException {
    return string("select fuzegate.revoke_contained_authority(?, ?)::text", killId, actor);
  }

  /**
   * Kills engaged at least {@code minAge} ago that have no revocation record (plan PHASE 5): the
   * supervisor that wrote them stopped before it revoked the scope's unexecuted authority. A kill
   * that was already recovered is never listed: revoking after recovery would cancel new work.
   */
  public List<String> unrevokedKills(Duration minAge, int limit) throws SQLException {
    try (Connection c = dataSource.getConnection();
        PreparedStatement s =
            c.prepareStatement(
                "select k.kill_id from fuzegate.containment_events k"
                    + " where k.kind in ('KILL_ENGAGED', 'RUN_KILLED')"
                    + " and k.recorded_at <= now() - make_interval(secs => ?)"
                    + " and not exists (select 1 from fuzegate.containment_events r"
                    + " where r.kill_id = k.kill_id"
                    + " and r.kind in ('AUTHORITY_REVOKED', 'KILL_RECOVERED'))"
                    + " order by k.recorded_at, k.kill_id limit ?")) {
      s.setDouble(1, (double) minAge.toSeconds());
      s.setInt(2, limit);
      try (ResultSet r = s.executeQuery()) {
        List<String> out = new ArrayList<>();
        while (r.next()) {
          out.add(r.getString(1));
        }
        return out;
      }
    }
  }

  /** Records a containment result event; returns its id. */
  public String record(
      String tenant,
      String killId,
      String kind,
      String scope,
      String scopeId,
      String actor,
      String actorType,
      String reason,
      String detailJson)
      throws SQLException {
    return string(
        "select fuzegate.record_containment_event(?, ?, ?, ?, ?, ?, ?, ?, ?::jsonb)",
        tenant,
        killId,
        kind,
        scope,
        scopeId,
        actor,
        actorType,
        reason,
        detailJson);
  }

  /** Per-action facts for a report (see {@code fuzegate.containment_facts}). */
  public List<Quiescence.Fact> facts(String tenant, String run, String task, Instant cut)
      throws SQLException {
    List<Quiescence.Fact> facts = new ArrayList<>();
    try (Connection c = dataSource.getConnection();
        PreparedStatement s =
            c.prepareStatement("select * from fuzegate.containment_facts(?, ?, ?, ?)")) {
      bind(s, tenant, run, task, OffsetDateTime.ofInstant(cut, ZoneOffset.UTC));
      try (ResultSet r = s.executeQuery()) {
        while (r.next()) {
          Boolean cancellable = (Boolean) r.getObject("job_cancellable");
          Boolean revoked = (Boolean) r.getObject("grant_revoked");
          facts.add(
              new Quiescence.Fact(
                  r.getString("action_id"),
                  r.getString("task_id"),
                  r.getString("run_id"),
                  r.getString("operation"),
                  r.getString("executor_id"),
                  r.getString("state_now"),
                  r.getString("state_at_cut"),
                  instant(r.getTimestamp("fenced_at")),
                  r.getString("outcome"),
                  r.getString("outcome_source"),
                  instant(r.getTimestamp("recorded_at")),
                  r.getString("job_status"),
                  cancellable,
                  r.getString("reservation_state"),
                  revoked,
                  r.getString("outbox_status")));
        }
      }
    }
    return facts;
  }

  /** Human recovery (see {@code fuzegate.recover_tenant_kill}). */
  public Engaged recover(
      String recoveryId,
      String tenant,
      long expectedGeneration,
      String issuer,
      String subject,
      String reason)
      throws SQLException {
    try (Connection c = dataSource.getConnection();
        PreparedStatement s =
            c.prepareStatement("select * from fuzegate.recover_tenant_kill(?, ?, ?, ?, ?, ?)")) {
      bind(s, recoveryId, tenant, expectedGeneration, issuer, subject, reason);
      try (ResultSet r = s.executeQuery()) {
        r.next();
        long generation = r.getLong(2);
        return new Engaged(r.getString(1), r.wasNull() ? null : generation, Instant.now());
      }
    }
  }

  /** Renews every LIVE tenant's lease except the excluded ones; how many. */
  public int renewLeases(String holder, int ttlSeconds, Set<String> excluded) throws SQLException {
    try (Connection c = dataSource.getConnection();
        PreparedStatement s = c.prepareStatement("select fuzegate.renew_kill_leases(?, ?, ?)")) {
      Array array = c.createArrayOf("text", excluded.toArray());
      s.setString(1, holder);
      s.setInt(2, ttlSeconds);
      s.setArray(3, array);
      try (ResultSet r = s.executeQuery()) {
        r.next();
        return r.getInt(1);
      }
    }
  }

  /** Mirrors containment events into the evidence journal; how many (fails while it refuses). */
  public int mirror(int limit) throws SQLException {
    try (Connection c = dataSource.getConnection()) {
      c.setAutoCommit(false);
      try (PreparedStatement s =
          c.prepareStatement("select fuzegate.mirror_containment_evidence(?)")) {
        s.setInt(1, limit);
        int mirrored;
        try (ResultSet r = s.executeQuery()) {
          r.next();
          mirrored = r.getInt(1);
        }
        c.commit();
        return mirrored;
      } catch (SQLException | RuntimeException e) {
        c.rollback();
        throw e;
      }
    }
  }

  /** The kill's first engagement event. */
  public Optional<KillRecord> kill(String killId) throws SQLException {
    try (Connection c = dataSource.getConnection();
        PreparedStatement s =
            c.prepareStatement(
                "select kill_id, tenant_id, scope, scope_id, kill_generation, kind, actor,"
                    + " reason_code, recorded_at from fuzegate.containment_events"
                    + " where kill_id = ? and kind in ('KILL_ENGAGED', 'KILL_ALREADY_HALTED',"
                    + " 'RUN_KILLED', 'RUN_ALREADY_STOPPED') order by seq limit 1")) {
      bind(s, killId);
      try (ResultSet r = s.executeQuery()) {
        if (!r.next()) {
          return Optional.empty();
        }
        long generation = r.getLong(5);
        return Optional.of(
            new KillRecord(
                r.getString(1),
                r.getString(2),
                r.getString(3),
                r.getString(4),
                r.wasNull() ? null : generation,
                r.getString(6),
                r.getString(7),
                r.getString(8),
                r.getTimestamp(9).toInstant()));
      }
    }
  }

  /** Every event of a kill, in order. */
  public List<Event> events(String killId) throws SQLException {
    List<Event> events = new ArrayList<>();
    try (Connection c = dataSource.getConnection();
        PreparedStatement s =
            c.prepareStatement(
                "select seq, kind, actor, actor_type, reason_code, detail::text, recorded_at"
                    + " from fuzegate.containment_events where kill_id = ? order by seq")) {
      bind(s, killId);
      try (ResultSet r = s.executeQuery()) {
        while (r.next()) {
          events.add(
              new Event(
                  r.getLong(1),
                  r.getString(2),
                  r.getString(3),
                  r.getString(4),
                  r.getString(5),
                  r.getString(6),
                  r.getTimestamp(7).toInstant()));
        }
      }
    }
    return events;
  }

  /** The registry entry, if the operator is active for this tenant. */
  public Optional<Operator> operator(String issuer, String subject, String tenant)
      throws SQLException {
    List<Operator> found =
        operators(
            "select issuer, subject, tenant_id, operator_id, may_kill, may_recover"
                + " from fuzegate.operators where status = 'ACTIVE' and issuer = ?"
                + " and subject = ? and tenant_id = ?",
            issuer,
            subject,
            tenant);
    return found.stream().findFirst();
  }

  /** Every active operator (for the last-known registry). */
  public List<Operator> activeOperators() throws SQLException {
    return operators(
        "select issuer, subject, tenant_id, operator_id, may_kill, may_recover"
            + " from fuzegate.operators where status = 'ACTIVE'");
  }

  private List<Operator> operators(String sql, Object... args) throws SQLException {
    List<Operator> operators = new ArrayList<>();
    try (Connection c = dataSource.getConnection();
        PreparedStatement s = c.prepareStatement(sql)) {
      bind(s, args);
      try (ResultSet r = s.executeQuery()) {
        while (r.next()) {
          operators.add(
              new Operator(
                  r.getString(1),
                  r.getString(2),
                  r.getString(3),
                  r.getString(4),
                  r.getBoolean(5),
                  r.getBoolean(6)));
        }
      }
    }
    return operators;
  }

  /** Tasks that stopped (paused, completed, expired, revoked) and were not reported yet. */
  public List<TaskStop> unreportedTaskStops(int limit) throws SQLException {
    List<TaskStop> stops = new ArrayList<>();
    try (Connection c = dataSource.getConnection();
        PreparedStatement s =
            c.prepareStatement("select * from fuzegate.unreported_task_stops(?)")) {
      bind(s, limit);
      try (ResultSet r = s.executeQuery()) {
        while (r.next()) {
          stops.add(
              new TaskStop(
                  r.getString(1),
                  r.getString(2),
                  r.getString(3),
                  r.getLong(4),
                  r.getTimestamp(5).toInstant()));
        }
      }
    }
    return stops;
  }

  /** A task's current lifecycle state, generation and last change. */
  public Optional<TaskStop> task(String tenant, String task) throws SQLException {
    try (Connection c = dataSource.getConnection();
        PreparedStatement s = c.prepareStatement("select * from fuzegate.task_stop_state(?, ?)")) {
      bind(s, tenant, task);
      try (ResultSet r = s.executeQuery()) {
        return r.next()
            ? Optional.of(
                new TaskStop(
                    r.getString(1),
                    r.getString(2),
                    r.getString(3),
                    r.getLong(4),
                    r.getTimestamp(5).toInstant()))
            : Optional.empty();
      }
    }
  }

  /**
   * A release tripwire not yet handled (Phase 12).
   *
   * @param tripwireId tripwire
   * @param tenant tenant
   * @param run the tripped run
   * @param match how the canary matched
   * @param stage where it was found (BROKER_PROPOSAL or EXECUTOR_RELEASE)
   */
  public record Tripwire(
      String tripwireId, String tenant, String run, String match, String stage) {}

  /** Release tripwires recorded by the broker or executor and not yet contained. */
  public List<Tripwire> pendingTripwires(int limit) throws SQLException {
    List<Tripwire> out = new ArrayList<>();
    try (Connection c = dataSource.getConnection();
        PreparedStatement s =
            c.prepareStatement(
                "select tripwire_id, tenant_id, run_id, match, stage"
                    + " from fuzegate.pending_release_tripwires(?)")) {
      bind(s, limit);
      try (ResultSet r = s.executeQuery()) {
        while (r.next()) {
          out.add(
              new Tripwire(
                  r.getString(1), r.getString(2), r.getString(3), r.getString(4), r.getString(5)));
        }
      }
    }
    return out;
  }

  /** Marks a tripwire handled by the kill that contained its run. */
  public String markTripwireHandled(String tripwireId, String killId, String outcome)
      throws SQLException {
    try (Connection c = dataSource.getConnection();
        PreparedStatement s =
            c.prepareStatement("select fuzegate.mark_release_tripwire_handled(?, ?, ?)")) {
      bind(s, tripwireId, killId, outcome);
      try (ResultSet r = s.executeQuery()) {
        r.next();
        return r.getString(1);
      }
    }
  }

  /** The runs the task was ever assigned to. */
  public List<String> boundRuns(String tenant, String task) throws SQLException {
    List<String> runs = new ArrayList<>();
    try (Connection c = dataSource.getConnection();
        PreparedStatement s =
            c.prepareStatement("select run_id from fuzegate.task_bound_runs(?, ?)")) {
      bind(s, tenant, task);
      try (ResultSet r = s.executeQuery()) {
        while (r.next()) {
          runs.add(r.getString(1));
        }
      }
    }
    return runs;
  }

  /** The tenant's kill state and whether its lease is current. */
  public Optional<KillState> killState(String tenant) throws SQLException {
    try (Connection c = dataSource.getConnection();
        PreparedStatement s =
            c.prepareStatement(
                "select k.state, k.generation, exists (select 1 from fuzegate.kill_leases l"
                    + " where l.tenant_id = k.tenant_id and l.generation = k.generation"
                    + " and l.expires_at > clock_timestamp()) from fuzegate.kill_switches k"
                    + " where k.tenant_id = ?")) {
      bind(s, tenant);
      try (ResultSet r = s.executeQuery()) {
        return r.next()
            ? Optional.of(new KillState(r.getString(1), r.getLong(2), r.getBoolean(3)))
            : Optional.empty();
      }
    }
  }

  private String string(String sql, Object... args) throws SQLException {
    try (Connection c = dataSource.getConnection();
        PreparedStatement s = c.prepareStatement(sql)) {
      bind(s, args);
      try (ResultSet r = s.executeQuery()) {
        r.next();
        return r.getString(1);
      }
    }
  }

  private static void bind(PreparedStatement s, Object... args) throws SQLException {
    for (int i = 0; i < args.length; i++) {
      s.setObject(i + 1, args[i]);
    }
  }

  private static Instant instant(Timestamp t) {
    return t == null ? null : t.toInstant();
  }
}
