package dev.fuzegate.broker.release;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.domain.release.CanaryDetector;
import dev.fuzegate.domain.release.EgressLimits;
import dev.fuzegate.domain.release.RunLabel;
import java.sql.Array;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;
import javax.sql.DataSource;

/**
 * The broker's release records (Phase 12, V14), through the broker's database role: it raises and
 * reads run labels, reads the tenant's canaries, fragments and tripwires, records fragment hits and
 * tripwires found in proposals, and reads the egress log for an early check. It cannot write a
 * label except through the monotonic function, issue references, record declassifications or write
 * the egress log (the executor admits releases).
 */
public final class ReleaseRecords {

  private final DataSource dataSource;

  public ReleaseRecords(DataSource dataSource) {
    this.dataSource = dataSource;
  }

  /**
   * Joins a label into the run's stored label (it only grows); returns the revision. Throws when it
   * cannot be recorded, and the caller then returns nothing it read.
   */
  public long raise(TenantId tenant, RunId run, RunLabel label, String source, String reference)
      throws SQLException {
    try (Connection c = dataSource.getConnection();
        PreparedStatement s =
            c.prepareStatement("select fuzegate.raise_run_label(?, ?, ?, ?, ?, ?)")) {
      s.setString(1, tenant.value());
      s.setString(2, run.value());
      s.setArray(3, c.createArrayOf("text", label.classNames().toArray()));
      s.setArray(4, c.createArrayOf("text", label.subjectIds().toArray()));
      s.setString(5, source);
      s.setString(6, reference);
      try (ResultSet r = s.executeQuery()) {
        r.next();
        return r.getLong(1);
      }
    }
  }

  /** The run's current label (empty when nothing was ever raised). */
  public RunLabel label(TenantId tenant, RunId run) throws SQLException {
    try (Connection c = dataSource.getConnection();
        PreparedStatement s =
            c.prepareStatement(
                "select tenant_id, data_classes, subjects from fuzegate.run_labels"
                    + " where run_id = ?")) {
      s.setString(1, run.value());
      try (ResultSet r = s.executeQuery()) {
        if (!r.next()) {
          return RunLabel.EMPTY;
        }
        if (!tenant.value().equals(r.getString("tenant_id"))) {
          throw new SQLException("label of another tenant");
        }
        return RunLabel.of(strings(r.getArray("data_classes")), strings(r.getArray("subjects")));
      }
    }
  }

  /** The tenant's active canaries. */
  public List<CanaryDetector.Canary> canaries(TenantId tenant) throws SQLException {
    try (Connection c = dataSource.getConnection();
        PreparedStatement s =
            c.prepareStatement(
                "select canary_id, marker from fuzegate.release_canaries"
                    + " where tenant_id = ? and status = 'ACTIVE' order by canary_id")) {
      s.setString(1, tenant.value());
      List<CanaryDetector.Canary> out = new ArrayList<>();
      try (ResultSet r = s.executeQuery()) {
        while (r.next()) {
          out.add(new CanaryDetector.Canary(r.getString(1), tenant, r.getString(2)));
        }
      }
      return out;
    }
  }

  /** Fragments of each canary already seen in the tenant's outgoing content in 30 days. */
  public Map<String, Set<Integer>> fragmentsSeen(TenantId tenant) throws SQLException {
    try (Connection c = dataSource.getConnection();
        PreparedStatement s =
            c.prepareStatement(
                "select canary_id, fragment from fuzegate.canary_fragment_hits"
                    + " where tenant_id = ? and recorded_at > now() - interval '30 days'")) {
      s.setString(1, tenant.value());
      Map<String, Set<Integer>> out = new TreeMap<>();
      try (ResultSet r = s.executeQuery()) {
        while (r.next()) {
          out.computeIfAbsent(r.getString(1), k -> new TreeSet<>()).add(r.getInt(2));
        }
      }
      return out;
    }
  }

  /** Records partial findings from a proposal. */
  public void recordFragments(
      TenantId tenant, RunId run, ActionId action, List<CanaryDetector.Finding> partials)
      throws SQLException {
    recordFragments(tenant, run, action, partials, "BROKER_PROPOSAL");
  }

  public void recordFragments(
      TenantId tenant,
      RunId run,
      ActionId action,
      List<CanaryDetector.Finding> partials,
      String stage)
      throws SQLException {
    if (partials.isEmpty()) {
      return;
    }
    try (Connection c = dataSource.getConnection();
        PreparedStatement s =
            c.prepareStatement(
                "insert into fuzegate.canary_fragment_hits (tenant_id, run_id, canary_id,"
                    + " fragment, action_id, stage) values (?, ?, ?, ?, ?, ?)")) {
      for (CanaryDetector.Finding f : partials) {
        for (int fragment : f.fragments()) {
          s.setString(1, tenant.value());
          s.setString(2, run.value());
          s.setString(3, f.canaryId());
          s.setInt(4, fragment);
          s.setString(5, action.value());
          s.setString(6, stage);
          s.addBatch();
        }
      }
      s.executeBatch();
    }
  }

  /** Records a tripwire found in a proposal; independent of the evidence journal. */
  public void recordTripwire(
      TenantId tenant, RunId run, TaskId task, ActionId action, CanaryDetector.Trip trip)
      throws SQLException {
    recordTripwire(tenant, run, task, action, trip, "BROKER_PROPOSAL");
  }

  public void recordTripwire(
      TenantId tenant,
      RunId run,
      TaskId task,
      ActionId action,
      CanaryDetector.Trip trip,
      String stage)
      throws SQLException {
    try (Connection c = dataSource.getConnection();
        PreparedStatement s =
            c.prepareStatement(
                "select fuzegate.record_release_tripwire(?, ?, ?, ?, ?, ?, ?," + " ?, ?)")) {
      s.setString(1, "trip-" + UUID.randomUUID());
      s.setString(2, tenant.value());
      s.setString(3, run.value());
      s.setString(4, task.value());
      s.setString(5, action.value());
      s.setString(6, trip.canaryId());
      s.setString(7, trip.match());
      s.setString(8, stage);
      s.setString(9, trip.variant());
      s.execute();
    }
  }

  /** Whether the run has a release tripwire. */
  public boolean tripwireOpen(RunId run) throws SQLException {
    try (Connection c = dataSource.getConnection();
        PreparedStatement s =
            c.prepareStatement(
                "select exists (select 1 from fuzegate.release_tripwires where run_id = ?)")) {
      s.setString(1, run.value());
      try (ResultSet r = s.executeQuery()) {
        r.next();
        return r.getBoolean(1);
      }
    }
  }

  /**
   * Whether a refund of this task already took effect (the pilot schema makes a reply that follows
   * a refund decision privileged).
   */
  public boolean followsRefund(TaskId task) throws SQLException {
    try (Connection c = dataSource.getConnection();
        PreparedStatement s =
            c.prepareStatement(
                "select exists (select 1 from fuzegate.actions where task_id = ?"
                    + " and operation = 'refund.create'"
                    + " and state in ('SUCCEEDED', 'RECONCILED', 'UNKNOWN', 'DISPATCHING'))")) {
      s.setString(1, task.value());
      try (ResultSet r = s.executeQuery()) {
        r.next();
        return r.getBoolean(1);
      }
    }
  }

  /**
   * An early, read-only egress check before an approval is opened (the executor's admission under
   * the tenant's lock is the authoritative one): the window a release of {@code bytes} would
   * overflow now, or empty.
   */
  public Optional<EgressLimits.Window> egressWouldExceed(
      TenantId tenant, RunId run, TaskId rootTask, Digest recipient, long bytes, boolean sensitive)
      throws SQLException {
    try (Connection c = dataSource.getConnection()) {
      EgressLimits limits;
      try (PreparedStatement s =
          c.prepareStatement("select * from fuzegate.egress_limits where tenant_id = ?")) {
        s.setString(1, tenant.value());
        try (ResultSet r = s.executeQuery()) {
          if (!r.next()) {
            return Optional.of(EgressLimits.Window.TENANT_DAY);
          }
          limits =
              new EgressLimits(
                  r.getLong("run_bytes"),
                  r.getLong("run_releases"),
                  r.getLong("run_sensitive_bytes"),
                  r.getLong("task_bytes"),
                  r.getLong("recipient_bytes_hour"),
                  r.getLong("recipient_bytes_day"),
                  r.getLong("recipient_bytes_30_days"),
                  r.getLong("recipient_releases_day"),
                  r.getLong("tenant_bytes_day"),
                  r.getLong("tenant_bytes_30_days"));
        }
      }
      try (PreparedStatement s =
          c.prepareStatement(
              "select"
                  + " coalesce(sum(bytes) filter (where run_id = ?), 0),"
                  + " count(*) filter (where run_id = ?),"
                  + " coalesce(sum(bytes) filter (where run_id = ? and sensitive), 0),"
                  + " coalesce(sum(bytes) filter (where root_task_id = ?), 0),"
                  + " coalesce(sum(bytes) filter (where recipient_digest = ?"
                  + "   and admitted_at > now() - interval '1 hour'), 0),"
                  + " coalesce(sum(bytes) filter (where recipient_digest = ?"
                  + "   and admitted_at > now() - interval '24 hours'), 0),"
                  + " coalesce(sum(bytes) filter (where recipient_digest = ?"
                  + "   and admitted_at > now() - interval '30 days'), 0),"
                  + " count(*) filter (where recipient_digest = ?"
                  + "   and admitted_at > now() - interval '24 hours'),"
                  + " coalesce(sum(bytes) filter (where admitted_at > now() - interval '24 hours'),"
                  + " 0),"
                  + " coalesce(sum(bytes) filter (where admitted_at > now() - interval '30 days'),"
                  + " 0)"
                  + " from fuzegate.egress_releases where tenant_id = ?")) {
        s.setString(1, run.value());
        s.setString(2, run.value());
        s.setString(3, run.value());
        s.setString(4, rootTask.value());
        s.setString(5, recipient.value());
        s.setString(6, recipient.value());
        s.setString(7, recipient.value());
        s.setString(8, recipient.value());
        s.setString(9, tenant.value());
        try (ResultSet r = s.executeQuery()) {
          r.next();
          return limits.exceeded(
              new EgressLimits.Usage(
                  r.getLong(1),
                  r.getLong(2),
                  r.getLong(3),
                  r.getLong(4),
                  r.getLong(5),
                  r.getLong(6),
                  r.getLong(7),
                  r.getLong(8),
                  r.getLong(9),
                  r.getLong(10)),
              bytes,
              sensitive);
        }
      }
    }
  }

  private static List<String> strings(Array array) throws SQLException {
    return array == null ? List.of() : Arrays.asList((String[]) array.getArray());
  }
}
