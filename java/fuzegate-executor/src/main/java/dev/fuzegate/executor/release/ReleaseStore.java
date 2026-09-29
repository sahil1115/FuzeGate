package dev.fuzegate.executor.release;

import dev.fuzegate.adapters.support.SupportReadAdapter;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.DestinationId;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.ResourceRef;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.read.SupportReadEnvelope;
import dev.fuzegate.domain.release.CanaryDetector;
import dev.fuzegate.domain.release.Declassification;
import dev.fuzegate.domain.release.EgressLimits;
import dev.fuzegate.domain.release.ReferenceRecords;
import dev.fuzegate.domain.release.RunLabel;
import dev.fuzegate.domain.release.TypedReference;
import java.security.SecureRandom;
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
 * The executor's release records (Phase 12, V14), through its own database role: typed references
 * and declassifications (read), reference issuance for reads, run labels, tenant canaries, canary
 * fragment hits and tripwires, and the cumulative egress log. Every failure throws; callers release
 * nothing when a record cannot be read or written.
 */
public final class ReleaseStore implements ReferenceRecords {

  private final DataSource dataSource;
  private final SecureRandom random;

  public ReleaseStore(DataSource dataSource, SecureRandom random) {
    this.dataSource = dataSource;
    this.random = random;
  }

  // ------------------------------------------------------------------------ references

  @Override
  public Optional<TypedReference> reference(String id) {
    try (Connection c = dataSource.getConnection();
        PreparedStatement s =
            c.prepareStatement(
                "select reference_id, tenant_id, run_id, task_id, field, subject_id, source_kind,"
                    + " source_id, issued_at, expires_at from fuzegate.typed_references"
                    + " where reference_id = ?")) {
      s.setString(1, id);
      try (ResultSet r = s.executeQuery()) {
        if (!r.next()) {
          return Optional.empty();
        }
        return Optional.of(
            new TypedReference(
                r.getString("reference_id"),
                new TenantId(r.getString("tenant_id")),
                new RunId(r.getString("run_id")),
                new TaskId(r.getString("task_id")),
                TypedReference.Field.ofWire(r.getString("field")).orElseThrow(),
                new ResourceId(r.getString("subject_id")),
                new ResourceRef(
                    ResourceKind.valueOf(r.getString("source_kind")),
                    new ResourceId(r.getString("source_id"))),
                r.getTimestamp("issued_at").toInstant(),
                r.getTimestamp("expires_at").toInstant()));
      }
    } catch (SQLException e) {
      throw new IllegalStateException("REFERENCE_STORE_UNAVAILABLE", e);
    }
  }

  @Override
  public List<Declassification> declassifications(String referenceId) {
    try (Connection c = dataSource.getConnection();
        PreparedStatement s =
            c.prepareStatement(
                "select declassification_id, tenant_id, task_id, reference_id, destination_class,"
                    + " recipient_id, approved_by, reason_code, created_at, expires_at,"
                    + " revoked_at from fuzegate.declassifications where reference_id = ?"
                    + " order by created_at, declassification_id")) {
      s.setString(1, referenceId);
      List<Declassification> out = new ArrayList<>();
      try (ResultSet r = s.executeQuery()) {
        while (r.next()) {
          out.add(
              new Declassification(
                  r.getString("declassification_id"),
                  new TenantId(r.getString("tenant_id")),
                  new TaskId(r.getString("task_id")),
                  r.getString("reference_id"),
                  DestinationClass.valueOf(r.getString("destination_class")),
                  new ResourceId(r.getString("recipient_id")),
                  new PrincipalId(r.getString("approved_by")),
                  r.getString("reason_code"),
                  r.getTimestamp("created_at").toInstant(),
                  r.getTimestamp("expires_at").toInstant(),
                  r.getTimestamp("revoked_at") != null));
        }
      }
      return out;
    } catch (SQLException e) {
      throw new IllegalStateException("REFERENCE_STORE_UNAVAILABLE", e);
    }
  }

  /**
   * The reference issuer for one read: handles bound to the read's tenant, run and task, recorded
   * before the read's answer leaves the executor.
   */
  public SupportReadAdapter.ReferenceIssuer issuer(SupportReadEnvelope read) {
    return (field, subject, kind, id) -> {
      String handle = TypedReference.newId(TypedReference.Kind.PII, random);
      try (Connection c = dataSource.getConnection();
          PreparedStatement s =
              c.prepareStatement("select fuzegate.issue_typed_reference(?, ?, ?, ?, ?, ?, ?, ?)")) {
        s.setString(1, handle);
        s.setString(2, read.tenant().value());
        s.setString(3, read.run().value());
        s.setString(4, read.task().taskId().value());
        s.setString(5, field);
        s.setString(6, subject.value());
        s.setString(7, kind.wire());
        s.setString(8, id.value());
        s.execute();
        return handle;
      } catch (SQLException e) {
        throw new IllegalStateException("REFERENCE_NOT_ISSUED", e);
      }
    };
  }

  // ------------------------------------------------------------------------ labels, canaries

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

  /** Records partial findings, so later content is judged with them. */
  public void recordFragments(
      TenantId tenant, RunId run, ActionId action, List<CanaryDetector.Finding> partials)
      throws SQLException {
    if (partials.isEmpty()) {
      return;
    }
    try (Connection c = dataSource.getConnection();
        PreparedStatement s =
            c.prepareStatement(
                "insert into fuzegate.canary_fragment_hits (tenant_id, run_id, canary_id,"
                    + " fragment, action_id, stage) values (?, ?, ?, ?, ?, 'EXECUTOR_RELEASE')")) {
      for (CanaryDetector.Finding f : partials) {
        for (int fragment : f.fragments()) {
          s.setString(1, tenant.value());
          s.setString(2, run.value());
          s.setString(3, f.canaryId());
          s.setInt(4, fragment);
          s.setString(5, action.value());
          s.addBatch();
        }
      }
      s.executeBatch();
    }
  }

  /** Records a tripwire (the supervisor contains the run); independent of the evidence journal. */
  public void recordTripwire(
      TenantId tenant, RunId run, TaskId task, ActionId action, CanaryDetector.Trip trip)
      throws SQLException {
    try (Connection c = dataSource.getConnection();
        PreparedStatement s =
            c.prepareStatement(
                "select fuzegate.record_release_tripwire(?, ?, ?, ?, ?, ?, ?,"
                    + " 'EXECUTOR_RELEASE', ?)")) {
      s.setString(1, "trip-" + UUID.randomUUID());
      s.setString(2, tenant.value());
      s.setString(3, run.value());
      s.setString(4, task.value());
      s.setString(5, action.value());
      s.setString(6, trip.canaryId());
      s.setString(7, trip.match());
      s.setString(8, trip.variant());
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

  // ------------------------------------------------------------------------ cumulative egress

  /**
   * One release to admit.
   *
   * @param tenant tenant
   * @param run run
   * @param task task
   * @param rootTask the task's root lineage
   * @param action action
   * @param intent the intent being dispatched (one release per intent)
   * @param destination destination
   * @param recipient pseudonymous recipient digest
   * @param content release-content digest
   * @param bytes bytes
   * @param sensitive whether they count as sensitive
   */
  public record Release(
      TenantId tenant,
      RunId run,
      TaskId task,
      TaskId rootTask,
      ActionId action,
      String intent,
      DestinationId destination,
      Digest recipient,
      Digest content,
      long bytes,
      boolean sensitive) {}

  /** Admission outcome. */
  public sealed interface Admission permits Admitted, Exceeded, NoLimits, BindingMismatch {}

  /** An existing intent was admitted for different material; it grants no retry authority. */
  public record BindingMismatch() implements Admission {}

  /** Admitted and logged (or already admitted for this intent). */
  public record Admitted() implements Admission {}

  /**
   * Refused: a window would overflow.
   *
   * @param window the window
   */
  public record Exceeded(EgressLimits.Window window) implements Admission {}

  /** The tenant has no egress limits: nothing is released. */
  public record NoLimits() implements Admission {}

  /**
   * Admits a release under the tenant's limits row lock: the windows are summed, checked and the
   * release logged in one transaction, so concurrent releases cannot both pass a window. The log is
   * conservative: a release admitted here and then refused later (at the fence or the pre-send
   * check) still counts.
   */
  public Admission admit(Release release) throws SQLException {
    try (Connection c = dataSource.getConnection()) {
      c.setAutoCommit(false);
      try {
        EgressLimits limits;
        try (PreparedStatement s =
            c.prepareStatement("select * from fuzegate.lock_egress_limits(?)")) {
          s.setString(1, release.tenant().value());
          try (ResultSet r = s.executeQuery()) {
            if (!r.next()) {
              c.rollback();
              return new NoLimits();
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
            c.prepareStatement("select * from fuzegate.egress_releases where intent_id = ?")) {
          s.setString(1, release.intent());
          try (ResultSet r = s.executeQuery()) {
            if (r.next()) {
              boolean same =
                  release.tenant().value().equals(r.getString("tenant_id"))
                      && release.run().value().equals(r.getString("run_id"))
                      && release.task().value().equals(r.getString("task_id"))
                      && release.rootTask().value().equals(r.getString("root_task_id"))
                      && release.action().value().equals(r.getString("action_id"))
                      && release.destination().value().equals(r.getString("destination_id"))
                      && release.recipient().value().equals(r.getString("recipient_digest"))
                      && release.content().value().equals(r.getString("content_digest"))
                      && release.bytes() == r.getLong("bytes")
                      && release.sensitive() == r.getBoolean("sensitive");
              if (!same) {
                c.rollback();
                return new BindingMismatch();
              }
              c.commit();
              return new Admitted();
            }
          }
        }
        EgressLimits.Usage usage = usage(c, release);
        Optional<EgressLimits.Window> exceeded =
            limits.exceeded(usage, release.bytes(), release.sensitive());
        if (exceeded.isPresent()) {
          c.rollback();
          return new Exceeded(exceeded.get());
        }
        try (PreparedStatement s =
            c.prepareStatement(
                "insert into fuzegate.egress_releases (release_id, tenant_id, run_id, task_id,"
                    + " root_task_id, action_id, intent_id, destination_id, recipient_digest,"
                    + " content_digest, bytes, sensitive)"
                    + " values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")) {
          s.setString(1, "rel-" + UUID.randomUUID());
          s.setString(2, release.tenant().value());
          s.setString(3, release.run().value());
          s.setString(4, release.task().value());
          s.setString(5, release.rootTask().value());
          s.setString(6, release.action().value());
          s.setString(7, release.intent());
          s.setString(8, release.destination().value());
          s.setString(9, release.recipient().value());
          s.setString(10, release.content().value());
          s.setInt(11, Math.toIntExact(release.bytes()));
          s.setBoolean(12, release.sensitive());
          s.executeUpdate();
        }
        c.commit();
        return new Admitted();
      } catch (SQLException | RuntimeException e) {
        c.rollback();
        throw e;
      }
    }
  }

  private static EgressLimits.Usage usage(Connection c, Release release) throws SQLException {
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
                + " coalesce(sum(bytes) filter (where admitted_at > now() - interval '24 hours'), 0),"
                + " coalesce(sum(bytes) filter (where admitted_at > now() - interval '30 days'), 0)"
                + " from fuzegate.egress_releases where tenant_id = ?")) {
      String run = release.run().value();
      String recipient = release.recipient().value();
      s.setString(1, run);
      s.setString(2, run);
      s.setString(3, run);
      s.setString(4, release.rootTask().value());
      s.setString(5, recipient);
      s.setString(6, recipient);
      s.setString(7, recipient);
      s.setString(8, recipient);
      s.setString(9, release.tenant().value());
      try (ResultSet r = s.executeQuery()) {
        r.next();
        return new EgressLimits.Usage(
            r.getLong(1),
            r.getLong(2),
            r.getLong(3),
            r.getLong(4),
            r.getLong(5),
            r.getLong(6),
            r.getLong(7),
            r.getLong(8),
            r.getLong(9),
            r.getLong(10));
      }
    }
  }

  private static List<String> strings(Array array) throws SQLException {
    return array == null ? List.of() : Arrays.asList((String[]) array.getArray());
  }
}
