package dev.fuzegate.supervisor.kill;

import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.supervisor.actuator.WorkloadActuator;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The supervisor's containment sequence (Phase 11, ADR-0016; architecture section 8):
 *
 * <ol>
 *   <li><b>Latch</b> the kill locally (durably when configured): from now on this supervisor renews
 *       no lease for the tenant until the kill is written, so dispatch fails closed even if the
 *       database never records it.
 *   <li><b>Write</b> the kill generation (tenant) or revoke the run: the linearization point. This
 *       uses the supervisor's own pool and reserved connections, and appends no task evidence, so
 *       an unwritable or stalled evidence journal cannot block it (C2 R2). If it fails, the kill
 *       stays latched and is written by the next lease tick that reaches the database.
 *   <li><b>Cut egress and stop the workload</b> from outside, through the platform actuator, which
 *       never uses the database.
 *   <li><b>Revoke</b> outstanding unexecuted authority (approvals, grants), retried until written.
 *   <li><b>Cancel recorded provider jobs</b> by id, through the executor.
 *   <li><b>Rotate</b> the provider credential when the operator asked for it.
 *   <li><b>Verify quiescence</b> from the platform's read-back and the provider's own answers, and
 *       record the report.
 * </ol>
 *
 * Every step's result is kept, including partial failures; nothing is reported as done because a
 * call returned. Steps 3 to 7 run on the supervisor's own worker threads, never in the request
 * thread or any broker pool.
 */
public final class KillCoordinator {

  private static final Logger LOG = LoggerFactory.getLogger(KillCoordinator.class);
  private static final String SUPERVISOR = "fuzegate-supervisor";
  private static final int REVOCATION_ATTEMPTS = 60;

  /**
   * An operator's kill request.
   *
   * @param tenant tenant
   * @param run run, for a run-scoped kill
   * @param reason stable reason code
   * @param rotateCredentials whether to rotate the provider key through the executor
   */
  public record KillRequest(
      String tenant, Optional<String> run, String reason, boolean rotateCredentials) {}

  /**
   * What the engagement achieved at once.
   *
   * @param killId the kill's id
   * @param outcome the kill function's outcome, or LATCHED_ONLY when the database was not reached
   * @param generation the tenant kill generation after the kill, when written
   * @param database WRITTEN or PENDING
   * @param latchedAt when it was latched (supervisor clock)
   * @param engagedAt when it was written (database clock), if it was
   */
  public record Engagement(
      String killId,
      String outcome,
      Optional<Long> generation,
      String database,
      Instant latchedAt,
      Optional<Instant> engagedAt) {}

  /** Mutable progress of one kill in this process. */
  static final class Progress {
    final String killId;
    final KillRequest request;
    final String actor;
    final Instant latchedAt;
    volatile String outcome = "LATCHED_ONLY";
    volatile Long generation;
    volatile Instant engagedAt;
    volatile String database = "PENDING";
    final Map<String, String> steps = new ConcurrentHashMap<>();
    final Map<String, Quiescence.JobCancellation> cancellations = new ConcurrentHashMap<>();
    volatile String revocation;
    final java.util.concurrent.atomic.AtomicBoolean started =
        new java.util.concurrent.atomic.AtomicBoolean();

    Progress(String killId, KillRequest request, String actor, Instant latchedAt) {
      this.killId = killId;
      this.request = request;
      this.actor = actor;
      this.latchedAt = latchedAt;
    }

    WorkloadActuator.Scope scope() {
      return new WorkloadActuator.Scope(request.tenant(), request.run());
    }
  }

  private final KillStore store;
  private final KillLatch latch;
  private final WorkloadActuator actuator;
  private final ExecutorContainment executor;
  private final ExecutorService workers;
  private final Clock clock;
  private final Duration retryDelay;
  private final Map<String, Progress> progress = new ConcurrentHashMap<>();

  public KillCoordinator(
      KillStore store,
      KillLatch latch,
      WorkloadActuator actuator,
      ExecutorContainment executor,
      ExecutorService workers,
      Clock clock,
      Duration retryDelay) {
    this.store = store;
    this.latch = latch;
    this.actuator = actuator;
    this.executor = executor;
    this.workers = workers;
    this.clock = clock;
    this.retryDelay = retryDelay;
  }

  /** Steps 1 and 2 now; the rest on the supervisor's workers. */
  public Engagement engage(String actor, KillRequest request) {
    String killId = "kill-" + UUID.randomUUID();
    Instant latchedAt = clock.instant();
    latch.latch(
        new KillLatch.Latch(
            killId, request.tenant(), request.run(), request.reason(), actor, latchedAt, false));
    Progress p = new Progress(killId, request, actor, latchedAt);
    progress.put(killId, p);
    write(p);
    if ("NO_SUCH_RUN".equals(p.outcome)) {
      latch.written(killId);
      return engagement(p);
    }
    start(p);
    return engagement(p);
  }

  private static Engagement engagement(Progress p) {
    return new Engagement(
        p.killId,
        p.outcome,
        Optional.ofNullable(p.generation),
        p.database,
        p.latchedAt,
        Optional.ofNullable(p.engagedAt));
  }

  /** Writes a latched kill; true once written (idempotent by kill id). */
  boolean write(Progress p) {
    if ("WRITTEN".equals(p.database)) {
      return true;
    }
    try {
      KillStore.Engaged e =
          p.request.run().isPresent()
              ? store.engageRun(
                  p.killId,
                  p.request.tenant(),
                  p.request.run().get(),
                  p.actor,
                  p.request.reason(),
                  p.latchedAt)
              : store.engageTenant(
                  p.killId, p.request.tenant(), p.actor, p.request.reason(), p.latchedAt);
      p.outcome = e.outcome();
      p.generation = e.generation();
      p.engagedAt = e.engagedAt();
      p.database = "WRITTEN";
      latch.written(p.killId);
      return true;
    } catch (SQLException | RuntimeException e) {
      p.database = "PENDING";
      p.steps.put("database", "UNAVAILABLE_" + sqlState(e));
      LOG.warn("kill {} latched but not written: {}", p.killId, sqlState(e));
      return false;
    }
  }

  /** Writes every pending latch of this process (the lease keeper calls it each tick). */
  public void flushPending() {
    for (KillLatch.Latch l : latch.pending()) {
      Progress p =
          progress.computeIfAbsent(
              l.killId(),
              id ->
                  new Progress(
                      id,
                      new KillRequest(l.tenant(), l.run(), l.reason(), false),
                      l.actor(),
                      l.latchedAt()));
      if (write(p)) {
        start(p);
      }
    }
  }

  /** Runs the containment sequence of a kill once, on the supervisor's workers. */
  private void start(Progress p) {
    if (p.started.compareAndSet(false, true)) {
      workers.execute(() -> contain(p));
    }
  }

  private void contain(Progress p) {
    try {
      WorkloadActuator.Scope scope = p.scope();
      // Step 3: from outside, independent of the database.
      WorkloadActuator.Result cut = actuator.cutEgress(scope);
      p.steps.put("egress_cut", cut.status() + ":" + cut.affected());
      WorkloadActuator.Result stop = actuator.stopWorkload(scope);
      p.steps.put("workload_stop", stop.status() + ":" + stop.affected());
      // Steps 4-7 need the kill written.
      for (int i = 0; i < REVOCATION_ATTEMPTS && !write(p); i++) {
        sleep();
      }
      if (!"WRITTEN".equals(p.database)) {
        // The kill stays latched (no lease renewal for the tenant). The lease tick writes it once
        // the database answers and then runs this sequence again (the actuators are idempotent).
        p.steps.put("revocation", "BLOCKED_KILL_NOT_WRITTEN");
        p.started.set(false);
        return;
      }
      record(p, "ACTUATOR_RESULT", "EGRESS_CUT", result(cut));
      record(p, "ACTUATOR_RESULT", "WORKLOAD_STOP", result(stop));
      for (int i = 0; i < REVOCATION_ATTEMPTS && p.revocation == null; i++) {
        try {
          p.revocation = store.revoke(p.killId, SUPERVISOR);
          p.steps.put("revocation", "RECORDED");
        } catch (SQLException | RuntimeException e) {
          p.steps.put("revocation", "RETRYING_" + sqlState(e));
          sleep();
        }
      }
      cancelJobs(p);
      if (p.request.rotateCredentials()) {
        String rotated = executor.rotateCredential("dest-synthetic-payments");
        p.steps.put("credential_rotation", rotated);
        record(
            p,
            "CREDENTIAL_ROTATION",
            "PROVIDER_KEY_" + rotated,
            JsonObject.builder()
                .put("destination_id", "dest-synthetic-payments")
                .put("result", rotated)
                .build());
      } else {
        p.steps.put("credential_rotation", "NOT_REQUESTED");
      }
      verify(p.killId);
    } catch (RuntimeException e) {
      p.steps.put("containment", "FAULT_" + e.getClass().getSimpleName());
      LOG.warn("containment of {} faulted", p.killId, e);
    }
  }

  private void cancelJobs(Progress p) {
    List<Quiescence.Fact> facts;
    try {
      facts = store.facts(p.request.tenant(), p.request.run().orElse(null), null, cut(p));
    } catch (SQLException | RuntimeException e) {
      p.steps.put("job_cancellation", "FACTS_UNAVAILABLE");
      return;
    }
    int asked = 0;
    for (Quiescence.Fact f : facts) {
      if (f.jobStatus() == null || !Set.of("PENDING", "OVERDUE").contains(f.jobStatus())) {
        continue;
      }
      asked++;
      Optional<Quiescence.JobCancellation> c = executor.cancelJob(p.request.tenant(), f.actionId());
      c.ifPresent(v -> p.cancellations.put(f.actionId(), v));
      record(
          p,
          "JOB_CANCELLATION",
          c.map(v -> "JOB_" + v.cancellation()).orElse("JOB_CANCELLATION_UNREACHABLE"),
          JsonObject.builder()
              .put("action_id", f.actionId())
              .put(
                  "cancellation",
                  c.map(Quiescence.JobCancellation::cancellation).orElse("UNREACHABLE"))
              .put(
                  "provider_status",
                  c.map(Quiescence.JobCancellation::providerStatus).orElse("UNREACHABLE"))
              .build());
    }
    p.steps.put("job_cancellation", "ASKED:" + asked);
  }

  /** The kill's cut: its database commit time, or its latch time while unwritten. */
  private static Instant cut(Progress p) {
    return p.engagedAt != null ? p.engagedAt : p.latchedAt;
  }

  /** Verifies quiescence now, records the report and returns it. */
  public Optional<JsonObject> verify(String killId) {
    Optional<JsonObject> report = report(killId, true);
    return report;
  }

  /** The current report of a kill (read-only unless {@code record}). */
  public Optional<JsonObject> report(String killId, boolean record) {
    Progress p = progress.get(killId);
    if (p == null) {
      try {
        Optional<KillStore.KillRecord> k = store.kill(killId);
        if (k.isEmpty()) {
          return Optional.empty();
        }
        KillStore.KillRecord r = k.get();
        p =
            new Progress(
                killId,
                new KillRequest(
                    r.tenant(),
                    "RUN".equals(r.scope()) ? Optional.of(r.scopeId()) : Optional.empty(),
                    r.reason(),
                    false),
                r.actor(),
                r.recordedAt());
        p.outcome = r.kind();
        p.generation = r.generation();
        p.engagedAt = r.recordedAt();
        p.database = "WRITTEN";
        for (KillStore.Event e : store.events(killId)) {
          p.steps.put(e.kind().toLowerCase(java.util.Locale.ROOT) + "_" + e.seq(), e.reason());
        }
        progress.put(killId, p);
      } catch (SQLException | RuntimeException e) {
        return Optional.empty();
      }
    }
    WorkloadActuator.Observation seen = actuator.observe(p.scope());
    Set<String> unreachable = new TreeSet<>();
    List<Quiescence.Fact> facts = List.of();
    try {
      facts = store.facts(p.request.tenant(), p.request.run().orElse(null), null, cut(p));
    } catch (SQLException | RuntimeException e) {
      unreachable.add("DATABASE");
    }
    List<Quiescence.Work> work = new ArrayList<>();
    for (Quiescence.Fact f : facts) {
      Optional<Quiescence.JobCancellation> c =
          Optional.ofNullable(p.cancellations.get(f.actionId()));
      if (f.jobStatus() != null
          && Set.of("PENDING", "OVERDUE").contains(f.jobStatus())
          && c.isEmpty()
          && executor.configured()
          && "WRITTEN".equals(p.database)) {
        unreachable.add("EXECUTOR");
      }
      work.add(Quiescence.classify(f, cut(p), c));
    }
    if (seen.runtime() == Quiescence.RuntimeState.UNREACHABLE) {
      unreachable.add("WORKLOAD_PLATFORM");
    }
    Quiescence.Report q =
        new Quiescence.Report(facts, work, seen.runtime(), seen.egress(), unreachable);
    JsonObject.Builder steps = JsonObject.builder();
    new java.util.TreeMap<>(p.steps).forEach(steps::put);
    JsonObject.Builder body =
        JsonObject.builder()
            .put("kill_id", killId)
            .put("tenant_id", p.request.tenant())
            .put("scope", p.request.run().isPresent() ? "RUN" : "TENANT")
            .put("outcome", p.outcome)
            .put("database", p.database)
            .put("latched_at", p.latchedAt.toString())
            .put("cut", cut(p).toString())
            .put(
                "linearization_point",
                p.request.run().isPresent() ? "RUN_ROW_LOCK" : "KILL_SWITCH_ROW_LOCK")
            .put("steps", steps.build())
            .put("quiescence", q.toJson())
            .put("credentials", credentials(p));
    p.request.run().ifPresent(r -> body.put("run_id", r));
    if (p.generation != null) {
      body.put("kill_generation", p.generation);
    }
    if (p.engagedAt != null) {
      body.put("engaged_at", p.engagedAt.toString());
    }
    if (p.revocation != null) {
      body.put("revocation", p.revocation);
    }
    JsonObject report = body.build();
    if (record && "WRITTEN".equals(p.database)) {
      Map<Quiescence.Work, Integer> counts = q.counts();
      JsonObject.Builder summary =
          JsonObject.builder()
              .put("verdict", q.verdict().name())
              .put("runtime", seen.runtime().name())
              .put("egress", seen.egress().name());
      counts.forEach((w, n) -> summary.put(w.name().toLowerCase(java.util.Locale.ROOT), n));
      record(p, "QUIESCENCE_REPORT", "VERIFIED_" + q.verdict().name(), summary.build());
      p.steps.put("verification", q.verdict().name());
    }
    return Optional.of(report);
  }

  /**
   * The credentials a kill touched: the workload identity (a run kill revokes the run; a tenant
   * kill moves the generation and withholds the lease), approval grants (see the revocation) and
   * the provider key (rotated through the executor only when asked).
   */
  private static JsonObject credentials(Progress p) {
    return JsonObject.builder()
        .put(
            "workload_identity",
            p.request.run().isPresent() ? "RUN_REVOKED" : "KILL_GENERATION_MOVED_LEASE_WITHHELD")
        .put("approval_grants", p.revocation == null ? "REVOCATION_PENDING" : "SEE_REVOCATION")
        .put("provider_key", p.steps.getOrDefault("credential_rotation", "NOT_REQUESTED"))
        .build();
  }

  /**
   * Human recovery of a tenant kill: the database checks the operator's recovery permission, the
   * reviewed generation and that revocation completed; then the egress cut of any remaining
   * workloads is lifted. Stopped workloads are not restarted.
   */
  public Map<String, Object> recover(
      String issuer, String subject, String tenant, long expectedGeneration, String reason)
      throws SQLException {
    String recoveryId = "recovery-" + UUID.randomUUID();
    KillStore.Engaged r =
        store.recover(recoveryId, tenant, expectedGeneration, issuer, subject, reason);
    Map<String, Object> answer = new LinkedHashMap<>();
    answer.put("recovery_id", recoveryId);
    answer.put("outcome", r.outcome());
    if (r.generation() != null) {
      answer.put("kill_generation", r.generation());
    }
    if ("RECOVERED".equals(r.outcome())) {
      WorkloadActuator.Result restored =
          actuator.restoreEgress(new WorkloadActuator.Scope(tenant, Optional.empty()));
      answer.put("egress_restore", restored.status().name());
      try {
        store.record(
            tenant,
            null,
            "ACTUATOR_RESULT",
            "TENANT",
            tenant,
            SUPERVISOR,
            "SUPERVISOR",
            "EGRESS_RESTORED",
            CanonicalJson.string(result(restored)));
      } catch (SQLException | RuntimeException e) {
        answer.put("egress_restore_recorded", false);
      }
    }
    return answer;
  }

  /** Kills in this process with their database state (for status). */
  public Map<String, String> known() {
    Map<String, String> known = new HashMap<>();
    progress.forEach((k, p) -> known.put(k, p.database));
    return known;
  }

  private void record(Progress p, String kind, String reason, JsonObject detail) {
    try {
      store.record(
          p.request.tenant(),
          p.killId,
          kind,
          p.request.run().isPresent() ? "RUN" : "TENANT",
          p.request.run().orElse(p.request.tenant()),
          SUPERVISOR,
          "SUPERVISOR",
          reason.length() > 64 ? reason.substring(0, 64) : reason,
          CanonicalJson.string(detail));
    } catch (SQLException | RuntimeException e) {
      p.steps.put("record_" + kind.toLowerCase(java.util.Locale.ROOT), "UNRECORDED");
    }
  }

  private static JsonObject result(WorkloadActuator.Result r) {
    return JsonObject.builder()
        .put("status", r.status().name())
        .put("affected", r.affected())
        .put("detail", r.detail())
        .build();
  }

  private void sleep() {
    try {
      Thread.sleep(retryDelay.toMillis());
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    }
  }

  private static String sqlState(Exception e) {
    if (e instanceof SQLException s && s.getSQLState() != null) {
      return s.getSQLState();
    }
    return e.getClass().getSimpleName().toUpperCase(java.util.Locale.ROOT);
  }
}
