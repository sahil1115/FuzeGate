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
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;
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
 *
 * <p>Repair N-1/N-2 (ADR-0024 record, ADR-0016): the outcomes are kept apart. The latch is held in
 * memory as soon as the kill is authorized; its local persistence is reported separately and a
 * failed file write never stops the database write or the platform steps. The database write is
 * WRITTEN only when its commit was confirmed, PENDING when nothing was recorded, UNCERTAIN when the
 * commit's outcome is unknown; a later local failure never relabels a confirmed write. Step 3 (the
 * database-free platform steps) runs for every latched kill, including pending latches loaded at
 * startup while the database is unavailable, with bounded attempts; steps 4 to 7 run once, only
 * after the kill is confirmed written.
 *
 * <p>Scheduling follow-up (ADR-0024 record): the lease tick re-schedules every kill of this process
 * with unfinished work (an unsettled cut or stop, or confirmed-but-unrun deferred steps, or an
 * unrecorded revocation), not only pending latches, so work left after the latch is marked written
 * is never lost. A run requested while another is active is re-run when it ends; a refused
 * submission is reported and retried by the next tick. Cut and stop are settled and retried
 * independently, with backoff and a bound. Once a commit is uncertain it stays UNCERTAIN until a
 * confirmed idempotent write with the same kill id resolves it. Job cancellation and credential
 * rotation are never re-sent; only the idempotent revocation is retried.
 *
 * <p>Replay paths (D-G3-03b, ADR-0024 record): a confirmed write of an already-recorded TENANT kill
 * stays WRITTEN, but its replay authority is resolved separately, from authoritative evidence of a
 * later human recovery. Until that evidence is read, the latch stays pending (the tenant's lease is
 * withheld), the platform steps continue (denial) and the one-shot steps wait; a recovered replay
 * settles its latch and is never contained, revoked, cancelled or rotated again. A fresh engagement
 * schedules no work, from a duplicate request or a lease tick, until its initial database
 * resolution is done, and every worker run checks the evidence of a written replay before any
 * platform step. A kill whose database is unreachable is never held back: it has no written replay
 * to check, so its platform steps run at once.
 */
public final class KillCoordinator {

  private static final Logger LOG = LoggerFactory.getLogger(KillCoordinator.class);
  private static final String SUPERVISOR = "fuzegate-supervisor";
  private static final int REVOCATION_ATTEMPTS = 60;

  /** Database-free platform attempts per kill in this process (cut and stop are idempotent). */
  static final int PLATFORM_ATTEMPTS = 20;

  /** Backoff between platform attempts grows to at most this multiple of the retry delay. */
  static final int PLATFORM_BACKOFF_MAX_FACTOR = 8;

  /**
   * Later single attempts of the (idempotent) revocation, after the deferred pass's own retries.
   */
  static final int REVOCATION_RETRIES = 20;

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
   * @param database WRITTEN (commit confirmed), PENDING (nothing recorded) or UNCERTAIN (commit
   *     outcome unknown; retried, never treated as written)
   * @param latchedAt when it was latched (supervisor clock)
   * @param engagedAt when it was written (database clock), if it was
   * @param latchPersistence the latch's local persistence (DURABLE, FAILED or NOT_CONFIGURED); the
   *     latch itself is always held in memory
   * @param deduplicated whether this request named a kill this process already holds (D-G3-03b)
   * @param containment SCHEDULED, or why this process will not contain it (for example a replay of
   *     a kill a human has since recovered)
   */
  public record Engagement(
      String killId,
      String outcome,
      Optional<Long> generation,
      String database,
      Instant latchedAt,
      Optional<Instant> engagedAt,
      String latchPersistence,
      boolean deduplicated,
      String containment) {}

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
    volatile String latchPersistence = "NOT_HELD";
    volatile WorkloadActuator.Result cut;
    volatile WorkloadActuator.Result stop;

    /** Contained by this process; a report-only view of another kill never schedules work. */
    volatile boolean owned = true;

    /** An earlier commit's outcome is unknown; cleared only by a confirmed write. */
    volatile boolean commitUncertain;

    volatile boolean cutSettled;
    volatile boolean stopSettled;
    volatile boolean platformExhausted;
    volatile Instant platformNotBefore;
    final AtomicInteger platformAttempts = new AtomicInteger();
    final AtomicBoolean running = new AtomicBoolean();
    final AtomicBoolean rerun = new AtomicBoolean();
    final AtomicInteger refused = new AtomicInteger();
    final AtomicBoolean deferredStarted = new AtomicBoolean();
    volatile String deferredState = "NOT_STARTED";
    final AtomicInteger revocationRetries = new AtomicInteger();
    final AtomicInteger replays = new AtomicInteger();

    /** The database refused this id for this scope (another scope owns it): never retried. */
    volatile boolean scopeConflict;

    /**
     * False while a fresh engagement's initial database resolution (latch, write, replay check) is
     * in progress: no duplicate request or lease tick schedules its work before then.
     */
    volatile boolean resolved = true;

    /**
     * For a confirmed write of an already-recorded TENANT kill: UNRESOLVED until authoritative
     * recovery evidence is read, then NOT_RECOVERED or RECOVERED. Separate from {@link #database}.
     */
    volatile String replayAuthority;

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

  /**
   * Steps 1 and 2 now; the rest on the supervisor's workers. Called only for a validated,
   * authorized request. The latch is held in memory even when the local file cannot be written
   * (N-1), so the database write and the platform steps are still attempted.
   */
  public Engagement engage(String actor, KillRequest request) {
    // Internal kills (task stop, tripwire): a random id, which never has the derived shape.
    return engage(actor, request, "kill-" + UUID.randomUUID(), false);
  }

  /**
   * An operator kill under its derived id ({@link OperatorKillIds}), computed by the caller from
   * the verified, authorized request. The same id again (a replay, or the same request at another
   * supervisor) is deduplicated: here by this process's own record of the kill, and in the database
   * by the kill functions (V23).
   *
   * @throws IllegalStateException when this process holds the id for another scope
   */
  public Engagement engageOperatorKill(String actor, KillRequest request, String operatorKillId) {
    if (!OperatorKillIds.FORMAT.matcher(operatorKillId).matches()) {
      throw new IllegalArgumentException("not a derived operator kill id");
    }
    return engage(actor, request, operatorKillId, true);
  }

  private Engagement engage(
      String actor, KillRequest request, String killId, boolean operatorDerived) {
    Instant latchedAt = clock.instant();
    Progress fresh = new Progress(killId, request, actor, latchedAt);
    fresh.resolved = false;
    // Atomic registration: an existing kill of this process keeps its Progress (its unfinished
    // work, retry state and worker); only a report-only view is replaced.
    Progress p =
        progress.compute(killId, (id, prior) -> prior == null || !prior.owned ? fresh : prior);
    if (p != fresh) {
      if (!p.request.tenant().equals(request.tenant()) || !p.request.run().equals(request.run())) {
        throw new IllegalStateException("kill id held for another scope");
      }
      int n = p.replays.incrementAndGet();
      p.steps.put("replays", Integer.toString(n));
      if (unfinished(p)) {
        start(p, false);
      }
      return engagement(p, true);
    }
    boolean contain;
    try {
      KillLatch.Persistence persisted;
      try {
        persisted =
            latch.latch(
                new KillLatch.Latch(
                    killId,
                    request.tenant(),
                    request.run(),
                    request.reason(),
                    actor,
                    latchedAt,
                    false));
      } catch (IllegalArgumentException e) {
        progress.remove(killId, fresh);
        throw operatorDerived ? new IllegalStateException("kill id held for another scope", e) : e;
      }
      p.latchPersistence = persisted.name();
      write(p);
      if ("NO_SUCH_RUN".equals(p.outcome)) {
        // Nothing to contain: the database confirmed there is no such run.
        p.owned = false;
        p.deferredState = "NOT_APPLICABLE_NO_SUCH_RUN";
        contain = false;
      } else {
        contain = !resolveReplay(p);
      }
    } finally {
      // Initial resolution done (or failed): from now on duplicates and ticks may schedule work.
      p.resolved = true;
    }
    if (contain) {
      start(p, true);
    }
    return engagement(p, false);
  }

  /** A confirmed write of an already-recorded TENANT kill: its replay authority needs evidence. */
  private static boolean replayCandidate(Progress p) {
    return "ALREADY_RECORDED".equals(p.outcome) && p.request.run().isEmpty();
  }

  /**
   * Resolves the replay authority of a written, already-recorded TENANT kill from authoritative
   * evidence. True, and this process stops owning the kill, only when the evidence shows this
   * kill's own engagement event followed by a recovery of the tenant from that generation or later.
   * ALREADY_RECORDED alone proves nothing and a run is never treated as recovered (run revocation
   * is terminal). Unavailable evidence keeps denial: the latch stays pending, so the tenant's lease
   * stays withheld, and the one-shot steps wait. The confirmed write stays WRITTEN either way, and
   * only this kill's own latch is ever settled here.
   */
  private boolean resolveReplay(Progress p) {
    if (!"WRITTEN".equals(p.database) || !replayCandidate(p)) {
      return false;
    }
    if ("RECOVERED".equals(p.replayAuthority)) {
      p.owned = false;
      return true;
    }
    Optional<Boolean> recovered = store.recoveredAfter(p.killId);
    if (recovered.isEmpty()) {
      p.steps.put("replay_evidence", "UNAVAILABLE");
      return false;
    }
    if (!recovered.get()) {
      p.steps.put("replay_evidence", "NOT_RECOVERED");
      if (!"NOT_RECOVERED".equals(p.replayAuthority)) {
        p.replayAuthority = "NOT_RECOVERED";
        p.steps.put("replay_authority", "NOT_RECOVERED");
        // The kill is in force in the database: its latch is settled as for any written kill.
        markWritten(p);
      }
      return false;
    }
    p.owned = false;
    p.deferredState = "NOT_APPLICABLE_RECOVERED_REPLAY";
    p.replayAuthority = "RECOVERED";
    p.steps.put("replay_authority", "RECOVERED");
    p.steps.put("replay_evidence", "RECOVERED");
    p.steps.put("replay", "RECOVERED_KILL_REPLAY");
    markWritten(p);
    LOG.info("kill {} replayed after its recovery: not contained again", p.killId);
    return true;
  }

  /** Marks this kill's latch written; a local failure never relabels the confirmed write. */
  private void markWritten(Progress p) {
    try {
      p.latchPersistence = latch.written(p.killId).name();
    } catch (RuntimeException x) {
      p.latchPersistence = KillLatch.Persistence.FAILED.name();
      LOG.warn("kill {} written; its latch mark could not be updated", p.killId);
    }
  }

  private Engagement engagement(Progress p, boolean deduplicated) {
    return new Engagement(
        p.killId,
        p.outcome,
        Optional.ofNullable(p.generation),
        p.database,
        p.latchedAt,
        Optional.ofNullable(p.engagedAt),
        latchPersistence(p),
        deduplicated,
        p.owned ? "SCHEDULED" : p.deferredState);
  }

  /** The latch's current local persistence, or how it was when this process last held it. */
  private String latchPersistence(Progress p) {
    return latch.get(p.killId).isPresent()
        ? latch.persistence(p.killId).name()
        : p.latchPersistence;
  }

  /**
   * Writes a latched kill; true once its commit is confirmed (idempotent by kill id). One write at
   * a time per kill in this process.
   */
  boolean write(Progress p) {
    synchronized (p) {
      if ("WRITTEN".equals(p.database)) {
        return true;
      }
      if (p.scopeConflict) {
        return false;
      }
      KillStore.Engaged e;
      try {
        e =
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
      } catch (KillStore.CommitUncertainException u) {
        // Never inferred as written: the kill stays latched and the write is repeated.
        p.commitUncertain = true;
        p.database = "UNCERTAIN";
        p.steps.put("database", "COMMIT_UNCERTAIN_" + sqlState(u));
        LOG.warn("kill {} write commit outcome unknown: {}", p.killId, sqlState(u));
        return false;
      } catch (SQLException | RuntimeException x) {
        if (x instanceof SQLException s && "FGK01".equals(s.getSQLState())) {
          // Another scope owns this id: refused, never merged. The latch stays (denial).
          p.scopeConflict = true;
          p.database = "REFUSED_SCOPE_CONFLICT";
          p.steps.put("database", "REFUSED_SCOPE_CONFLICT");
          LOG.warn("kill {} refused: its id names another scope", p.killId);
          return false;
        }
        if (p.commitUncertain) {
          // A failure before this attempt's own commit says nothing about the earlier commit.
          p.database = "UNCERTAIN";
          p.steps.put("database_last_attempt", "UNAVAILABLE_" + sqlState(x));
        } else {
          p.database = "PENDING";
          p.steps.put("database", "UNAVAILABLE_" + sqlState(x));
        }
        LOG.warn("kill {} latched but not written: {}", p.killId, sqlState(x));
        return false;
      }
      // Confirmed. Nothing local after this point can relabel it.
      if (p.commitUncertain) {
        // Resolved by the idempotent write with the same kill id (the database's own answer).
        p.steps.put("database_resolution", "CONFIRMED_" + e.outcome());
        p.commitUncertain = false;
      }
      p.outcome = e.outcome();
      p.generation = e.generation();
      p.engagedAt = e.engagedAt();
      p.database = "WRITTEN";
      p.steps.put("database", "WRITTEN");
      if (replayCandidate(p)) {
        // Written, but whether this replay may stop withholding the tenant's lease depends on the
        // recovery evidence (resolveReplay): the latch stays as it is until then.
        if (p.replayAuthority == null) {
          p.replayAuthority = "UNRESOLVED";
          p.steps.put("replay_authority", "UNRESOLVED");
        }
        return true;
      }
      markWritten(p);
      return true;
    }
  }

  /**
   * Each lease tick: writes every pending latch of this process (N-2: including latches loaded at
   * startup while the database is unavailable), then schedules every kill of this process with
   * unfinished work, whether or not its latch is still pending.
   */
  public void flushPending() {
    for (KillLatch.Latch l : latch.pending()) {
      Progress p =
          progress.computeIfAbsent(
              l.killId(),
              id -> {
                Progress loaded =
                    new Progress(
                        id,
                        new KillRequest(l.tenant(), l.run(), l.reason(), false),
                        l.actor(),
                        l.latchedAt());
                loaded.latchPersistence = latch.persistence(id).name();
                return loaded;
              });
      if ("RECOVERED".equals(p.replayAuthority)) {
        continue; // settled by authoritative evidence: never owned again
      }
      p.owned = true;
      if (write(p)) {
        resolveReplay(p);
      }
    }
    for (Progress p : progress.values()) {
      if (unfinished(p)) {
        start(p, false);
      }
    }
  }

  /** Work this process still owes a kill: platform steps, deferred steps or the revocation. */
  private static boolean unfinished(Progress p) {
    if (!p.owned || !p.resolved) {
      return false;
    }
    boolean platform = !(p.cutSettled && p.stopSettled) && !p.platformExhausted;
    boolean written = "WRITTEN".equals(p.database);
    boolean deferred =
        written
            && (!p.deferredStarted.get()
                || (p.revocation == null
                    && !"RUNNING".equals(p.deferredState)
                    && p.revocationRetries.get() < REVOCATION_RETRIES));
    return platform || deferred;
  }

  /**
   * Runs the containment sequence of a kill on the supervisor's workers, at most one run at a time
   * per kill. A request while a run is active is remembered and run when it ends; a refused
   * submission is reported, and the next lease tick asks again. {@code retryWrite} keeps retrying
   * the database write for a bounded time (the lease tick retries it otherwise).
   */
  private void start(Progress p, boolean retryWrite) {
    if (!p.running.compareAndSet(false, true)) {
      p.rerun.set(true);
      return;
    }
    try {
      workers.execute(
          () -> {
            try {
              contain(p, retryWrite);
            } finally {
              p.running.set(false);
              if (p.rerun.getAndSet(false) && unfinished(p)) {
                start(p, false);
              }
            }
          });
    } catch (RejectedExecutionException e) {
      p.running.set(false);
      int refusals = p.refused.incrementAndGet();
      p.steps.put("containment", "WORKERS_UNAVAILABLE");
      p.steps.put("workers_refused", Integer.toString(refusals));
      LOG.warn("containment of {} could not be scheduled ({} refusals)", p.killId, refusals);
    }
  }

  /**
   * Step 3, from outside and independent of the database. Cut and stop are settled separately: a
   * settled step is never sent again; an unsettled one is retried with backoff, at most {@link
   * #PLATFORM_ATTEMPTS} times, then reported exhausted.
   */
  private void platform(Progress p) {
    if ((p.cutSettled && p.stopSettled) || p.platformExhausted) {
      return;
    }
    Instant now = clock.instant();
    Instant due = p.platformNotBefore;
    if (due != null && now.isBefore(due)) {
      return;
    }
    int attempt = p.platformAttempts.incrementAndGet();
    boolean recordNow = p.deferredStarted.get();
    WorkloadActuator.Scope scope = p.scope();
    if (!p.cutSettled) {
      WorkloadActuator.Result cut = platformCall(p, "egress_cut", () -> actuator.cutEgress(scope));
      p.cut = cut;
      p.cutSettled = settled(cut);
      if (recordNow && p.cutSettled) {
        record(p, "ACTUATOR_RESULT", "EGRESS_CUT", result(cut));
      }
    }
    if (!p.stopSettled) {
      WorkloadActuator.Result stop =
          platformCall(p, "workload_stop", () -> actuator.stopWorkload(scope));
      p.stop = stop;
      p.stopSettled = settled(stop);
      if (recordNow && p.stopSettled) {
        record(p, "ACTUATOR_RESULT", "WORKLOAD_STOP", result(stop));
      }
    }
    p.steps.put("platform_attempts", Integer.toString(attempt));
    if (p.cutSettled && p.stopSettled) {
      p.steps.put("platform", "SETTLED");
      return;
    }
    if (attempt >= PLATFORM_ATTEMPTS) {
      p.platformExhausted = true;
      p.steps.put("platform", "ATTEMPTS_EXHAUSTED");
      LOG.warn("platform containment of {} exhausted after {} attempts", p.killId, attempt);
      return;
    }
    long factor = Math.min(1L << Math.min(attempt - 1, 30), PLATFORM_BACKOFF_MAX_FACTOR);
    p.platformNotBefore = now.plus(retryDelay.multipliedBy(factor));
    p.steps.put("platform", "RETRYING");
  }

  /**
   * One platform operation behind its own exception boundary: a thrown exception (or no answer)
   * becomes an unsettled, unreachable result whose step shows the exception, so the other
   * operation, the attempt and backoff bookkeeping and the database-dependent steps still proceed,
   * and a failure is never reported as containment.
   */
  private WorkloadActuator.Result platformCall(
      Progress p, String step, Supplier<WorkloadActuator.Result> call) {
    try {
      WorkloadActuator.Result r = Objects.requireNonNull(call.get(), "no platform answer");
      p.steps.put(step, r.status() + ":" + r.affected());
      return r;
    } catch (RuntimeException e) {
      String failure = "EXCEPTION_" + e.getClass().getSimpleName();
      p.steps.put(step, failure);
      LOG.warn("platform {} for kill {} threw {}", step, p.killId, e.getClass().getSimpleName());
      return new WorkloadActuator.Result(WorkloadActuator.Status.UNREACHABLE, 0, failure);
    }
  }

  /** A platform answer worth no retry: applied, nothing to act on, or no platform configured. */
  private static boolean settled(WorkloadActuator.Result r) {
    return r.status() == WorkloadActuator.Status.APPLIED
        || r.status() == WorkloadActuator.Status.NOTHING_MATCHED
        || r.status() == WorkloadActuator.Status.NOT_CONFIGURED;
  }

  private void contain(Progress p, boolean retryWrite) {
    try {
      if (p.refused.get() > 0) {
        p.steps.put("containment", "RESUMED_AFTER_REFUSAL");
      }
      // A written replay's recovery evidence is checked before any platform step. An unwritten
      // kill has nothing to check here, so a kill without its database is never held back.
      if (!p.deferredStarted.get() && resolveReplay(p)) {
        return;
      }
      // Step 3: from outside, independent of the database.
      platform(p);
      if (p.deferredStarted.get()) {
        retryRevocation(p);
        return;
      }
      // Steps 4-7 need the kill written.
      if (retryWrite) {
        for (int i = 0; i < REVOCATION_ATTEMPTS && !write(p); i++) {
          sleep();
        }
      }
      if (!"WRITTEN".equals(p.database)) {
        // The kill stays latched (no lease renewal for the tenant). The lease tick writes it once
        // the database answers and then runs the remaining steps once.
        p.steps.put("revocation", "BLOCKED_KILL_NOT_WRITTEN");
        return;
      }
      if (resolveReplay(p)) {
        return;
      }
      if ("UNRESOLVED".equals(p.replayAuthority)) {
        // Denial is kept (latch pending, platform steps continue); revocation, cancellation and
        // rotation run once, so they wait until the evidence shows the kill was not recovered.
        p.deferredState = "HELD_REPLAY_EVIDENCE_UNAVAILABLE";
        p.steps.put("deferred_hold", "REPLAY_EVIDENCE_UNAVAILABLE");
        return;
      }
      if (!p.deferredStarted.compareAndSet(false, true)) {
        return;
      }
      p.deferredState = "RUNNING";
      if (p.cut != null) {
        record(p, "ACTUATOR_RESULT", "EGRESS_CUT", result(p.cut));
      }
      if (p.stop != null) {
        record(p, "ACTUATOR_RESULT", "WORKLOAD_STOP", result(p.stop));
      }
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
      // Started is not completed: an unrecorded revocation is reported and retried by later ticks.
      p.deferredState = p.revocation != null ? "COMPLETED" : "COMPLETED_EXCEPT_REVOCATION";
    } catch (RuntimeException e) {
      p.steps.put("containment", "FAULT_" + e.getClass().getSimpleName());
      if ("RUNNING".equals(p.deferredState)) {
        p.deferredState = "INCOMPLETE_FAULT";
      }
      LOG.warn("containment of {} faulted", p.killId, e);
    }
  }

  /**
   * One later attempt of the idempotent revocation (the database replays a recorded result), when
   * the deferred pass ended without it; bounded by {@link #REVOCATION_RETRIES}.
   */
  private void retryRevocation(Progress p) {
    if (p.revocation != null
        || !"WRITTEN".equals(p.database)
        || "RUNNING".equals(p.deferredState)) {
      return;
    }
    int n = p.revocationRetries.incrementAndGet();
    if (n > REVOCATION_RETRIES) {
      p.steps.put("revocation", "EXHAUSTED");
      p.deferredState = "INCOMPLETE_REVOCATION_EXHAUSTED";
      return;
    }
    try {
      p.revocation = store.revoke(p.killId, SUPERVISOR);
      p.steps.put("revocation", "RECORDED");
      if ("COMPLETED_EXCEPT_REVOCATION".equals(p.deferredState)) {
        p.deferredState = "COMPLETED";
      }
    } catch (SQLException | RuntimeException e) {
      if (n >= REVOCATION_RETRIES) {
        // The last permitted retry: nothing further is scheduled, so say so now.
        p.steps.put("revocation", "EXHAUSTED");
        p.steps.put("revocation_last_failure", sqlState(e));
        p.deferredState = "INCOMPLETE_REVOCATION_EXHAUSTED";
        LOG.warn("revocation of kill {} exhausted after {} later attempts", p.killId, n);
      } else {
        p.steps.put("revocation", "RETRYING_" + sqlState(e));
      }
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

  /** Platform progress as reported: never "done" because work was merely scheduled. */
  private static String platformState(Progress p) {
    if (!p.owned) {
      return "NOT_OWNED";
    }
    if (p.cutSettled && p.stopSettled) {
      return "SETTLED";
    }
    if (p.platformExhausted) {
      return "ATTEMPTS_EXHAUSTED";
    }
    return p.platformAttempts.get() == 0 ? "NOT_ATTEMPTED" : "RETRYING";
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
        p.owned = false;
        p.deferredState = "NOT_OWNED";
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
    WorkloadActuator.Observation seen;
    try {
      seen = Objects.requireNonNull(actuator.observe(p.scope()), "no platform observation");
    } catch (RuntimeException e) {
      LOG.warn("platform observation for kill {} threw {}", killId, e.getClass().getSimpleName());
      seen =
          new WorkloadActuator.Observation(
              Quiescence.RuntimeState.UNREACHABLE, Quiescence.Egress.UNREACHABLE, -1);
    }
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
            .put("latch_persistence", latchPersistence(p))
            .put("platform", platformState(p))
            .put("deferred", p.deferredState)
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
