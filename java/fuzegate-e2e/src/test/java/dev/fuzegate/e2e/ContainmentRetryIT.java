package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.executor.dispatch.DispatchRefusal;
import dev.fuzegate.executor.dispatch.DispatchResult;
import dev.fuzegate.supervisor.kill.KillCoordinator;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Repair of the two remaining KillCoordinator retry defects (ADR-0024 record, ADR-0016),
 * AT-KCR-01..04. Real PostgreSQL and deterministic private fixtures: a recording actuator whose
 * cut, stop and observation throw on demand (each call is recorded before it throws), and a
 * test-only trigger that refuses every authority revocation while counting the attempts on a
 * sequence (a sequence advance survives the refused transaction). Each case was first run against
 * the pre-repair code (red; evidence retained).
 */
@Tag("INV-10")
@Tag("GNG-07")
class ContainmentRetryIT {

  private DispatchHarness h;
  private ContainmentRig rig;

  @AfterEach
  void close() throws Exception {
    try {
      if (rig != null) {
        rig.close();
      }
    } finally {
      if (h != null) {
        h.close();
      }
    }
  }

  private interface Check {
    boolean holds() throws Exception;
  }

  private static void await(Check check, Duration timeout, String what) throws Exception {
    long deadline = System.nanoTime() + timeout.toNanos();
    while (System.nanoTime() < deadline) {
      if (check.holds()) {
        return;
      }
      Thread.sleep(100);
    }
    throw new AssertionError("timed out waiting for " + what);
  }

  /** Ticks the coordinator (as the lease keeper does) until {@code check} holds. */
  private void tickUntil(Check check, Duration timeout, String what) throws Exception {
    await(
        () -> {
          rig.coordinator.flushPending();
          Thread.sleep(300);
          return check.holds();
        },
        timeout,
        what);
  }

  private static String text(JsonObject o, String name) {
    return o.get(name).map(v -> ((JsonString) v).value()).orElse("");
  }

  private JsonObject report(String killId) {
    return rig.coordinator.report(killId, false).orElseThrow();
  }

  private String step(String killId, String name) {
    return text((JsonObject) report(killId).get("steps").orElseThrow(), name);
  }

  private long calls(String op) {
    return rig.actuator.calls.stream().filter(c -> c.startsWith(op + " ")).count();
  }

  private long events(String killId, String kind) throws Exception {
    return (Long)
        h.world.single(
            "select count(*) from fuzegate.containment_events where kill_id = ? and kind = ?",
            killId,
            kind);
  }

  private long actuatorResults(String killId, String reason, String status) throws Exception {
    return (Long)
        h.world.single(
            "select count(*) from fuzegate.containment_events where kill_id = ?"
                + " and kind = 'ACTUATOR_RESULT' and reason_code = ? and detail->>'status' = ?",
            killId,
            reason,
            status);
  }

  private KillCoordinator.Engagement killTenant() {
    return rig.coordinator.engage(
        "op-kcr",
        new KillCoordinator.KillRequest(B2World.TENANT, Optional.empty(), "OPERATOR_HALT", false));
  }

  private void assertHaltedOnce(String killId) throws Exception {
    assertThat(
            h.world.query(
                "select state, generation from fuzegate.kill_switches where tenant_id = ?",
                B2World.TENANT))
        .containsExactly(Map.of("state", "HALTED", "generation", 1L));
    assertThat(events(killId, "KILL_ENGAGED")).isEqualTo(1L);
  }

  private void start(String name) throws Exception {
    h = new DispatchHarness(name, true);
    rig = new ContainmentRig(h);
    h.leasing(true);
  }

  /**
   * AT-KCR-01 (defect 1, transient cut exception): the cut throws, the independent stop still runs
   * and applies, and the database-dependent revocation still happens. The failure is reported, not
   * as success; after the platform recovers the cut is retried and applied, and the applied stop is
   * never sent again.
   */
  @Test
  @Tag("AT-KCR-01")
  @Tag("AT-KILL-08")
  void aThrowingCutStillStopsRevokesAndIsRetriedWithoutResendingTheStop() throws Exception {
    start("kcr_cut_throws");
    rig.actuator.cutThrows = true;
    KillCoordinator.Engagement e = killTenant();
    assertThat(e.database()).isEqualTo("WRITTEN");
    String id = e.killId();
    await(() -> calls("stop") >= 1, Duration.ofSeconds(30), "the independent stop");
    await(() -> events(id, "AUTHORITY_REVOKED") == 1L, Duration.ofSeconds(60), "revocation");
    assertThat(rig.actuator.running).as("the workload was stopped").isFalse();
    assertThat(step(id, "egress_cut")).as("the failure stays visible").startsWith("EXCEPTION");
    assertThat(text(report(id), "platform")).isNotEqualTo("SETTLED");
    assertThat(actuatorResults(id, "EGRESS_CUT", "APPLIED")).isZero();

    rig.actuator.cutThrows = false;
    tickUntil(() -> rig.actuator.cut, Duration.ofSeconds(60), "the retried cut");
    tickUntil(
        () -> "SETTLED".equals(text(report(id), "platform")),
        Duration.ofSeconds(30),
        "the platform to settle");
    assertThat(calls("stop")).as("the applied stop is not sent again").isEqualTo(1L);
    assertThat(calls("cut")).isGreaterThanOrEqualTo(2L);
    await(
        () -> actuatorResults(id, "EGRESS_CUT", "APPLIED") == 1L,
        Duration.ofSeconds(10),
        "the applied cut to be recorded");
    assertHaltedOnce(id);
  }

  /**
   * AT-KCR-02 (defect 1, transient stop exception): the cut applies once, the stop throws, and the
   * bookkeeping (attempt, backoff) and the revocation still happen; after recovery the stop is
   * applied and the cut is never sent again.
   */
  @Test
  @Tag("AT-KCR-02")
  @Tag("AT-KILL-08")
  void aThrowingStopKeepsItsBookkeepingAndRevocationAndIsRetried() throws Exception {
    start("kcr_stop_throws");
    rig.actuator.stopThrows = true;
    KillCoordinator.Engagement e = killTenant();
    String id = e.killId();
    await(() -> events(id, "AUTHORITY_REVOKED") == 1L, Duration.ofSeconds(60), "revocation");
    assertThat(step(id, "workload_stop")).startsWith("EXCEPTION");
    assertThat(step(id, "platform")).isEqualTo("RETRYING");
    assertThat(step(id, "platform_attempts")).isEqualTo("1");
    assertThat(rig.actuator.running).isTrue();

    rig.actuator.stopThrows = false;
    tickUntil(() -> !rig.actuator.running, Duration.ofSeconds(60), "the retried stop");
    tickUntil(
        () -> "SETTLED".equals(text(report(id), "platform")),
        Duration.ofSeconds(30),
        "the platform to settle");
    assertThat(calls("cut")).as("the applied cut is not sent again").isEqualTo(1L);
    assertHaltedOnce(id);
  }

  /**
   * AT-KCR-03 (defect 1, persistent exception): a cut that always throws is attempted exactly 20
   * times with backoff, then reported exhausted, with nothing sent afterwards; the stop applied
   * once and the revocation happened. A throwing observation yields a PARTIAL report, never a
   * confirmed quiescence.
   */
  @Test
  @Tag("AT-KCR-03")
  @Tag("AT-KILL-08")
  void aPersistentlyThrowingCutIsBoundedReportedAndNeverConfirmed() throws Exception {
    start("kcr_cut_persistent");
    rig.actuator.cutThrows = true;
    KillCoordinator.Engagement e = killTenant();
    String id = e.killId();
    await(() -> events(id, "AUTHORITY_REVOKED") == 1L, Duration.ofSeconds(60), "revocation");
    tickUntil(
        () -> "ATTEMPTS_EXHAUSTED".equals(step(id, "platform")),
        Duration.ofMinutes(2),
        "the cut attempts to be exhausted");
    long cuts = calls("cut");
    assertThat(cuts).isEqualTo(20L);
    assertThat(calls("stop")).isEqualTo(1L);
    for (int i = 0; i < 5; i++) {
      rig.coordinator.flushPending();
      Thread.sleep(300);
    }
    assertThat(calls("cut")).as("nothing after exhaustion").isEqualTo(cuts);
    assertThat(text(report(id), "platform")).isEqualTo("ATTEMPTS_EXHAUSTED");
    JsonObject q = (JsonObject) report(id).get("quiescence").orElseThrow();
    assertThat(text(q, "egress")).as("the cut is not claimed").isNotEqualTo("CUT_CONFIRMED");
    rig.actuator.observeThrows = true;
    JsonObject blind = (JsonObject) report(id).get("quiescence").orElseThrow();
    assertThat(text(blind, "verdict")).isEqualTo("PARTIAL");
    assertHaltedOnce(id);
  }

  /**
   * AT-KCR-04 (defect 2): with the platform settled and every revocation refused, the deferred pass
   * makes its 60 attempts and later ticks exactly 20 more; at the last permitted retry the kill is
   * reported exhausted (not RETRYING), nothing further is attempted, and the kill and dispatch
   * denial are retained.
   */
  @Test
  @Tag("AT-KCR-04")
  @Tag("AT-KILL-05")
  void revocationExhaustionIsReportedAtTheLastPermittedRetry() throws Exception {
    start("kcr_revoke_exhausted");
    List<String> orders = h.world.orders(1, 10_000, DispatchHarness.CUSTOMER);
    TaskContract task = h.task(orders);
    DispatchHarness.Committed c = h.committed(task, orders.get(0), 1_000, true);
    h.world.owner("create sequence fuzegate.test_kcr_revocations");
    h.world.owner(
        "create function fuzegate.test_kcr_refuse_revocation() returns trigger language plpgsql"
            + " as $$ begin perform nextval('fuzegate.test_kcr_revocations');"
            + " raise exception 'injected revocation failure'; end $$");
    h.world.owner(
        "create trigger test_kcr_refuse_revocation before insert on fuzegate.containment_events"
            + " for each row when (new.kind = 'AUTHORITY_REVOKED')"
            + " execute function fuzegate.test_kcr_refuse_revocation()");
    KillCoordinator.Engagement e = killTenant();
    String id = e.killId();
    assertThat(e.database()).isEqualTo("WRITTEN");
    await(
        () ->
            !"RUNNING".equals(text(report(id), "deferred"))
                && !"NOT_STARTED".equals(text(report(id), "deferred")),
        Duration.ofSeconds(90),
        "the deferred pass to end");
    tickUntil(() -> attempts() >= 80L, Duration.ofSeconds(90), "the later revocation retries");
    for (int i = 0; i < 5; i++) {
      rig.coordinator.flushPending();
      Thread.sleep(300);
    }
    assertThat(attempts()).as("60 in the deferred pass, then exactly 20").isEqualTo(80L);
    assertThat(step(id, "revocation")).isEqualTo("EXHAUSTED");
    assertThat(text(report(id), "deferred")).isEqualTo("INCOMPLETE_REVOCATION_EXHAUSTED");
    assertThat(events(id, "AUTHORITY_REVOKED")).isZero();
    assertHaltedOnce(id);
    DispatchResult r = h.dispatcher().dispatch(c.order());
    assertThat(r).isInstanceOf(DispatchResult.Refused.class);
    assertThat(((DispatchResult.Refused) r).reason())
        .isIn(DispatchRefusal.KILLED, DispatchRefusal.GRANT_NOT_CURRENT);
    assertThat(h.refunds(orders.get(0))).isEmpty();
  }

  private long attempts() throws Exception {
    return (Long)
        h.world.single(
            "select case when is_called then last_value else 0 end"
                + " from fuzegate.test_kcr_revocations");
  }
}
