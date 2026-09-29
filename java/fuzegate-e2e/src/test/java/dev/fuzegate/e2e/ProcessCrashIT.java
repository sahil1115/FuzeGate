package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.broker.intent.DispatchRecovery;
import dev.fuzegate.broker.intent.IntentCommitter;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.e2e.DispatchHarness.Pending;
import dev.fuzegate.e2e.DispatchHarness.Ready;
import dev.fuzegate.executor.dispatch.DispatchResult;
import dev.fuzegate.executor.dispatch.RefundDispatcher;
import dev.fuzegate.identity.grant.GrantSigning;
import dev.fuzegate.testing.DbRole;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Checkpoint C2, AT-INTENT-03 with real process crashes: a separate JVM runs one production step
 * (the ledger reservation, the claim-first grant claim, the atomic dispatch-ready commit, the
 * executor's outbox claim, the executor's provider submission) and is killed at the commit boundary
 * before and after it. The database then holds exactly what committed; recovery takes the only step
 * ADR-0014 allows; a live worker finishes what may still be dispatched. Nothing is sent twice,
 * nothing uncertain is released, and each provider record correlates with the committed downstream
 * key.
 */
@Tag("AT-INTENT-03")
@Tag("INV-08")
@Tag("ADV-15")
class ProcessCrashIT {

  private static final String CUSTOMER = DispatchHarness.CUSTOMER;

  private DispatchHarness h;

  @AfterEach
  void close() throws Exception {
    if (h != null) {
      h.close();
    }
  }

  /** Starts a child JVM, waits until it reports {@code AT <step> <point>}, then kills it. */
  private List<String> crash(
      Class<?> main, DbRole role, String passwordVariable, String expect, List<String> args)
      throws Exception {
    String java =
        ProcessHandle.current()
            .info()
            .command()
            .orElse(Path.of(System.getProperty("java.home"), "bin", "java").toString());
    List<String> command = new ArrayList<>(List.of(java, "-Xmx160m", "-cp"));
    command.add(System.getProperty("java.class.path"));
    command.add(main.getName());
    command.addAll(args);
    ProcessBuilder builder = new ProcessBuilder(command);
    builder.environment().put(passwordVariable, h.world.p.db.password(role));
    builder.redirectErrorStream(true);
    Process child = builder.start();
    List<String> output = new ArrayList<>();
    try (BufferedReader out =
        new BufferedReader(new InputStreamReader(child.getInputStream(), StandardCharsets.UTF_8))) {
      long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(120);
      String line;
      while (System.nanoTime() < deadline && (line = out.readLine()) != null) {
        if (line.startsWith("AT ") || line.startsWith("DONE")) {
          output.add(line);
        }
        if (line.equals(expect)) {
          child.destroyForcibly(); // a real crash at the fault point
          break;
        }
      }
    } finally {
      child.destroyForcibly();
      child.waitFor(30, TimeUnit.SECONDS);
    }
    assertThat(output).as("child reached " + expect).contains(expect);
    return output;
  }

  private List<String> child(String step, String point, DbRole role, List<String> extra)
      throws Exception {
    List<String> args = new ArrayList<>();
    args.add(step);
    args.add(point);
    args.add(h.world.p.db.jdbcUrl(h.world.database));
    args.add(role.roleName());
    args.addAll(extra);
    return crash(
        DispatchCrashChild.class, role, "FG_C2_DB_PASSWORD", "AT " + step + " " + point, args);
  }

  private List<String> executorChild(String step, String point) throws Exception {
    return child(
        step,
        point,
        DbRole.EXECUTOR,
        List.of(
            DispatchHarness.EXECUTOR.value(),
            h.world.p.provider.baseUrl(),
            h.credentialFile.toString(),
            "grant-p8-k1",
            GrantSigning.encodePublic(h.grantKeys.getPublic())));
  }

  /** An approved refund at READY, not yet reserved. */
  private Pending approvedAtReady(TaskContract task, String order) throws Exception {
    Pending p = h.pending(task, order, 1_500);
    h.approve(p);
    h.worker.move(p.actionId(), "READY");
    return p;
  }

  private void drainOnce(Ready r, int expectedRefunds) throws Exception {
    RefundDispatcher live = h.dispatcher();
    List<DispatchResult> results = live.dispatchDue(10);
    if (expectedRefunds == 1) {
      assertThat(results).hasSize(1).allMatch(DispatchResult.Dispatched.class::isInstance);
    }
    assertThat(live.dispatchDue(10)).isEmpty();
    assertThat(h.refunds(DispatchHarness.orderOf(r))).hasSize(expectedRefunds);
    if (expectedRefunds == 1) {
      assertThat(h.refunds(DispatchHarness.orderOf(r)).get(0))
          .containsEntry("idempotency_key", r.prepared().downstream());
    }
  }

  @Test
  void aProcessKilledBeforeOrAfterEachCommitLeavesRecoverableStateAndNoSecondEffect()
      throws Exception {
    h = new DispatchHarness("c2_crash", true);
    List<String> orders = h.world.orders(10, 9_000, CUSTOMER);
    TaskContract first = h.task(orders.subList(0, 5));
    TaskContract second = h.task(orders.subList(5, 10));
    DispatchRecovery recovery = h.recovery();
    Map<String, Object> evidence = new LinkedHashMap<>();

    // 1-2. The ledger reservation (Checkpoint B2's child, now on an approved action).
    for (String point : List.of("BEFORE_COMMIT", "AFTER_COMMIT")) {
      String order = orders.get(point.equals("BEFORE_COMMIT") ? 0 : 1);
      Pending p = approvedAtReady(first, order);
      Path action = Files.createTempFile("c2-action", ".json");
      Files.write(action, CanonicalJson.bytes(p.prepared().action().toJson()));
      List<String> out;
      try {
        out =
            crash(
                CrashChild.class,
                DbRole.BROKER,
                "FG_B2_DB_PASSWORD",
                "AT " + point,
                List.of(
                    h.world.p.db.jdbcUrl(h.world.database),
                    DbRole.BROKER.roleName(),
                    point,
                    action.toString(),
                    p.prepared().resolved().snapshot().recipient().value()));
      } finally {
        Files.deleteIfExists(action);
      }
      Map<String, Object> after = new LinkedHashMap<>();
      after.put("reservation_after_crash", h.world.reservationState(p.actionId()));
      after.put("action_after_crash", h.actionState(p.actionId()));
      if (point.equals("BEFORE_COMMIT")) {
        assertThat(h.world.reservationState(p.actionId())).isEqualTo("NONE");
        assertThat(h.actionState(p.actionId())).isEqualTo("READY");
        assertThat(h.worker.reserve(p.prepared())).isEmpty();
      } else {
        assertThat(h.world.reservationState(p.actionId())).isEqualTo("HELD");
        assertThat(h.actionState(p.actionId())).isEqualTo("RESERVED");
        assertThat(h.worker.reserve(p.prepared()))
            .hasValueSatisfying(
                a -> assertThat(a.stage()).isEqualTo(RefundWorker.Stage.ALREADY_RESERVED));
      }
      Ready r = h.reserved(p);
      assertThat(h.commit(r)).isEqualTo(new IntentCommitter.Committed(false));
      drainOnce(r, 1);
      after.put("child", out);
      after.put("final", h.snapshot(r));
      evidence.put("reservation-" + point, after);
    }

    // 3-4. The claim-first grant claim, for the attempt the commit will use.
    for (String point : List.of("BEFORE", "AFTER")) {
      String order = orders.get(point.equals("BEFORE") ? 2 : 3);
      Pending p = h.pending(first, order, 1_500);
      h.approve(p);
      Ready r = h.ready(p);
      String attempt = r.order().intent().id().value();
      List<String> out =
          child(
              "grant-claim",
              point,
              DbRole.BROKER,
              List.of(
                  r.grant().orElseThrow().value(),
                  r.grantPayload().orElseThrow().value(),
                  DispatchHarness.EXECUTOR.value(),
                  attempt));
      Map<String, Object> grant = h.grantOf(p.approvalId()).orElseThrow();
      if (point.equals("BEFORE")) {
        assertThat(grant.get("consumed_by_attempt_id")).isNull();
      } else {
        assertThat(grant).containsEntry("consumed_by_attempt_id", attempt);
        // Only the attempt that claimed it may use it.
        assertThat(h.claim(r, "att-other-" + p.actionId())).isEqualTo("GRANT_CONSUMED");
      }
      assertThat(h.commit(r)).isEqualTo(new IntentCommitter.Committed(false));
      drainOnce(r, 1);
      evidence.put(
          "grant-claim-" + point,
          Map.of(
              "child",
              out,
              "consumed_after_crash",
              String.valueOf(grant.get("consumed_by_attempt_id")),
              "final",
              h.snapshot(r)));
    }

    // 5-6. The atomic dispatch-ready commit.
    for (String point : List.of("BEFORE", "AFTER")) {
      String order = orders.get(point.equals("BEFORE") ? 4 : 5);
      Pending p = h.pending(point.equals("BEFORE") ? first : second, order, 1_500);
      h.approve(p);
      Ready r = h.ready(p);
      Path file = Files.createTempFile("c2-order", ".json");
      Files.write(file, CanonicalJson.bytes(r.order().toJson()));
      List<String> out;
      try {
        out =
            child(
                "intent-commit",
                point,
                DbRole.BROKER,
                List.of(file.toString(), r.grantPayload().orElseThrow().value()));
      } finally {
        Files.deleteIfExists(file);
      }
      long intents =
          h.world.single(
              "select count(*) from fuzegate.execution_intents where action_id = ?", p.actionId());
      if (point.equals("BEFORE")) {
        assertThat(intents).isZero();
        assertThat(h.outboxCount(p.actionId())).isZero();
        assertThat(h.grantOf(p.approvalId()).orElseThrow().get("consumed_by_attempt_id")).isNull();
        assertThat(h.actionState(p.actionId())).isEqualTo("RESERVED");
        assertThat(h.commit(r)).isEqualTo(new IntentCommitter.Committed(false));
      } else {
        assertThat(intents).isEqualTo(1);
        assertThat(h.outbox(r.order().intent().id().value())).containsEntry("status", "PENDING");
        assertThat(h.commit(r)).isEqualTo(new IntentCommitter.Committed(true));
      }
      drainOnce(r, 1);
      evidence.put(
          "intent-commit-" + point,
          Map.of("child", out, "intents_after_crash", intents, "final", h.snapshot(r)));
    }

    // 7-8. The executor's outbox claim.
    for (String point : List.of("BEFORE", "AFTER")) {
      String order = orders.get(point.equals("BEFORE") ? 6 : 7);
      Pending p = h.pending(second, order, 1_500);
      h.approve(p);
      Ready r = h.ready(p);
      assertThat(h.commit(r)).isEqualTo(new IntentCommitter.Committed(false));
      String intent = r.order().intent().id().value();
      List<String> out = executorChild("outbox-claim", point);
      Map<String, Object> entry = h.outbox(intent);
      if (point.equals("BEFORE")) {
        assertThat(entry).containsEntry("status", "PENDING").containsEntry("claim_token", 0L);
      } else {
        assertThat(entry).containsEntry("status", "CLAIMED").containsEntry("claim_token", 1L);
        String deadOwner = (String) entry.get("claim_owner");
        // A live worker cannot take the dead worker's live lease; recovery waits it out.
        assertThat(h.dispatcher().dispatchDue(10)).isEmpty();
        assertThat(recovery.recover(intent)).isEqualTo(DispatchRecovery.Outcome.LEASE_HELD);
        h.expireLease(intent);
        assertThat(recovery.recover(intent)).isEqualTo(DispatchRecovery.Outcome.REQUEUED);
        drainOnce(r, 1);
        // The dead worker's token can never fence.
        assertThat(h.sqlFence(r, new DispatchHarness.SqlClaim(intent, deadOwner, 1)))
            .isIn("CLAIM_STALE", "ALREADY_DISPATCHED");
      }
      if (point.equals("BEFORE")) {
        drainOnce(r, 1);
      }
      assertThat(h.refunds(order)).hasSize(1);
      evidence.put(
          "outbox-claim-" + point,
          Map.of("child", out, "entry_after_crash", entry.toString(), "final", h.snapshot(r)));
    }

    // 9-10. The provider submission: fenced but not sent; sent, answered, outcome not durable.
    for (String point : List.of("BEFORE", "AFTER")) {
      String order = orders.get(point.equals("BEFORE") ? 8 : 9);
      Pending p = h.pending(second, order, 1_500);
      h.approve(p);
      Ready r = h.ready(p);
      assertThat(h.commit(r)).isEqualTo(new IntentCommitter.Committed(false));
      String intent = r.order().intent().id().value();
      List<String> out = executorChild("provider-submit", point);
      int expected = point.equals("BEFORE") ? 0 : 1;
      assertThat(h.actionState(p.actionId())).isEqualTo("DISPATCHING");
      assertThat(h.refunds(order)).hasSize(expected);
      // Nobody can tell whether the request left: after the lease, UNKNOWN, held, never resent.
      assertThat(recovery.recover(intent)).isEqualTo(DispatchRecovery.Outcome.LEASE_HELD);
      h.expireLease(intent);
      assertThat(recovery.recover(intent)).isEqualTo(DispatchRecovery.Outcome.MARKED_UNKNOWN);
      assertThat(h.actionState(p.actionId())).isEqualTo("UNKNOWN");
      assertThat(h.world.reservationState(p.actionId())).isEqualTo("HELD_UNKNOWN");
      assertThat(h.dispatcher().dispatchDue(10)).isEmpty();
      assertThat(h.dispatcher().dispatch(r.order())).isInstanceOf(DispatchResult.Refused.class);
      recovery.sweep(20);
      assertThat(h.refunds(order)).hasSize(expected);
      if (expected == 1) {
        // Correlation for reconciliation (Phase 10): the provider's record carries the key the
        // intent committed and the evidence recorded.
        String key = (String) h.refunds(order).get(0).get("idempotency_key");
        assertThat(key).isEqualTo(p.prepared().downstream());
        assertThat(h.evidenceField(p.actionId(), "INTENT_COMMITTED", "provider_idempotency_key"))
            .isEqualTo(key);
      }
      evidence.put(
          "provider-submit-" + point,
          Map.of(
              "child", out, "provider_refunds", h.refunds(order).size(), "final", h.snapshot(r)));
    }

    // Nothing was ever sent twice: a last drain and sweep change no provider record.
    Map<String, Integer> refunds = new LinkedHashMap<>();
    for (String order : orders) {
      refunds.put(order, h.refunds(order).size());
    }
    assertThat(h.dispatcher().dispatchDue(20)).isEmpty();
    recovery.sweep(20);
    for (String order : orders) {
      assertThat(h.refunds(order)).as(order).hasSize(refunds.get(order));
    }
    assertThat(refunds.values().stream().mapToInt(Integer::intValue).sum()).isEqualTo(9);
    h.assertChainValid(first);
    h.assertChainValid(second);
    evidence.put("provider_refunds", refunds);
    h.world.evidence("process-crashes", evidence);
  }
}
