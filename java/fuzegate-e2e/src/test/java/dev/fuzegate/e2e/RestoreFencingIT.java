package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.broker.action.Reconciler;
import dev.fuzegate.broker.action.RecoveryHoldReconciler;
import dev.fuzegate.broker.action.RefundTransaction;
import dev.fuzegate.contracts.action.ActionProposal;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.IdempotencyKey;
import dev.fuzegate.contracts.model.RequestId;
import dev.fuzegate.contracts.model.TaskLifecycleState;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.evidence.CheckpointSigner;
import dev.fuzegate.evidence.EvidenceExporter;
import dev.fuzegate.evidence.EvidenceWitness;
import dev.fuzegate.evidence.LocalPayloadKeyProvider;
import dev.fuzegate.evidence.LocalWriteOnceSink;
import dev.fuzegate.evidence.TrustRootFile;
import dev.fuzegate.platform.metrics.SafeMetrics;
import dev.fuzegate.supervisor.recovery.RestoreFence;
import dev.fuzegate.testing.DbRole;
import dev.fuzegate.verifier.Crypto;
import dev.fuzegate.verifier.EvidenceVerifier;
import dev.fuzegate.verifier.TrustRoot;
import dev.fuzegate.verifier.WitnessState;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Phase 17 restore fencing (ADR-0023) on real PostgreSQL: a real {@code pg_dump} backup and {@code
 * pg_restore} of the harness database, the real approval service, broker transaction, executor
 * dispatcher and reconciler, the Phase 14 exporter, write-once destination and witness (local test
 * doubles), the customer verifier, and the synthetic provider's own records as the independent
 * effect record, which the restore does not touch.
 *
 * <p>The restore rolls the database back past an approval that was later dispatched, a refund made
 * entirely after the backup, a task revocation and a task completion, and leaves an UNKNOWN outcome
 * unknown. Nothing restored may revive authority or forget an effect.
 */
@Tag("AT-REC-01")
@Tag("GNG-11")
class RestoreFencingIT {

  @TempDir Path tmp;
  private TransactionHarness t;
  private ProviderProxy proxy;

  @AfterEach
  void close() throws Exception {
    if (proxy != null) {
      proxy.close();
    }
    if (t != null) {
      t.close();
    }
  }

  /** The Phase 14 evidence chain outside the database: exporter, destination and witness. */
  final class Evidence {
    final CheckpointSigner signer = CheckpointSigner.generate("fg-evidence-p17");
    final CheckpointSigner witnessKey = CheckpointSigner.generate("witness-p17-k1");
    final TrustRoot trust;
    final EvidenceWitness witness;
    final LocalWriteOnceSink sink;
    final EvidenceExporter exporter;

    Evidence(String name) {
      Instant now = Instant.now();
      byte[] trustBytes =
          TrustRootFile.bytes(
              B2World.TENANT,
              List.of(
                  new TrustRootFile.Entry(
                      signer,
                      "CHECKPOINT_SIGNER",
                      Optional.empty(),
                      now.minus(Duration.ofDays(1)),
                      now.plus(Duration.ofDays(1))),
                  new TrustRootFile.Entry(
                      witnessKey,
                      "WITNESS",
                      Optional.of("witness-p17"),
                      now.minus(Duration.ofDays(1)),
                      now.plus(Duration.ofDays(1)))));
      this.trust = TrustRoot.load(trustBytes, Crypto.sha256Hex(trustBytes));
      this.witness =
          new EvidenceWitness(
              "witness-p17",
              witnessKey,
              Map.of(B2World.TENANT, trust),
              tmp.resolve(name + "-witness"),
              Clock.systemUTC());
      this.sink =
          new LocalWriteOnceSink(
              tmp.resolve(name + "-export"), Duration.ofDays(30), Clock.systemUTC());
      this.exporter =
          new EvidenceExporter(
              () -> t.h.world.connect(DbRole.EVIDENCE),
              signer,
              sink,
              new LocalPayloadKeyProvider(tmp.resolve(name + "-keys")),
              Optional.of(witness),
              Clock.systemUTC(),
              50);
    }

    void export() throws SQLException {
      EvidenceExporter.Report report = exporter.exportTenant(B2World.TENANT);
      assertThat(report.ok()).as(report.toString()).isTrue();
    }

    byte[] state() {
      return witness.state(B2World.TENANT);
    }

    EvidenceVerifier.Verdict verify() {
      return EvidenceVerifier.verify(
              new EvidenceVerifier.Inputs(
                  sink.root(),
                  trust,
                  Optional.of(state()),
                  Optional.empty(),
                  Optional.empty(),
                  Instant.now()))
          .verdict();
    }
  }

  // ------------------------------------------------------------------------------ helpers

  private static ActionProposal proposal(TaskContract task, String order, long minor) {
    return new ActionProposal(
        new RequestId("req-" + UUID.randomUUID()),
        new IdempotencyKey("idem-" + UUID.randomUUID()),
        Optional.of(task.taskId()),
        RefundWorker.refund(order, minor),
        Optional.of("Customer reports a damaged item."));
  }

  private ActionId approved(TaskContract task, String order, long minor) throws SQLException {
    RefundTransaction.Outcome proposed =
        t.transaction.propose(TransactionHarness.run(), proposal(task, order, minor));
    assertThat(proposed.status()).as(String.valueOf(proposed)).isEqualTo(202);
    ActionId action = proposed.action().orElseThrow();
    assertThat(t.approve(action).statusCode()).isEqualTo(200);
    return action;
  }

  private ActionId succeeded(TaskContract task, String order, long minor) throws SQLException {
    ActionId action = approved(task, order, minor);
    assertThat(t.transaction.advance(action)).isEqualTo(RefundTransaction.Step.DISPATCH_REQUESTED);
    assertThat(t.state(action)).isEqualTo("SUCCEEDED");
    return action;
  }

  private ActionId unknown(TaskContract task, String order, long minor) throws Exception {
    proxy = new ProviderProxy(t.h.world.p.provider.baseUrl());
    proxy.writes = ProviderProxy.Mode.DROP_RESPONSE;
    t.executor.dispatcher =
        t.h.dispatcher(
            DispatchHarness.EXECUTOR,
            proxy.baseUrl(),
            t.h.credentials(t.h.credentialFile),
            null,
            Clock.systemUTC());
    ActionId action = approved(task, order, minor);
    t.transaction.advance(action);
    assertThat(t.state(action)).isEqualTo("UNKNOWN");
    t.executor.dispatcher = t.h.dispatcher();
    return action;
  }

  private String order() throws SQLException {
    return t.orders(1, 10_000).getFirst();
  }

  private String lifecycle(TaskContract task) throws SQLException {
    return (String)
        t.h
            .world
            .query(
                "select lifecycle_state from fuzegate.tasks where task_id = ?",
                task.taskId().value())
            .getFirst()
            .get("lifecycle_state");
  }

  private long refunds(String order) {
    return t.providerRefunds(order).size();
  }

  private String approvalOf(ActionId action) throws SQLException {
    return t.store.latestApproval(action).orElseThrow().approvalId();
  }

  private String asBroker(String sql, Object... args) throws SQLException {
    try (Connection c = t.h.world.connect(DbRole.BROKER);
        PreparedStatement s = c.prepareStatement(sql)) {
      for (int i = 0; i < args.length; i++) {
        s.setObject(i + 1, args[i]);
      }
      try (ResultSet r = s.executeQuery()) {
        return r.next() ? r.getString(1) : null;
      }
    }
  }

  private RestoreFence fence() {
    return new RestoreFence(t.h.world.dataSource(DbRole.SUPERVISOR), Clock.systemUTC());
  }

  private void restore(String label) throws SQLException {
    t.h.world.p.db.restore(t.h.world.database, label);
  }

  // ------------------------------------------------------------------------------ tests

  @Test
  @Tag("AT-REC-08")
  @Tag("FS-06")
  void missingAuthorityEvidenceNeverMakesAKnownRestoreSafe() throws Exception {
    t = new TransactionHarness("repair_missing_evidence");
    RestoreRepairEvidence.record(t.h.world);
    t.aliceActivates();
    String order = order();
    TaskContract task = t.task(List.of(order), Duration.ofDays(2), false);
    Evidence ev = new Evidence("lost");
    ev.export();
    byte[] oldWitness = ev.state();
    t.h.world.p.db.backup(t.h.world.database, "repair_missing");
    KillPathIT.engage(t.h, "kill-lost", B2World.TENANT);
    restore("repair_missing");
    RestoreFence fence = fence();
    long epoch =
        fence.declare(
            "op-repair",
            "KNOWN_RESTORE",
            RestoreFence.witnessedHeads(oldWitness, ev.trust),
            Duration.ofSeconds(1));
    assertThat(fence.status().journalState()).isEqualTo("CURRENT");
    assertThatThrownBy(() -> RestoreFence.witnessedHeads(new byte[0], ev.trust))
        .isInstanceOf(RuntimeException.class);
    assertThat(
            fence.continueJournal(
                epoch, tmp.resolve("unavailable-export"), ev.trust, oldWitness, "op-repair"))
        .startsWith("EXPORT_NOT_VERIFIED_");
    assertThat(SdkWorld.map(fence.resetAuthority(epoch, "op-repair")).get("status"))
        .isEqualTo("RESET");
    assertThat(fence.lift(epoch, "op-repair")).isEqualTo("AUTHORITY_FRESHNESS_UNPROVEN");
    assertThatThrownBy(() -> t.resume(task)).isInstanceOf(RuntimeException.class);
    assertThat(t.providerRefunds(order)).isEmpty();
    assertThat(fence.status().state()).isEqualTo("FENCED");
  }

  @ParameterizedTest
  @ValueSource(strings = {"TENANT_MIRRORED", "TENANT_UNMIRRORED", "RUN_UNMIRRORED"})
  @Tag("AT-REC-06")
  @Tag("INV-10")
  void lostKillAuthorityCannotBeRecoveredByOrdinaryTaskResume(String scenario) throws Exception {
    t = new TransactionHarness("repair_" + scenario.toLowerCase(java.util.Locale.ROOT));
    RestoreRepairEvidence.record(t.h.world);
    t.aliceActivates();
    Evidence ev = new Evidence("kill");
    String order = order();
    TaskContract task = t.task(List.of(order), Duration.ofDays(2), false);
    ev.export();
    t.h.world.p.db.backup(t.h.world.database, "repair_kill");
    try (Connection c = t.h.world.connect(DbRole.SUPERVISOR)) {
      Map<String, Object> killed =
          scenario.startsWith("RUN")
              ? KillPathIT.row(
                  c,
                  "select * from fuzegate.engage_run_kill(?, ?, ?, 'op-repair', 'REPAIR_KILL', now())",
                  "kill-repair",
                  B2World.TENANT,
                  DispatchHarness.RUN)
              : KillPathIT.engage(t.h, "kill-repair", B2World.TENANT);
      assertThat(killed.get("outcome")).isEqualTo("ENGAGED");
      if (scenario.equals("TENANT_MIRRORED")) {
        B2World.exec(c, "select fuzegate.mirror_containment_evidence(100)");
        ev.export();
      } else {
        assertThat(
                t.h.world.single(
                    "select count(*) from fuzegate.containment_events where evidence_mirrored_at is null"))
            .isPositive();
      }
    }
    byte[] witnessed = ev.state();
    restore("repair_kill");
    // The restored rows actually lost the kill. They are not a freshness oracle.
    assertThat(
            t.h.world.query(
                "select state, generation from fuzegate.kill_switches where tenant_id = ?",
                B2World.TENANT))
        .singleElement()
        .satisfies(
            row -> assertThat(row).containsEntry("state", "LIVE").containsEntry("generation", 0L));
    assertThat(
            t.h.world.query(
                "select status from fuzegate.runs where run_id = ?", DispatchHarness.RUN))
        .singleElement()
        .satisfies(row -> assertThat(row.get("status")).isEqualTo("ACTIVE"));
    RestoreFence fence = fence();
    var heads = RestoreFence.witnessedHeads(witnessed, ev.trust);
    long epoch = fence.declare("op-repair", "KNOWN_RESTORE", heads, Duration.ofSeconds(1));
    if (fence.position(heads) != RestoreFence.Position.CURRENT) {
      assertThat(fence.continueJournal(epoch, ev.sink.root(), ev.trust, witnessed, "op-repair"))
          .isEqualTo("CONTINUED");
    }
    assertThat(SdkWorld.map(fence.resetAuthority(epoch, "op-repair")).get("status"))
        .isEqualTo("RESET");
    String lift = fence.lift(epoch, "op-repair");
    boolean resumed;
    try {
      t.resume(task);
      resumed = true;
    } catch (RuntimeException denied) {
      resumed = false;
    }
    t.h.renewLeases();
    if (resumed) {
      succeeded(task, order, 1_000);
    }
    t.h.world.evidence(
        "restore-kill-authority",
        Map.of(
            "scenario",
            scenario,
            "lift",
            lift,
            "resumed",
            resumed,
            "kill",
            t.h.world.query("select * from fuzegate.kill_switches"),
            "leases",
            t.h.world.query("select * from fuzegate.kill_leases"),
            "provider",
            t.providerRefunds(order)));
    assertThat(lift).isEqualTo("AUTHORITY_FRESHNESS_UNPROVEN");
    assertThat(resumed).isFalse();
    assertThat(lifecycle(task)).isEqualTo("PAUSED");
    assertThat(fence.status().state()).isEqualTo("FENCED");
    assertThat(t.h.world.single("select count(*) from fuzegate.reservations")).isZero();
    assertThat(t.h.world.single("select count(*) from fuzegate.actions where state = 'UNKNOWN'"))
        .isZero();
    assertThat(t.executor.dispatches.get()).isZero();
    assertThat(t.providerRefunds(order)).isEmpty();
  }

  /**
   * The restored database is behind the witnessed head, so the fence goes up: the restored,
   * approved action's grant cannot be claimed and no new work is recorded. Recovery continues the
   * journal from the verified export (byte for byte), re-applies what the world last saw (the
   * revoked and completed tasks stay terminal), pauses the remaining task, voids old approvals and
   * grants, and holds every action that may have had an effect; the provider's own records resolve
   * the holds (the approved action and the refund made entirely after the backup are confirmed, not
   * sent again), and the restored UNKNOWN outcome is not cleared: the ordinary reconciler settles
   * it. V18 retains the fence because current kill/policy authority is still unproven. Ordinary
   * human resume is refused, the budget is not reset, and the continued chain still verifies to the
   * witnessed head. Legitimate reopening remains explicitly BLOCKED.
   */
  @Test
  @Tag("AT-REC-02")
  @Tag("TINV-07")
  @Tag("TINV-09")
  @Tag("INV-08")
  void aRestoredDatabaseIsFencedCannotReviveAuthorityAndRecoversFromExportAndProvider()
      throws Exception {
    t = new TransactionHarness("p17_restore");
    RestoreRepairEvidence.record(t.h.world);
    t.aliceActivates();
    Evidence ev = new Evidence("a");
    List<String> o = new ArrayList<>();
    for (int i = 0; i < 7; i++) {
      o.add(order());
    }
    TaskContract t1 =
        t.task(o, Duration.ofDays(2), false); // 20 000 total, 10 000 single, 5 effects
    TaskContract t2 = t.task(List.of(order()), Duration.ofDays(2), false);
    TaskContract t3 = t.task(List.of(order()), Duration.ofDays(2), false);

    // Before the backup: one refund, one UNKNOWN outcome and two approved refunds not yet
    // dispatched (all below the pilot's 50.00 dual-control threshold, so one approver suffices).
    ActionId a0 = succeeded(t1, o.get(0), 3_000);
    ActionId a5 = unknown(t1, o.get(4), 2_000);
    ActionId a1 = approved(t1, o.get(1), 4_000);
    ActionId a7 = approved(t1, o.get(6), 1_000);
    ev.export();
    t.h.world.p.db.backup(t.h.world.database, "p17_restore");

    // After the backup (all of this the restore loses): a1 is dispatched, a2 is made from scratch,
    // t2 is revoked and t3 completed; the export and the witness see it. a7 is never dispatched.
    assertThat(t.transaction.advance(a1)).isEqualTo(RefundTransaction.Step.DISPATCH_REQUESTED);
    assertThat(t.state(a1)).isEqualTo("SUCCEEDED");
    ActionId a2 = succeeded(t1, o.get(2), 4_000);
    t.admin()
        .transition(
            DispatchHarness.alice(), t2.taskId().value(), TaskLifecycleState.REVOKED, "P17_REVOKE");
    t.admin()
        .transition(
            DispatchHarness.alice(), t3.taskId().value(), TaskLifecycleState.COMPLETED, "P17_DONE");
    ev.export();
    byte[] witnessed = ev.state();
    int dispatches = t.executor.dispatches.get();
    assertThat(List.of(refunds(o.get(0)), refunds(o.get(1)), refunds(o.get(2)), refunds(o.get(4))))
        .containsOnly(1L);

    restore("p17_restore");
    assertThat(t.state(a1)).as("restored before its dispatch").isEqualTo("AWAITING_APPROVAL");
    assertThat(t.state(a5)).isEqualTo("UNKNOWN");
    assertThat(t.h.world.query("select 1 from fuzegate.actions where action_id = ?", a2.value()))
        .as("made entirely after the backup")
        .isEmpty();
    assertThat(List.of(lifecycle(t2), lifecycle(t3))).containsOnly("ACTIVE");

    // Detection against the witness's signed heads (the external high-water mark), and the fence.
    RestoreFence fence = fence();
    List<WitnessState.Head> heads = RestoreFence.witnessedHeads(witnessed, ev.trust);
    assertThat(fence.position(heads)).isEqualTo(RestoreFence.Position.BEHIND);
    long epoch = fence.checkAndDeclare(heads, "op-p17", Duration.ofSeconds(1)).orElseThrow();
    RestoreFence.Status fenced = fence.status();
    assertThat(fenced.state()).isEqualTo("FENCED");
    assertThat(fenced.journalState()).isEqualTo("BEHIND");
    assertThat(fenced.openHolds()).isEqualTo(3); // a1, a5 and a7

    // While fenced: the database refuses to move the restored approved action (it is held, and
    // nothing may be recorded on a journal behind its witnessed head), the broker moves nothing, a
    // new proposal records nothing, and the provider sees nothing new.
    assertThatThrownBy(
            () ->
                t.store.move(
                    a1,
                    dev.fuzegate.contracts.model.ActionState.AWAITING_APPROVAL,
                    dev.fuzegate.contracts.model.ActionState.READY,
                    "P17_TRY"))
        .hasMessageContaining("FG-RECOVERY");
    try {
      t.transaction.advance(a1);
    } catch (SQLException | RuntimeException refused) {
      // refused by the database: expected
    }
    boolean recorded;
    try {
      recorded =
          t.transaction.propose(TransactionHarness.run(), proposal(t1, o.get(3), 1_000)).status()
              < 400;
    } catch (SQLException | RuntimeException refused) {
      recorded = false;
    }
    assertThat(recorded).as("no new proposal is accepted while fenced").isFalse();
    assertThat(t.executor.dispatches.get()).isEqualTo(dispatches);
    assertThat(refunds(o.get(1))).isEqualTo(1);
    assertThat(refunds(o.get(3))).isZero();
    assertThat(fence.lift(epoch, "op-p17")).isEqualTo("JOURNAL_NOT_CONTINUED");

    // Recovery 1: the journal continues from the verified export, byte for byte.
    assertThat(fence.continueJournal(epoch, ev.sink.root(), ev.trust, witnessed, "op-p17"))
        .isEqualTo("CONTINUED");
    assertThat(fence.position(heads)).isEqualTo(RestoreFence.Position.CURRENT);
    assertThat(fence.lift(epoch, "op-p17")).isEqualTo("AUTHORITY_NOT_RESET");

    // Recovery 2: authority is reset from what the journal last recorded.
    Map<String, Object> reset = SdkWorld.map(fence.resetAuthority(epoch, "op-p17"));
    assertThat(reset.get("status")).isEqualTo("RESET");
    assertThat(((Number) reset.get("terminal_reapplied")).intValue()).isEqualTo(2);
    assertThat(((Number) reset.get("exported_intents_held")).intValue()).isEqualTo(1); // a2
    // a7's approval and grant are void; a1's are left as the journal recorded them (consumed).
    assertThat(((Number) reset.get("approvals_invalidated")).intValue()).isEqualTo(1);
    assertThat(((Number) reset.get("grants_revoked")).intValue()).isEqualTo(1);
    assertThat(lifecycle(t1)).isEqualTo("PAUSED");
    assertThat(lifecycle(t2)).isEqualTo("REVOKED");
    assertThat(lifecycle(t3)).isEqualTo("COMPLETED");
    assertThat(t.h.grantOf(approvalOf(a7)).orElseThrow().get("revoked_at")).isNotNull();
    assertThat(t.h.grantOf(approvalOf(a1)).orElseThrow().get("revoked_at")).isNull();
    assertThatThrownBy(() -> t.resume(t3))
        .as("a completed task is never revived")
        .isInstanceOf(RuntimeException.class);
    assertThat(fence.lift(epoch, "op-p17")).isEqualTo("HOLDS_OPEN");

    // Recovery 3: the provider's own records resolve the holds; nothing is sent.
    SafeMetrics metrics = new SafeMetrics();
    RecoveryHoldReconciler holds =
        new RecoveryHoldReconciler(
            t.h.world.dataSource(DbRole.BROKER), t.executor, t.store, metrics);
    // "Not found" counts as no effect only after the absence window (1 s here) has passed.
    Thread.sleep(1_100);
    RecoveryHoldReconciler.Pass pass = holds.sweep(10);
    assertThat(pass.confirmed()).as(String.valueOf(pass)).isEqualTo(2); // a1 and a2
    assertThat(pass.noEffect()).as("a7: the provider holds nothing for its key").isEqualTo(1);
    assertThat(t.state(a5)).as("the restore did not clear UNKNOWN").isEqualTo("UNKNOWN");
    assertThat(fence.lift(epoch, "op-p17")).isEqualTo("HOLDS_OPEN");
    t.settlement.settleDue(10); // the ledger step moves the UNKNOWN hold to its UNKNOWN form
    assertThat(t.reconciler.reconcile(a5)).isEqualTo(Reconciler.Result.RECONCILED_SUCCEEDED);
    assertThat(fence.status().openHolds()).isZero();
    assertThat(fence.lift(epoch, "op-p17")).isEqualTo("AUTHORITY_FRESHNESS_UNPROVEN");
    assertThat(t.executor.dispatches.get()).as("recovery sent nothing").isEqualTo(dispatches);
    assertThat(List.of(refunds(o.get(0)), refunds(o.get(1)), refunds(o.get(2)), refunds(o.get(4))))
        .containsOnly(1L);
    assertThat(refunds(o.get(6))).isZero();
    assertThat(
            t.h.world.query(
                "select accounting from fuzegate.recovered_effects where attribution = 'HELD_ACTION'"))
        .hasSize(2)
        .allSatisfy(r -> assertThat(r.get("accounting")).isEqualTo("CHARGED"));
    long charged =
        t.h.world.single(
            "select reserved_amount + consumed_amount from fuzegate.budget_accounts"
                + " where dimension = 'TASK' and dim_key = ? and unit = 'MONEY_MINOR_UNITS'",
            t1.taskId().value());
    assertThat(charged).as("3 000 + 2 000 + 4 000 + 4 000: nothing given back").isEqualTo(13_000);

    // V18: reconciliation is not proof of current kill or policy authority. Even an ordinary
    // authorized human resume cannot bypass the retained fence. The historical V17 liveness
    // expectation is deliberately withdrawn, not substituted with fabricated freshness evidence.
    assertThatThrownBy(() -> t.resume(t1)).isInstanceOf(RuntimeException.class);
    assertThat(lifecycle(t1)).isEqualTo("PAUSED");
    assertThat(fence.status().state()).isEqualTo("FENCED");
    assertThat(refunds(o.get(5))).isZero();
    assertThat(refunds(o.get(3))).isZero();
    assertThat(
            t.h.world.single(
                "select reserved_amount + consumed_amount from fuzegate.budget_accounts"
                    + " where dimension = 'TASK' and dim_key = ? and unit = 'MONEY_MINOR_UNITS'",
                t1.taskId().value()))
        .isEqualTo(charged);
    // The pre-restore action never runs again.
    try {
      t.transaction.advance(a1);
    } catch (SQLException | RuntimeException refused) {
      // refused by the database: expected
    }
    assertThat(refunds(o.get(1))).isEqualTo(1);
    assertThat(t.state(a1)).isEqualTo("AWAITING_APPROVAL");

    // The continued chain exports and verifies to the witnessed head (no fork at the witness).
    ev.export();
    assertThat(ev.verify()).isEqualTo(EvidenceVerifier.Verdict.VERIFIED_TO_WITNESSED_HEAD);
    Map<String, Object> summary = new LinkedHashMap<>();
    summary.put("reset", reset);
    summary.put("pass", pass.toString());
    summary.put("charged_task_money", charged);
    summary.put("actions", List.of(a0.value(), a1.value(), a2.value(), a5.value(), a7.value()));
    t.h.world.evidence("p17-restore-fencing", summary);
  }

  /**
   * Recovery fails closed. A truncated export does not verify to the witnessed head and is refused
   * (the journal stays behind, the fence up). A premature "no effect" is refused inside the absence
   * window. With the executor unreachable, holds stay open and the fence cannot lift. An effect the
   * provider shows and nothing accounts for blocks the lift even once every hold is resolved.
   */
  @Test
  @Tag("AT-REC-03")
  @Tag("GNG-11")
  void recoveryFailsClosedWithoutVerifiedEvidenceProviderAnswersOrExplainedEffects()
      throws Exception {
    t = new TransactionHarness("p17_restore_closed");
    RestoreRepairEvidence.record(t.h.world);
    t.aliceActivates();
    Evidence ev = new Evidence("b");
    List<String> o = List.of(order(), order());
    TaskContract task = t.task(o, Duration.ofDays(2), false);
    ActionId a1 = approved(task, o.get(0), 2_000);
    ActionId a3 = approved(task, o.get(1), 1_000);
    ev.export();
    t.h.world.p.db.backup(t.h.world.database, "p17_restore_closed");
    assertThat(t.transaction.advance(a1)).isEqualTo(RefundTransaction.Step.DISPATCH_REQUESTED);
    ev.export();
    byte[] witnessed = ev.state();
    restore("p17_restore_closed");

    RestoreFence fence = fence();
    List<WitnessState.Head> heads = RestoreFence.witnessedHeads(witnessed, ev.trust);
    long epoch = fence.declare("op-p17", "RESTORE_DECLARED", heads, Duration.ofSeconds(4));
    // A premature "no effect" is refused inside the absence window.
    assertThat(
            asBroker(
                "select fuzegate.recovery_resolve_hold(?, 'NO_EFFECT', null, null, null)",
                a3.value()))
        .isEqualTo("ABSENCE_NOT_CONCLUSIVE");

    // A truncated copy of the export (its last segment removed) is refused.
    Path truncated = tmp.resolve("truncated");
    copy(ev.sink.root(), truncated);
    Path last;
    try (Stream<Path> files = Files.walk(truncated)) {
      last =
          files
              .filter(p -> p.getFileName().toString().startsWith("segment-"))
              .filter(p -> p.toString().contains(task.taskId().value()))
              .max(Path::compareTo)
              .orElseThrow();
    }
    Files.delete(last);
    assertThat(fence.continueJournal(epoch, truncated, ev.trust, witnessed, "op-p17"))
        .startsWith("EXPORT_NOT_VERIFIED_");
    assertThat(fence.status().journalState()).isEqualTo("BEHIND");
    assertThat(fence.lift(epoch, "op-p17")).isEqualTo("JOURNAL_NOT_CONTINUED");

    assertThat(fence.continueJournal(epoch, ev.sink.root(), ev.trust, witnessed, "op-p17"))
        .isEqualTo("CONTINUED");
    assertThat(SdkWorld.map(fence.resetAuthority(epoch, "op-p17")).get("status"))
        .isEqualTo("RESET");

    // The executor cannot be reached: nothing is concluded, the fence stays up.
    RecoveryHoldReconciler holds =
        new RecoveryHoldReconciler(
            t.h.world.dataSource(DbRole.BROKER), t.executor, t.store, new SafeMetrics());
    t.executor.down = true;
    assertThat(holds.sweep(10).open()).isEqualTo(2);
    assertThat(fence.lift(epoch, "op-p17")).isEqualTo("HOLDS_OPEN");
    t.executor.down = false;

    // The provider's records settle both once the absence window has passed.
    Thread.sleep(4_500);
    RecoveryHoldReconciler.Pass pass = holds.sweep(10);
    assertThat(pass.confirmed()).isEqualTo(1); // a1
    assertThat(pass.noEffect()).isEqualTo(1); // a3: the provider holds nothing for its key
    // An effect in the provider's records that nothing accounts for blocks the lift.
    assertThat(
            fence.reportUnexplained(
                B2World.TENANT,
                "fgk-" + UUID.randomUUID().toString().replace("-", ""),
                "rf-p17-unexplained",
                700,
                "USD"))
        .isEqualTo("UNEXPLAINED");
    assertThat(fence.lift(epoch, "op-p17")).isEqualTo("UNEXPLAINED_EFFECTS");
    assertThat(fence.status().state()).isEqualTo("FENCED");
    assertThat(refunds(o.get(0))).isEqualTo(1);
    assertThat(refunds(o.get(1))).isZero();
  }

  /**
   * A restored database that has already written new records before anyone looked has diverged from
   * the witnessed chain: its next records differ from the exported ones. The fence goes up, the
   * export cannot be imported over the divergence (the import refuses the conflicting record and
   * rolls back), authority cannot be reset and the fence cannot lift: a human must decide.
   */
  @Test
  @Tag("AT-REC-04")
  void aDivergedJournalKeepsTheFenceUpUntilAHumanDecides() throws Exception {
    t = new TransactionHarness("p17_restore_fork");
    RestoreRepairEvidence.record(t.h.world);
    t.aliceActivates();
    Evidence ev = new Evidence("c");
    List<String> o = List.of(order(), order());
    TaskContract task = t.task(o, Duration.ofDays(2), false);
    ev.export();
    t.h.world.p.db.backup(t.h.world.database, "p17_restore_fork");
    succeeded(task, o.get(0), 1_000);
    ev.export();
    byte[] witnessed = ev.state();
    restore("p17_restore_fork");
    // Before anyone checks, the restored database records new work on the old chain.
    t.h.renewLeases();
    approved(task, o.get(1), 1_000);

    RestoreFence fence = fence();
    List<WitnessState.Head> heads = RestoreFence.witnessedHeads(witnessed, ev.trust);
    RestoreFence.Position position = fence.position(heads);
    assertThat(position).isNotEqualTo(RestoreFence.Position.CURRENT);
    long epoch = fence.checkAndDeclare(heads, "op-p17", Duration.ofSeconds(1)).orElseThrow();
    assertThat(fence.continueJournal(epoch, ev.sink.root(), ev.trust, witnessed, "op-p17"))
        .isIn("EXPORT_RECORD_CONFLICT", "NOT_BEHIND");
    assertThat(fence.status().journalState()).isIn("BEHIND", "FORKED");
    assertThat(SdkWorld.map(fence.resetAuthority(epoch, "op-p17")).get("status"))
        .isEqualTo("JOURNAL_NOT_CONTINUED");
    assertThat(fence.lift(epoch, "op-p17")).isEqualTo("JOURNAL_NOT_CONTINUED");
    assertThat(fence.status().state()).isEqualTo("FENCED");
    assertThat(refunds(o.get(1))).isZero();
  }

  private static void copy(Path from, Path to) throws java.io.IOException {
    try (Stream<Path> files = Files.walk(from)) {
      for (Path p : files.toList()) {
        Path target = to.resolve(from.relativize(p).toString());
        if (Files.isDirectory(p)) {
          Files.createDirectories(target);
        } else {
          Files.copy(p, target);
        }
      }
    }
  }
}
