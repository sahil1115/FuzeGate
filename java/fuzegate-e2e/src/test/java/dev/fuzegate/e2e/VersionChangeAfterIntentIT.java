package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.broker.intent.DispatchRecovery;
import dev.fuzegate.contracts.model.ExecutionOutcome;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.control.human.HumanDirectory.HumanPrincipal;
import dev.fuzegate.control.human.MfaAssurance;
import dev.fuzegate.control.human.VerifiedHuman;
import dev.fuzegate.control.store.Transactions;
import dev.fuzegate.control.task.AuthorityInvalidation;
import dev.fuzegate.control.task.TaskAdministration;
import dev.fuzegate.domain.evidence.EvidenceChain;
import dev.fuzegate.domain.evidence.EvidenceRecord;
import dev.fuzegate.domain.task.admin.TaskFixture;
import dev.fuzegate.e2e.DispatchHarness.Committed;
import dev.fuzegate.e2e.DispatchHarness.SqlClaim;
import dev.fuzegate.executor.dispatch.DispatchRefusal;
import dev.fuzegate.executor.dispatch.DispatchResult;
import dev.fuzegate.testing.DbRole;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Checkpoint C1: publishing a new contract version after Phase 9 intents exist (AT-TASK-25,
 * TINV-08, TINV-11, AT-INTENT-03). The real task administration publishes a narrowing while one
 * refund has succeeded, one is fenced (its request may have left) and one is committed but not yet
 * claimed. The new version voids the unexecuted authority only: the committed intent is never
 * dispatched and is cancelled with its reservation released; the fenced one becomes UNKNOWN with
 * its reservation held; the succeeded one, its provider record, its ledger entry and every budget
 * account are untouched; history only grows and the evidence stream before the change is an exact
 * prefix of the stream after it. Nothing claims a dispatched effect was undone.
 */
@Tag("AT-TASK-25")
@Tag("TINV-08")
@Tag("TINV-11")
@Tag("AT-INTENT-03")
class VersionChangeAfterIntentIT {

  private DispatchHarness h;

  @AfterEach
  void close() throws Exception {
    if (h != null) {
      h.close();
    }
  }

  private static HumanPrincipal alice() {
    return new HumanPrincipal(
        new TenantId(B2World.TENANT),
        new PrincipalId(DispatchHarness.ALICE),
        new VerifiedHuman(
            DispatchHarness.ISSUER,
            "sub-alice",
            Instant.now().minusSeconds(10),
            MfaAssurance.DEVELOPMENT_SIMULATED,
            Instant.now().plusSeconds(300)));
  }

  @Test
  void aNewVersionVoidsOnlyUnexecutedAuthorityAndUndoesNothing() throws Exception {
    h = new DispatchHarness("c1_version", true);
    h.world.owner(
        "insert into fuzegate.control_roles (tenant_id, principal_id, role, operation)"
            + " values (?, ?, 'TASK_CHANGE_REVIEWER', '-')",
        B2World.TENANT,
        DispatchHarness.ALICE);
    for (String op : List.of("refund.create", "support.read")) {
      h.world.owner(
          "insert into fuzegate.principal_operation_grants (tenant_id, principal_id, operation)"
              + " values (?, ?, ?) on conflict do nothing",
          B2World.TENANT,
          TaskFixture.INITIATOR.value(),
          op);
      h.world.owner(
          "insert into fuzegate.workload_operation_grants (tenant_id, workload_id, operation)"
              + " values (?, 'wl-support-agent', ?) on conflict do nothing",
          B2World.TENANT,
          op);
    }
    List<String> orders = h.world.orders(4, 9_000, DispatchHarness.CUSTOMER);
    TaskContract task = h.task(orders);

    // Succeeded: committed, claimed, fenced, sent and recorded by the real worker.
    Committed done = h.committed(task, orders.get(0), 2_000, true);
    List<DispatchResult> first = h.dispatcher().dispatchDue(10);
    assertThat(first).hasSize(1).first().isInstanceOf(DispatchResult.Dispatched.class);
    // Fenced by a worker that then stopped: the request may have left.
    Committed fenced = h.committed(task, orders.get(1), 2_000, false);
    String fencedIntent = fenced.order().intent().id().value();
    SqlClaim claim = h.sqlClaim(fencedIntent, "worker-c1-stopped");
    assertThat(h.sqlFence(fenced.ready(), claim)).isEqualTo("FENCED");
    // Committed, never claimed.
    Committed waiting = h.committed(task, orders.get(2), 2_000, true);
    String waitingIntent = waiting.order().intent().id().value();

    List<EvidenceRecord> streamBefore = h.stream(task);
    List<Map<String, Object>> accountsBefore =
        h.world.query(
            "select account_id, limit_amount, reserved_amount, consumed_amount"
                + " from fuzegate.budget_accounts order by account_id");
    List<Map<String, Object>> ledgerBefore =
        h.world.query(
            "select to_jsonb(l)::text as row from fuzegate.side_effect_ledger l order by action_id");
    List<Map<String, Object>> historyBefore =
        h.world.query(
            "select action_id, seq, from_state, to_state, actor, reason_code"
                + " from fuzegate.action_state_history order by action_id, seq");
    String doneState = h.actionState(done.actionId());
    assertThat(doneState).isEqualTo(ExecutionOutcome.SUCCEEDED.wire());

    // The reviewer narrows the task (drops the fourth order): version 2, published at once.
    TaskContract narrower =
        TaskFixture.contract(
            TaskFixture.template(new TenantId(B2World.TENANT)),
            task.taskId(),
            2,
            task.tenant(),
            orders.subList(0, 3),
            // Lower ceilings, inside the reviewed template's bounds (the harness task was
            // provisioned with wider ones): still a narrowing.
            TaskFixture.ceilings(20_000, 10_000, 5),
            task.validity().notBefore(),
            Duration.between(task.validity().notBefore(), task.validity().expiresAt()).toSeconds(),
            task.provenance().createdBy(),
            DispatchHarness.CUSTOMER);
    TaskAdministration tasks =
        new TaskAdministration(
            new Transactions(h.world.dataSource(DbRole.CONTROL)),
            new TaskAdministration.Settings(Duration.ofHours(1)));
    TaskAdministration.ChangeResult change =
        tasks.proposeChange(alice(), task.taskId().value(), narrower, "C1_NARROW");
    assertThat(change.status()).isEqualTo("PUBLISHED");
    AuthorityInvalidation.Report report = change.invalidation().orElseThrow();
    // Two grants were already claimed by durable attempts (the succeeded and the waiting refund):
    // counted for reconciliation, not revoked and not "undone".
    assertThat(report.claimedAttempts()).isEqualTo(2);
    assertThat(report.revokedGrants()).isZero();

    // Budgets, ledger and history are exactly as before the change.
    assertThat(
            h.world.query(
                "select account_id, limit_amount, reserved_amount, consumed_amount"
                    + " from fuzegate.budget_accounts order by account_id"))
        .isEqualTo(accountsBefore);
    assertThat(
            h.world.query(
                "select to_jsonb(l)::text as row from fuzegate.side_effect_ledger l order by action_id"))
        .isEqualTo(ledgerBefore);

    // The committed intent can no longer be dispatched ...
    List<DispatchResult> after = h.dispatcher().dispatchDue(10);
    assertThat(after).hasSize(1);
    assertThat(((DispatchResult.Refused) after.get(0)).reason())
        .isEqualTo(DispatchRefusal.TASK_STALE);
    assertThat(h.refunds(waiting.orderId())).isEmpty();
    // ... recovery cancels it (never fenced, so never sent) and releases its reservation.
    DispatchRecovery recovery = h.recovery();
    assertThat(recovery.recover(waitingIntent)).isEqualTo(DispatchRecovery.Outcome.ABANDONED);
    assertThat(h.actionState(waiting.actionId())).isEqualTo("CANCELLED");
    assertThat(h.world.reservationState(waiting.actionId())).isEqualTo("RELEASED");
    // The fenced one is UNKNOWN once its worker's lease lapses, its reservation held.
    h.expireLease(fencedIntent);
    assertThat(recovery.recover(fencedIntent)).isEqualTo(DispatchRecovery.Outcome.MARKED_UNKNOWN);
    assertThat(h.actionState(fenced.actionId())).isEqualTo("UNKNOWN");
    assertThat(h.world.reservationState(fenced.actionId())).isEqualTo("HELD_UNKNOWN");
    // The succeeded refund is untouched: state, provider record and ledger entry.
    assertThat(h.actionState(done.actionId())).isEqualTo(doneState);
    assertThat(h.refunds(done.orderId())).hasSize(1);
    assertThat(h.refunds(fenced.orderId())).isEmpty();
    assertThat(
            h.world.single(
                "select count(*) from fuzegate.side_effect_ledger where action_id = ?",
                done.actionId()))
        .isEqualTo(1L);
    // A final drain and sweep send nothing more.
    h.dispatcher().dispatchDue(10);
    recovery.sweep(10);
    assertThat(h.refunds(done.orderId())).hasSize(1);
    assertThat(h.refunds(fenced.orderId())).isEmpty();
    assertThat(h.refunds(waiting.orderId())).isEmpty();

    // History only grew; the evidence before the change is an exact prefix of the stream after.
    List<Map<String, Object>> historyAfter =
        h.world.query(
            "select action_id, seq, from_state, to_state, actor, reason_code"
                + " from fuzegate.action_state_history order by action_id, seq");
    assertThat(historyAfter).containsAll(historyBefore);
    assertThat(historyAfter.size()).isGreaterThan(historyBefore.size());
    List<EvidenceRecord> streamAfter = h.stream(task);
    assertThat(streamAfter.subList(0, streamBefore.size())).isEqualTo(streamBefore);
    assertThat(streamAfter.stream().map(EvidenceRecord::recordType))
        .contains("TASK_VERSION_RECORDED", "TASK_VERSION_CHANGED");
    assertThat(EvidenceChain.verify(streamAfter)).isInstanceOf(EvidenceChain.Valid.class);
    h.world.evidence(
        "c1-version-after-intent",
        Map.of(
            "report", report.toString(),
            "succeeded", h.snapshot(done.ready()),
            "fenced", h.snapshot(fenced.ready()),
            "waiting", h.snapshot(waiting.ready()),
            "evidence_before", streamBefore.size(),
            "evidence_after", streamAfter.size()));
  }
}
