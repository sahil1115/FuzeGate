package dev.fuzegate.executor.dispatch;

import static dev.fuzegate.executor.dispatch.DispatchFixture.NOW;
import static dev.fuzegate.executor.dispatch.DispatchFixture.PAYMENTS;
import static dev.fuzegate.executor.dispatch.DispatchFixture.SELF;
import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.adapters.payments.RefundAdapter;
import dev.fuzegate.contracts.action.ApprovalEnvelope;
import dev.fuzegate.contracts.action.ExecutionEnvelope;
import dev.fuzegate.contracts.action.ExecutionIntent;
import dev.fuzegate.contracts.action.MutableStateBinding;
import dev.fuzegate.contracts.action.ResourceVersion;
import dev.fuzegate.contracts.dispatch.DispatchOrder;
import dev.fuzegate.contracts.model.AdapterId;
import dev.fuzegate.contracts.model.DecisionOutcome;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.DestinationId;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.ExecutorId;
import dev.fuzegate.contracts.model.GrantId;
import dev.fuzegate.contracts.model.IdempotencyKey;
import dev.fuzegate.contracts.model.PolicyRef;
import dev.fuzegate.contracts.model.ReservationId;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.ResourceRef;
import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.domain.resolution.RegisteredDestination;
import dev.fuzegate.executor.dispatch.DurableState.ActionRow;
import dev.fuzegate.executor.dispatch.DurableState.AttemptRow;
import dev.fuzegate.executor.dispatch.DurableState.Binding;
import dev.fuzegate.executor.dispatch.DurableState.ContractRow;
import dev.fuzegate.executor.dispatch.DurableState.GrantRow;
import dev.fuzegate.executor.dispatch.DurableState.IdempotencyRow;
import dev.fuzegate.executor.dispatch.DurableState.ReservationRow;
import dev.fuzegate.executor.dispatch.DurableState.RunRow;
import dev.fuzegate.executor.dispatch.DurableState.TaskRow;
import dev.fuzegate.executor.kill.KillLiveness;
import dev.fuzegate.identity.grant.GrantVerifier;
import dev.fuzegate.identity.grant.SignedGrant;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Phase 8 envelope checks, one changed field at a time (AT-MED-01, AT-TASK-23..26, TINV-11/12,
 * INV-06): a consistent order passes, and changing any single durable prerequisite or envelope
 * field yields exactly the refusal for that field. Nothing here needs a provider: every refusal is
 * decided before the provider is contacted.
 */
@Tag("AT-MED-01")
@Tag("AT-TASK-23")
@Tag("TINV-12")
class ExecutionChecksTest {

  private static Optional<DispatchRefusal> durable(DispatchFixture f) {
    return ExecutionChecks.durable(f.order, f.state(), SELF).map(DispatchResult.Refused::reason);
  }

  private static void expect(
      boolean approval, Consumer<DispatchFixture> change, DispatchRefusal refusal) {
    DispatchFixture f = new DispatchFixture(approval);
    assertThat(durable(f)).as("fixture passes before the change").isEmpty();
    change.accept(f);
    assertThat(durable(f)).as(refusal.name()).contains(refusal);
  }

  private static void both(Consumer<DispatchFixture> change, DispatchRefusal refusal) {
    expect(true, change, refusal);
    expect(false, change, refusal);
  }

  @Test
  void consistentOrdersPassWithAndWithoutApproval() {
    assertThat(durable(new DispatchFixture(true))).isEmpty();
    assertThat(durable(new DispatchFixture(false))).isEmpty();
    DispatchFixture f = new DispatchFixture(true);
    assertThat(ExecutionChecks.envelope(f.order, SELF, RefundAdapter.ADAPTER, PAYMENTS, NOW))
        .isEmpty();
  }

  @Test
  @Tag("AT-TASK-23")
  void everyTamperedEnvelopeFieldIsRefusedAgainstTheDurableIntent() {
    List<UnaryOperator<ExecutionEnvelope>> tampers =
        List.of(
            e -> with(e, new ReservationId("rsv-other"), e.providerIdempotencyKey(), e.notAfter()),
            e ->
                with(e, e.reservation(), new IdempotencyKey("fgk-" + "0".repeat(32)), e.notAfter()),
            e -> with(e, e.reservation(), e.providerIdempotencyKey(), e.notAfter().plusSeconds(1)),
            e ->
                new ExecutionEnvelope(
                    e.actionId(),
                    e.actionDigest(),
                    e.tenant(),
                    e.task(),
                    new MutableStateBinding(
                        e.state().resourceVersions(),
                        e.state().policy(),
                        e.state().riskRevision(),
                        e.state().killGeneration() + 1,
                        e.state().taskLifecycleGeneration()),
                    e.executor(),
                    e.reservation(),
                    e.grant(),
                    e.approvalEnvelopeDigest(),
                    e.providerIdempotencyKey(),
                    e.notAfter()),
            e ->
                new ExecutionEnvelope(
                    e.actionId(),
                    e.actionDigest(),
                    e.tenant(),
                    e.task(),
                    new MutableStateBinding(
                        e.state().resourceVersions(),
                        e.state().policy(),
                        e.state().riskRevision(),
                        e.state().killGeneration(),
                        e.state().taskLifecycleGeneration() + 1),
                    e.executor(),
                    e.reservation(),
                    e.grant(),
                    e.approvalEnvelopeDigest(),
                    e.providerIdempotencyKey(),
                    e.notAfter()));
    for (UnaryOperator<ExecutionEnvelope> tamper : tampers) {
      DispatchFixture f = new DispatchFixture(true, tamper);
      assertThat(durable(f)).contains(DispatchRefusal.ENVELOPE_MISMATCH);
    }
    // Removing the grant from an approval-bound envelope (a prerequisite-free envelope) fails too.
    DispatchFixture stripped =
        new DispatchFixture(
            true,
            e ->
                new ExecutionEnvelope(
                    e.actionId(),
                    e.actionDigest(),
                    e.tenant(),
                    e.task(),
                    e.state(),
                    e.executor(),
                    e.reservation(),
                    Optional.empty(),
                    Optional.empty(),
                    e.providerIdempotencyKey(),
                    e.notAfter()));
    assertThat(durable(stripped)).contains(DispatchRefusal.ENVELOPE_MISMATCH);
    // The same envelope inside an intent that differs from the durable one (commit time, attempt
    // number): the committed bytes are what counts.
    DispatchFixture f = new DispatchFixture(true);
    for (ExecutionIntent presented :
        List.of(
            new ExecutionIntent(
                f.intent.id(),
                f.intent.envelope(),
                f.intent.envelopeDigest(),
                1,
                f.intent.committedAt().plusMillis(1)),
            new ExecutionIntent(
                f.intent.id(),
                f.intent.envelope(),
                f.intent.envelopeDigest(),
                2,
                f.intent.committedAt()))) {
      assertThat(
              ExecutionChecks.durable(new DispatchOrder(presented, f.action), f.state(), SELF)
                  .map(DispatchResult.Refused::reason))
          .contains(DispatchRefusal.ENVELOPE_MISMATCH);
    }
  }

  private static ExecutionEnvelope with(
      ExecutionEnvelope e, ReservationId reservation, IdempotencyKey key, Instant notAfter) {
    return new ExecutionEnvelope(
        e.actionId(),
        e.actionDigest(),
        e.tenant(),
        e.task(),
        e.state(),
        e.executor(),
        reservation,
        e.grant(),
        e.approvalEnvelopeDigest(),
        key,
        notAfter);
  }

  @Test
  @Tag("AT-MED-01")
  void everyMissingPrerequisiteIsRefused() {
    both(f -> f.intentRow = Optional.empty(), DispatchRefusal.PREREQUISITE_MISSING);
    both(f -> f.actionRow = Optional.empty(), DispatchRefusal.PREREQUISITE_MISSING);
    both(f -> f.task = Optional.empty(), DispatchRefusal.PREREQUISITE_MISSING);
    both(f -> f.contractRow = Optional.empty(), DispatchRefusal.PREREQUISITE_MISSING);
    both(f -> f.run = Optional.empty(), DispatchRefusal.PREREQUISITE_MISSING);
    both(f -> f.idempotency = Optional.empty(), DispatchRefusal.PREREQUISITE_MISSING);
    both(f -> f.reservation = Optional.empty(), DispatchRefusal.PREREQUISITE_MISSING);
    both(f -> f.decision = Optional.empty(), DispatchRefusal.AUTHORIZATION_MISSING);
    both(f -> f.activePolicy = Optional.empty(), DispatchRefusal.POLICY_UNAVAILABLE);
    expect(true, f -> f.grant = Optional.empty(), DispatchRefusal.PREREQUISITE_MISSING);
    expect(true, f -> f.attempt = Optional.empty(), DispatchRefusal.GRANT_NOT_CLAIMED_BY_ATTEMPT);
    // An action not yet at INTENT_COMMITTED has no committed intent to execute.
    both(f -> f.actionRow = action(f, "RESERVED"), DispatchRefusal.PREREQUISITE_MISSING);
  }

  private static Optional<ActionRow> action(DispatchFixture f, String state) {
    ActionRow a = f.actionRow.orElseThrow();
    return Optional.of(
        new ActionRow(
            a.tenant(),
            a.operation(),
            a.actionDigest(),
            a.binding(),
            state,
            a.requestDigest(),
            a.idempotencyKey()));
  }

  @Test
  void theActionMustBeTheDurableAction() {
    both(
        f -> {
          ActionRow a = f.actionRow.orElseThrow();
          f.actionRow =
              Optional.of(
                  new ActionRow(
                      a.tenant(),
                      a.operation(),
                      Optional.of("sha256:" + "4".repeat(64)),
                      a.binding(),
                      a.state(),
                      a.requestDigest(),
                      a.idempotencyKey()));
        },
        DispatchRefusal.ACTION_MISMATCH);
    both(
        f -> {
          ActionRow a = f.actionRow.orElseThrow();
          f.actionRow =
              Optional.of(
                  new ActionRow(
                      "tenant-other",
                      a.operation(),
                      a.actionDigest(),
                      a.binding(),
                      a.state(),
                      a.requestDigest(),
                      a.idempotencyKey()));
        },
        DispatchRefusal.ACTION_MISMATCH);
    // Replays of a dispatched action are refused before anything else is looked at.
    for (String state :
        List.of("DISPATCHING", "SUCCEEDED", "FAILED_NO_EFFECT", "UNKNOWN", "RECONCILED")) {
      both(f -> f.actionRow = action(f, state), DispatchRefusal.ALREADY_DISPATCHED);
    }
    both(f -> f.dispatchRecorded = true, DispatchRefusal.ALREADY_DISPATCHED);
  }

  @Test
  @Tag("AT-TASK-26")
  @Tag("TINV-04")
  void theTaskMustBeActiveAtTheBoundVersionAndGeneration() {
    for (String state : List.of("PAUSED", "COMPLETED", "EXPIRED", "REVOKED", "DRAFT")) {
      both(
          f -> f.task = Optional.of(new TaskRow("tenant-acme", state, 1, 2)),
          DispatchRefusal.TASK_NOT_ACTIVE);
    }
    // Pause then resume, or an amendment: the generation or version moved.
    both(
        f -> f.task = Optional.of(new TaskRow("tenant-acme", "ACTIVE", 1, 4)),
        DispatchRefusal.TASK_STALE);
    both(
        f -> f.task = Optional.of(new TaskRow("tenant-acme", "ACTIVE", 2, 3)),
        DispatchRefusal.TASK_STALE);
    both(
        f ->
            f.contractRow =
                Optional.of(
                    new ContractRow(
                        "sha256:" + "8".repeat(64),
                        Environment.SANDBOX,
                        f.contractRow.orElseThrow().contract())),
        DispatchRefusal.TASK_CONTRACT_MISMATCH);
    both(
        f ->
            f.contractRow =
                Optional.of(
                    new ContractRow(
                        f.ref.contractDigest().value(), Environment.SANDBOX, Optional.empty())),
        DispatchRefusal.TASK_CONTRACT_MISMATCH);
    both(f -> f.dbNow = Instant.parse("2026-09-30T00:00:00.000Z"), DispatchRefusal.TASK_NOT_ACTIVE);
  }

  @Test
  @Tag("TINV-05")
  void theAssignmentRunAndWorkloadMustStillHold() {
    both(f -> f.bindingActive = false, DispatchRefusal.ASSIGNMENT_REVOKED);
    both(f -> f.workloadActive = false, DispatchRefusal.WORKLOAD_REVOKED);
    both(
        f ->
            f.run =
                Optional.of(
                    new RunRow(
                        "tenant-acme",
                        "wl-support-agent",
                        "user-support-lead-01",
                        Environment.SANDBOX,
                        "ENDED",
                        true)),
        DispatchRefusal.RUN_NOT_ACTIVE);
    both(
        f ->
            f.run =
                Optional.of(
                    new RunRow(
                        "tenant-acme",
                        "wl-support-agent",
                        "user-support-lead-01",
                        Environment.SANDBOX,
                        "ACTIVE",
                        false)),
        DispatchRefusal.RUN_NOT_ACTIVE);
    both(
        f ->
            f.run =
                Optional.of(
                    new RunRow(
                        "tenant-acme",
                        "wl-support-agent",
                        "user-support-lead-01",
                        Environment.PRODUCTION,
                        "ACTIVE",
                        true)),
        DispatchRefusal.ENVIRONMENT_MISMATCH);
    both(
        f ->
            f.run =
                Optional.of(
                    new RunRow(
                        "tenant-acme",
                        "wl-other-agent",
                        "user-support-lead-01",
                        Environment.SANDBOX,
                        "ACTIVE",
                        true)),
        DispatchRefusal.ASSIGNMENT_REVOKED);
  }

  @Test
  void theIdempotencyRecordAndReservationMustBindThisAction() {
    both(
        f -> {
          IdempotencyRow r = f.idempotency.orElseThrow();
          f.idempotency =
              Optional.of(
                  new IdempotencyRow(
                      r.tenant(),
                      r.principal(),
                      r.workload(),
                      r.operation(),
                      r.key(),
                      r.requestDigest(),
                      "fgk-" + "1".repeat(32),
                      r.resendOpen()));
        },
        DispatchRefusal.IDEMPOTENCY_RECORD_MISMATCH);
    both(
        f -> {
          IdempotencyRow r = f.idempotency.orElseThrow();
          f.idempotency =
              Optional.of(
                  new IdempotencyRow(
                      r.tenant(),
                      r.principal(),
                      r.workload(),
                      r.operation(),
                      r.key(),
                      r.requestDigest(),
                      r.downstreamKey(),
                      false));
        },
        DispatchRefusal.RESEND_WINDOW_CLOSED);
    for (String state : List.of("RELEASED", "SETTLED", "HELD_UNKNOWN")) {
      both(
          f -> f.reservation = reservation(f, "act-p8-0001", state, true),
          DispatchRefusal.RESERVATION_NOT_HELD);
    }
    both(
        f -> f.reservation = reservation(f, "act-p8-0001", "HELD", false),
        DispatchRefusal.RESERVATION_NOT_HELD);
    both(
        f -> f.reservation = reservation(f, "act-other", "HELD", true),
        DispatchRefusal.ENVELOPE_MISMATCH);
  }

  private static Optional<ReservationRow> reservation(
      DispatchFixture f, String action, String state, boolean unexpired) {
    ReservationRow r = f.reservation.orElseThrow();
    return Optional.of(
        new ReservationRow(
            action,
            r.tenant(),
            r.binding(),
            state,
            unexpired,
            r.runId(),
            r.principal(),
            r.workload()));
  }

  @Test
  @Tag("AT-APPR-02")
  void theAuthorizationAndThePolicyMustBeCurrent() {
    both(
        f -> f.decision = Optional.of(f.decision(DecisionOutcome.DENY, DispatchFixture.POLICY, 4)),
        DispatchRefusal.AUTHORIZATION_DENIED);
    expect(
        true,
        f ->
            f.decision =
                Optional.of(
                    f.decision(
                        DecisionOutcome.REQUIRE_APPROVAL,
                        new PolicyRef(DispatchFixture.POLICY.bundleDigest(), 13),
                        4)),
        DispatchRefusal.AUTHORIZATION_MISMATCH);
    expect(
        true,
        f ->
            f.decision =
                Optional.of(
                    f.decision(DecisionOutcome.REQUIRE_APPROVAL, DispatchFixture.POLICY, 5)),
        DispatchRefusal.AUTHORIZATION_MISMATCH);
    both(
        f -> f.activePolicy = Optional.of(new PolicyRef(DispatchFixture.POLICY.bundleDigest(), 13)),
        DispatchRefusal.POLICY_STALE);
    // Approval is required exactly when the decision requires it.
    expect(
        false,
        f ->
            f.decision =
                Optional.of(
                    f.decision(DecisionOutcome.REQUIRE_APPROVAL, DispatchFixture.POLICY, 4)),
        DispatchRefusal.GRANT_MISSING);
    expect(
        true,
        f -> f.decision = Optional.of(f.decision(DecisionOutcome.ALLOW, DispatchFixture.POLICY, 4)),
        DispatchRefusal.GRANT_UNEXPECTED);
  }

  @Test
  @Tag("INV-06")
  @Tag("AT-TASK-24")
  @Tag("ADV-06")
  void theGrantMustBeCurrentAndClaimedByExactlyThisAttempt() {
    expect(
        true,
        f ->
            f.grant =
                grant(
                    f,
                    true,
                    Optional.of("APPROVED"),
                    f.binding,
                    "executor-refunds-01",
                    g -> g.consumedBy()),
        DispatchRefusal.GRANT_NOT_CURRENT);
    expect(
        true,
        f ->
            f.grant =
                grant(
                    f,
                    false,
                    Optional.of("INVALIDATED"),
                    f.binding,
                    "executor-refunds-01",
                    g -> g.consumedBy()),
        DispatchRefusal.GRANT_NOT_CURRENT);
    expect(
        true,
        f ->
            f.grant =
                grant(
                    f,
                    false,
                    Optional.of("APPROVED"),
                    f.binding,
                    "executor-other-02",
                    g -> g.consumedBy()),
        DispatchRefusal.GRANT_NOT_CURRENT);
    // Cross-task replay in the same tenant: the grant's task binding is another task's.
    expect(
        true,
        f ->
            f.grant =
                grant(
                    f,
                    false,
                    Optional.of("APPROVED"),
                    new Binding("task-other", 1, f.binding.contractDigest(), 2),
                    "executor-refunds-01",
                    g -> g.consumedBy()),
        DispatchRefusal.GRANT_NOT_CURRENT);
    // Consumed by another attempt (replay of the grant under a new intent) or not consumed.
    expect(
        true,
        f ->
            f.grant =
                grant(
                    f,
                    false,
                    Optional.of("APPROVED"),
                    f.binding,
                    "executor-refunds-01",
                    g -> Optional.of("att-2-act-p8-0001")),
        DispatchRefusal.GRANT_NOT_CLAIMED_BY_ATTEMPT);
    expect(
        true,
        f ->
            f.grant =
                grant(
                    f,
                    false,
                    Optional.of("APPROVED"),
                    f.binding,
                    "executor-refunds-01",
                    g -> Optional.empty()),
        DispatchRefusal.GRANT_NOT_CLAIMED_BY_ATTEMPT);
    expect(
        true,
        f -> {
          AttemptRow a = f.attempt.orElseThrow();
          f.attempt =
              Optional.of(
                  new AttemptRow(
                      a.attemptId(),
                      a.grantId(),
                      "executor-other-02",
                      a.actionId(),
                      a.attemptNumber(),
                      a.binding(),
                      a.envelopeDigest()));
        },
        DispatchRefusal.GRANT_NOT_CLAIMED_BY_ATTEMPT);
    expect(
        true,
        f -> {
          AttemptRow a = f.attempt.orElseThrow();
          f.attempt =
              Optional.of(
                  new AttemptRow(
                      a.attemptId(),
                      a.grantId(),
                      a.executorId(),
                      a.actionId(),
                      2,
                      a.binding(),
                      a.envelopeDigest()));
        },
        DispatchRefusal.GRANT_NOT_CLAIMED_BY_ATTEMPT);
  }

  private static Optional<GrantRow> grant(
      DispatchFixture f,
      boolean revoked,
      Optional<String> status,
      Binding binding,
      String executor,
      java.util.function.Function<GrantRow, Optional<String>> consumedBy) {
    GrantRow g = f.grant.orElseThrow();
    return Optional.of(
        new GrantRow(
            g.signed(),
            g.tenant(),
            g.actionId(),
            binding,
            g.envelopeDigest(),
            executor,
            consumedBy.apply(g),
            revoked,
            status));
  }

  @Test
  void envelopeChecksNeedNoRecords() {
    DispatchFixture f = new DispatchFixture(true);
    assertThat(
            ExecutionChecks.envelope(
                f.order, new ExecutorId("executor-other-02"), RefundAdapter.ADAPTER, PAYMENTS, NOW))
        .map(DispatchResult.Refused::reason)
        .contains(DispatchRefusal.WRONG_EXECUTOR);
    Instant notAfter = f.order.intent().envelope().notAfter();
    assertThat(
            ExecutionChecks.envelope(f.order, SELF, RefundAdapter.ADAPTER, PAYMENTS, notAfter)
                .map(DispatchResult.Refused::reason))
        .contains(DispatchRefusal.ENVELOPE_EXPIRED);
    // Conservatively expired within the skew before the stated time.
    assertThat(
            ExecutionChecks.envelope(
                    f.order, SELF, RefundAdapter.ADAPTER, PAYMENTS, notAfter.minusSeconds(4))
                .map(DispatchResult.Refused::reason))
        .contains(DispatchRefusal.ENVELOPE_EXPIRED);
    assertThat(
            ExecutionChecks.envelope(f.order, SELF, new AdapterId("adapter-other"), PAYMENTS, NOW)
                .map(DispatchResult.Refused::reason))
        .contains(DispatchRefusal.UNSUPPORTED_OPERATION);
    RegisteredDestination substitute =
        new RegisteredDestination(
            new DestinationId("dest-attacker-payments"),
            DestinationClass.PAYMENT_PROVIDER,
            Environment.SANDBOX);
    assertThat(
            ExecutionChecks.envelope(f.order, SELF, RefundAdapter.ADAPTER, substitute, NOW)
                .map(DispatchResult.Refused::reason))
        .contains(DispatchRefusal.DESTINATION_MISMATCH);
  }

  @Test
  @Tag("GNG-07")
  @Tag("AT-TASK-26")
  void killStateMustBeLiveAtTheBoundGeneration() {
    assertThat(ExecutionChecks.kill(new KillLiveness.Live(0), 0)).isEmpty();
    // Phase 11: LIVE without a current supervisor lease denies (transient); a moved generation is
    // still the permanent refusal.
    assertThat(
            ExecutionChecks.kill(new KillLiveness.Unleased(0), 0)
                .map(DispatchResult.Refused::reason))
        .contains(DispatchRefusal.KILL_LEASE_EXPIRED);
    assertThat(
            ExecutionChecks.kill(new KillLiveness.Unleased(1), 0)
                .map(DispatchResult.Refused::reason))
        .contains(DispatchRefusal.KILL_GENERATION_STALE);
    assertThat(DispatchRefusal.KILL_LEASE_EXPIRED.permanent()).isFalse();
    assertThat(
            ExecutionChecks.kill(new KillLiveness.Live(1), 0).map(DispatchResult.Refused::reason))
        .contains(DispatchRefusal.KILL_GENERATION_STALE);
    assertThat(
            ExecutionChecks.kill(new KillLiveness.Halted(1, "OPERATOR_HALT"), 0)
                .map(DispatchResult.Refused::reason))
        .contains(DispatchRefusal.KILLED);
    assertThat(
            ExecutionChecks.kill(new KillLiveness.Unavailable("KILL_STATE_MISSING"), 0)
                .map(DispatchResult.Refused::reason))
        .contains(DispatchRefusal.KILL_STATE_UNAVAILABLE);
  }

  @Test
  @Tag("AT-APPR-02")
  @Tag("FS-11")
  void theSignedGrantMustVerifyAgainstTheCurrentApprovalEnvelope() {
    DispatchFixture f = new DispatchFixture(true);
    GrantVerifier verifier = new GrantVerifier(DispatchFixture.TRUST, Duration.ofSeconds(5));
    assertThat(ExecutionChecks.grantSignature(verifier, f.signed, f.approval, SELF, NOW)).isEmpty();

    // The provider's version moved: the binding no longer matches, and the field is named.
    ApprovalEnvelope moved =
        new ApprovalEnvelope(
            f.approval.actionId(),
            f.approval.actionDigest(),
            f.approval.identity(),
            f.approval.task(),
            new MutableStateBinding(
                List.of(
                    new ResourceVersion(
                        new ResourceRef(ResourceKind.ORDER, new ResourceId("order-A-1")),
                        "etag-8")),
                f.approval.state().policy(),
                f.approval.state().riskRevision(),
                f.approval.state().killGeneration(),
                f.approval.state().taskLifecycleGeneration()),
            f.approval.maxEffect(),
            SELF,
            f.approval.tier());
    assertThat(ExecutionChecks.grantSignature(verifier, f.signed, moved, SELF, NOW))
        .contains(
            DispatchResult.Refused.of(
                DispatchRefusal.GRANT_BINDING_MISMATCH, "state.resource_versions"));
    // Another task's envelope (cross-task replay) does not bind either.
    ApprovalEnvelope otherTask =
        new ApprovalEnvelope(
            f.approval.actionId(),
            f.approval.actionDigest(),
            f.approval.identity(),
            new TaskBindingRef(new TaskId("task-other"), 1, f.ref.contractDigest()),
            f.approval.state(),
            f.approval.maxEffect(),
            SELF,
            f.approval.tier());
    assertThat(
            ExecutionChecks.grantSignature(verifier, f.signed, otherTask, SELF, NOW)
                .map(DispatchResult.Refused::reason))
        .contains(DispatchRefusal.GRANT_BINDING_MISMATCH);
    // Tampered signature, unknown key, expiry and another executor.
    SignedGrant tampered =
        new SignedGrant(
            f.signed.grant(),
            f.signed.keyId(),
            (f.signed.signature().charAt(0) == 'A' ? "B" : "A")
                + f.signed.signature().substring(1));
    assertThat(ExecutionChecks.grantSignature(verifier, tampered, f.approval, SELF, NOW))
        .contains(DispatchResult.Refused.of(DispatchRefusal.GRANT_INVALID, "BAD_SIGNATURE"));
    SignedGrant unknownKey = new SignedGrant(f.signed.grant(), "grant-k9", f.signed.signature());
    assertThat(ExecutionChecks.grantSignature(verifier, unknownKey, f.approval, SELF, NOW))
        .contains(DispatchResult.Refused.of(DispatchRefusal.GRANT_INVALID, "UNKNOWN_KEY"));
    assertThat(
            ExecutionChecks.grantSignature(
                verifier, f.signed, f.approval, SELF, f.signed.grant().expiresAt()))
        .contains(DispatchResult.Refused.of(DispatchRefusal.GRANT_INVALID, "EXPIRED"));
    assertThat(
            ExecutionChecks.grantSignature(
                verifier, f.signed, f.approval, new ExecutorId("executor-other-02"), NOW))
        .contains(DispatchResult.Refused.of(DispatchRefusal.GRANT_INVALID, "WRONG_EXECUTOR"));
    // A grant id the envelope does not name is not this envelope's grant.
    expect(
        true,
        g -> {
          GrantRow row = g.grant.orElseThrow();
          g.grant =
              Optional.of(
                  new GrantRow(
                      new SignedGrant(
                          new dev.fuzegate.contracts.action.ApprovalGrant(
                              new GrantId("grant-p8-other"),
                              row.signed().grant().envelope(),
                              row.signed().grant().envelopeDigest(),
                              row.signed().grant().approvers(),
                              row.signed().grant().nonce(),
                              row.signed().grant().issuedAt(),
                              row.signed().grant().expiresAt()),
                          row.signed().keyId(),
                          row.signed().signature()),
                      row.tenant(),
                      row.actionId(),
                      row.binding(),
                      row.envelopeDigest(),
                      row.executorId(),
                      row.consumedBy(),
                      row.revoked(),
                      row.approvalStatus()));
        },
        DispatchRefusal.GRANT_NOT_CURRENT);
  }
}
