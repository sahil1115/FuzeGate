package dev.fuzegate.executor.dispatch;

import static dev.fuzegate.executor.dispatch.DispatchFixture.KEYS;
import static dev.fuzegate.executor.dispatch.DispatchFixture.NOW;
import static dev.fuzegate.executor.dispatch.DispatchFixture.PAYMENTS;
import static dev.fuzegate.executor.dispatch.DispatchFixture.SELF;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.SampleContracts;
import dev.fuzegate.contracts.action.ApprovalEnvelope;
import dev.fuzegate.contracts.action.ApprovalGrant;
import dev.fuzegate.contracts.action.EffectEstimate;
import dev.fuzegate.contracts.action.ExecutionEnvelope;
import dev.fuzegate.contracts.action.ExecutionIntent;
import dev.fuzegate.contracts.action.MutableStateBinding;
import dev.fuzegate.contracts.action.RefundCreateArguments;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.dispatch.DispatchOrder;
import dev.fuzegate.contracts.model.DecisionOutcome;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.ExternalRef;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.PolicyRef;
import dev.fuzegate.contracts.model.RefundReason;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.domain.resolution.RefundScope;
import dev.fuzegate.domain.resolution.ResolvedRefund;
import dev.fuzegate.domain.resolution.TargetSnapshot;
import dev.fuzegate.executor.dispatch.DispatchResult.Refused;
import dev.fuzegate.executor.dispatch.DurableState.GrantRow;
import dev.fuzegate.executor.dispatch.DurableState.ReservationRow;
import dev.fuzegate.executor.dispatch.DurableState.RunRow;
import dev.fuzegate.executor.dispatch.DurableState.TaskRow;
import dev.fuzegate.executor.kill.KillLiveness;
import dev.fuzegate.identity.grant.GrantKeys;
import dev.fuzegate.identity.grant.GrantVerifier;
import dev.fuzegate.identity.grant.SignedGrant;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Consumer;
import net.jqwik.api.Arbitraries;
import net.jqwik.api.Arbitrary;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.Provide;
import net.jqwik.api.constraints.IntRange;
import net.jqwik.api.constraints.LongRange;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Checkpoint C1: the executor's pure checks (ADR-0013), written independently of the Phase 8
 * one-at-a-time table.
 *
 * <ul>
 *   <li>A grant whose signature verifies is still refused when current state says no: revocation,
 *       approval status, ownership by another attempt, task, assignment, policy, decision,
 *       reservation and kill state are each checked on their own (INV-06, AT-APPR-02).
 *   <li>Missing prerequisites deny, with the first missing record in check order (AT-MED-01).
 *   <li>No combination of independent corruptions cancels out: any non-empty subset still denies.
 *   <li>The approval envelope's task id, version, digest, lifecycle generation and environment,
 *       each changed alone, void the grant (AT-TASK-23, TINV-11).
 *   <li>Nothing the order carries is re-read or substituted after verification: arguments that
 *       differ from the durable action or the fresh resolution are refused (AT-MED-01).
 * </ul>
 */
@Tag("AT-MED-01")
@Tag("INV-06")
@Tag("AT-APPR-02")
@Tag("TINV-12")
class ExecutionChecksPropertiesTest {

  private static final GrantVerifier VERIFIER =
      new GrantVerifier(DispatchFixture.TRUST, Duration.ofSeconds(5));

  private static Optional<Refused> durable(DispatchFixture f) {
    return ExecutionChecks.durable(f.order, f.state(), SELF);
  }

  private static GrantRow grantWith(GrantRow row, Consumer<GrantRowDraft> change) {
    GrantRowDraft d = new GrantRowDraft(row);
    change.accept(d);
    return d.build();
  }

  /** A mutable copy of a grant row. */
  static final class GrantRowDraft {
    SignedGrant signed;
    String tenant;
    String actionId;
    DurableState.Binding binding;
    String envelopeDigest;
    String executorId;
    Optional<String> consumedBy;
    boolean revoked;
    Optional<String> approvalStatus;

    GrantRowDraft(GrantRow r) {
      signed = r.signed();
      tenant = r.tenant();
      actionId = r.actionId();
      binding = r.binding();
      envelopeDigest = r.envelopeDigest();
      executorId = r.executorId();
      consumedBy = r.consumedBy();
      revoked = r.revoked();
      approvalStatus = r.approvalStatus();
    }

    GrantRow build() {
      return new GrantRow(
          signed,
          tenant,
          actionId,
          binding,
          envelopeDigest,
          executorId,
          consumedBy,
          revoked,
          approvalStatus);
    }
  }

  /** Current-state changes, each of which must deny although the signature stays valid. */
  static Map<String, Consumer<DispatchFixture>> currentStateChanges() {
    Map<String, Consumer<DispatchFixture>> m = new LinkedHashMap<>();
    m.put(
        "GRANT_NOT_CURRENT:revoked",
        f -> f.grant = Optional.of(grantWith(f.grant.orElseThrow(), g -> g.revoked = true)));
    m.put(
        "GRANT_NOT_CURRENT:invalidated",
        f ->
            f.grant =
                Optional.of(
                    grantWith(
                        f.grant.orElseThrow(),
                        g -> g.approvalStatus = Optional.of("INVALIDATED"))));
    m.put(
        "GRANT_NOT_CURRENT:denied",
        f ->
            f.grant =
                Optional.of(
                    grantWith(
                        f.grant.orElseThrow(), g -> g.approvalStatus = Optional.of("DENIED"))));
    m.put(
        "GRANT_NOT_CURRENT:expired",
        f ->
            f.grant =
                Optional.of(
                    grantWith(
                        f.grant.orElseThrow(), g -> g.approvalStatus = Optional.of("EXPIRED"))));
    m.put(
        "GRANT_NOT_CURRENT:no-request",
        f ->
            f.grant =
                Optional.of(
                    grantWith(f.grant.orElseThrow(), g -> g.approvalStatus = Optional.empty())));
    m.put(
        "GRANT_NOT_CURRENT:other-executor",
        f ->
            f.grant =
                Optional.of(
                    grantWith(f.grant.orElseThrow(), g -> g.executorId = "executor-other")));
    m.put(
        "GRANT_NOT_CURRENT:other-tenant",
        f ->
            f.grant =
                Optional.of(grantWith(f.grant.orElseThrow(), g -> g.tenant = "tenant-other")));
    m.put(
        "GRANT_NOT_CLAIMED_BY_ATTEMPT:owned-by-another",
        f ->
            f.grant =
                Optional.of(
                    grantWith(
                        f.grant.orElseThrow(),
                        g -> g.consumedBy = Optional.of("att-2-act-p8-0001"))));
    m.put(
        "GRANT_NOT_CLAIMED_BY_ATTEMPT:unclaimed",
        f ->
            f.grant =
                Optional.of(
                    grantWith(f.grant.orElseThrow(), g -> g.consumedBy = Optional.empty())));
    m.put("GRANT_NOT_CLAIMED_BY_ATTEMPT:no-attempt", f -> f.attempt = Optional.empty());
    m.put(
        "TASK_NOT_ACTIVE:paused",
        f -> f.task = Optional.of(new TaskRow(SampleContracts.TENANT.value(), "PAUSED", 1, 2)));
    m.put(
        "TASK_NOT_ACTIVE:revoked",
        f -> f.task = Optional.of(new TaskRow(SampleContracts.TENANT.value(), "REVOKED", 1, 2)));
    m.put(
        "TASK_NOT_ACTIVE:completed",
        f -> f.task = Optional.of(new TaskRow(SampleContracts.TENANT.value(), "COMPLETED", 1, 2)));
    m.put(
        "TASK_STALE:new-version",
        f -> f.task = Optional.of(new TaskRow(SampleContracts.TENANT.value(), "ACTIVE", 2, 2)));
    m.put(
        "TASK_STALE:new-generation",
        f -> f.task = Optional.of(new TaskRow(SampleContracts.TENANT.value(), "ACTIVE", 1, 3)));
    m.put("TASK_NOT_ACTIVE:contract-expired", f -> f.dbNow = f.contract.validity().expiresAt());
    m.put("WORKLOAD_REVOKED", f -> f.workloadActive = false);
    m.put("ASSIGNMENT_REVOKED", f -> f.bindingActive = false);
    m.put(
        "RUN_NOT_ACTIVE",
        f ->
            f.run =
                f.run.map(
                    r ->
                        new RunRow(
                            r.tenant(),
                            r.workload(),
                            r.principal(),
                            r.environment(),
                            "REVOKED",
                            r.unexpired())));
    m.put(
        "ENVIRONMENT_MISMATCH",
        f ->
            f.run =
                f.run.map(
                    r ->
                        new RunRow(
                            r.tenant(),
                            r.workload(),
                            r.principal(),
                            Environment.PRODUCTION,
                            r.status(),
                            r.unexpired())));
    m.put(
        "POLICY_STALE",
        f ->
            f.activePolicy = Optional.of(new PolicyRef(DispatchFixture.POLICY.bundleDigest(), 13)));
    m.put(
        "AUTHORIZATION_DENIED",
        f -> f.decision = Optional.of(f.decision(DecisionOutcome.DENY, DispatchFixture.POLICY, 4)));
    m.put(
        "AUTHORIZATION_MISMATCH",
        f ->
            f.decision =
                Optional.of(
                    f.decision(DecisionOutcome.REQUIRE_APPROVAL, DispatchFixture.POLICY, 5)));
    m.put(
        "RESERVATION_NOT_HELD",
        f ->
            f.reservation =
                f.reservation.map(
                    r ->
                        new ReservationRow(
                            r.actionId(),
                            r.tenant(),
                            r.binding(),
                            "RELEASED",
                            r.unexpired(),
                            r.runId(),
                            r.principal(),
                            r.workload())));
    m.put("ALREADY_DISPATCHED", f -> f.dispatchRecorded = true);
    return m;
  }

  /**
   * A valid signature alone never authorizes: with the same, verifying grant, every current-state
   * change on its own is refused as itself.
   */
  @Test
  void aValidSignatureNeverBypassesCurrentState() {
    for (Map.Entry<String, Consumer<DispatchFixture>> change : currentStateChanges().entrySet()) {
      DispatchFixture f = new DispatchFixture(true);
      assertThat(durable(f)).isEmpty();
      change.getValue().accept(f);
      SignedGrant signed = f.grant.map(GrantRow::signed).orElse(f.signed);
      assertThat(VERIFIER.verify(signed, f.approval, SELF, NOW).valid())
          .as("the signature still verifies: %s", change.getKey())
          .isTrue();
      String key = change.getKey();
      String expected = key.contains(":") ? key.substring(0, key.indexOf(':')) : key;
      assertThat(durable(f).map(r -> r.reason().name())).as(change.getKey()).contains(expected);
    }
    // The kill state is checked on its own, with the same verifying grant.
    assertThat(
            ExecutionChecks.kill(new KillLiveness.Halted(0, "OPERATOR_KILL"), 0)
                .map(Refused::reason))
        .contains(DispatchRefusal.KILLED);
    assertThat(ExecutionChecks.kill(new KillLiveness.Live(1), 0).map(Refused::reason))
        .contains(DispatchRefusal.KILL_GENERATION_STALE);
  }

  /** Prerequisites a durable check reads, and the refusal when that one is the first missing. */
  enum Prerequisite {
    INTENT(DispatchRefusal.PREREQUISITE_MISSING, "INTENT"),
    ACTION(DispatchRefusal.PREREQUISITE_MISSING, "ACTION"),
    TASK(DispatchRefusal.PREREQUISITE_MISSING, "TASK"),
    CONTRACT(DispatchRefusal.PREREQUISITE_MISSING, "TASK"),
    RUN(DispatchRefusal.PREREQUISITE_MISSING, "RUN"),
    IDEMPOTENCY(DispatchRefusal.PREREQUISITE_MISSING, "IDEMPOTENCY_RECORD"),
    RESERVATION(DispatchRefusal.PREREQUISITE_MISSING, "RESERVATION"),
    DECISION(DispatchRefusal.AUTHORIZATION_MISSING, ""),
    POLICY(DispatchRefusal.POLICY_UNAVAILABLE, ""),
    GRANT(DispatchRefusal.PREREQUISITE_MISSING, "GRANT"),
    ATTEMPT(DispatchRefusal.GRANT_NOT_CLAIMED_BY_ATTEMPT, "NO_ATTEMPT");

    final DispatchRefusal reason;
    final String detail;

    Prerequisite(DispatchRefusal reason, String detail) {
      this.reason = reason;
      this.detail = detail;
    }

    Refused refusal() {
      return new Refused(reason, detail);
    }

    void remove(DispatchFixture f) {
      switch (this) {
        case INTENT -> f.intentRow = Optional.empty();
        case ACTION -> f.actionRow = Optional.empty();
        case TASK -> f.task = Optional.empty();
        case CONTRACT -> f.contractRow = Optional.empty();
        case RUN -> f.run = Optional.empty();
        case IDEMPOTENCY -> f.idempotency = Optional.empty();
        case RESERVATION -> f.reservation = Optional.empty();
        case DECISION -> f.decision = Optional.empty();
        case POLICY -> f.activePolicy = Optional.empty();
        case GRANT -> f.grant = Optional.empty();
        case ATTEMPT -> f.attempt = Optional.empty();
      }
    }
  }

  /** Any non-empty set of missing records denies, with the first one in check order. */
  @Property(tries = 2_000, seed = "20260926601")
  void missingPrerequisitesDenyWithTheFirstInCheckOrder(
      @ForAll("missing") Set<Prerequisite> missing) {
    DispatchFixture f = new DispatchFixture(true);
    missing.forEach(p -> p.remove(f));
    Prerequisite first =
        List.of(Prerequisite.values()).stream().filter(missing::contains).findFirst().orElseThrow();
    assertThat(durable(f)).contains(first.refusal());
  }

  @Provide
  Arbitrary<Set<Prerequisite>> missing() {
    return Arbitraries.of(Prerequisite.class).set().ofMinSize(1);
  }

  /** No combination of independent corruptions cancels out: any non-empty subset denies. */
  @Property(tries = 2_000, seed = "20260926602")
  void noCombinationOfCorruptionsPasses(@ForAll("corruptions") List<Integer> which) {
    List<Consumer<DispatchFixture>> all = new ArrayList<>(currentStateChanges().values());
    DispatchFixture f = new DispatchFixture(true);
    for (int i : which) {
      all.get(i % all.size()).accept(f);
    }
    assertThat(durable(f)).isPresent();
  }

  @Provide
  Arbitrary<List<Integer>> corruptions() {
    return Arbitraries.integers().between(0, 1_000).list().ofMinSize(1).ofMaxSize(6);
  }

  /** The approval envelope as signed, with one task field changed. */
  private static ApprovalEnvelope withTask(
      ApprovalEnvelope e, TaskBindingRef task, long generation) {
    MutableStateBinding s = e.state();
    return new ApprovalEnvelope(
        e.actionId(),
        e.actionDigest(),
        e.identity(),
        task,
        new MutableStateBinding(
            s.resourceVersions(), s.policy(), s.riskRevision(), s.killGeneration(), generation),
        e.maxEffect(),
        e.executor(),
        e.tier());
  }

  /**
   * Task id, version, digest, lifecycle generation and environment, each changed alone in the
   * approval a grant was signed for (by the trusted key): the stored grant does not match its
   * record and the signature does not bind the current envelope, naming the field.
   */
  @Test
  @Tag("AT-TASK-23")
  @Tag("TINV-11")
  void eachTaskFieldOfTheApprovalEnvelopeVoidsTheGrant() {
    DispatchFixture base = new DispatchFixture(true);
    TaskBindingRef ref = base.ref;
    long generation = base.approval.state().taskLifecycleGeneration();
    Digest otherEnvironment =
        dev.fuzegate.contracts.digest.Digests.of(
            dev.fuzegate.contracts.digest.DigestDomain.RECORD,
            dev.fuzegate.contracts.json.JsonObject.builder()
                .put("environment", "PRODUCTION")
                .build());
    List<Map.Entry<String, ApprovalEnvelope>> signedFor =
        List.of(
            Map.entry(
                "task",
                withTask(
                    base.approval,
                    new TaskBindingRef(
                        new TaskId("task-other"), ref.contractVersion(), ref.contractDigest()),
                    generation)),
            Map.entry(
                "task",
                withTask(
                    base.approval,
                    new TaskBindingRef(
                        ref.taskId(), ref.contractVersion() + 1, ref.contractDigest()),
                    generation)),
            Map.entry(
                "task",
                withTask(
                    base.approval,
                    new TaskBindingRef(
                        ref.taskId(), ref.contractVersion(), SampleContracts.ZERO_DIGEST),
                    generation)),
            // Another environment is another contract: its digest differs.
            Map.entry(
                "task",
                withTask(
                    base.approval,
                    new TaskBindingRef(ref.taskId(), ref.contractVersion(), otherEnvironment),
                    generation)),
            Map.entry(
                "state.task_lifecycle_generation", withTask(base.approval, ref, generation + 1)));
    GrantKeys.Signer signer = new GrantKeys.Signer("grant-k1", KEYS.getPrivate());
    for (Map.Entry<String, ApprovalEnvelope> e : signedFor) {
      DispatchFixture f = new DispatchFixture(true);
      ApprovalGrant original = f.signed.grant();
      SignedGrant resigned =
          signer.sign(
              new ApprovalGrant(
                  original.id(),
                  e.getValue(),
                  e.getValue().digest(),
                  original.approvers(),
                  original.nonce(),
                  original.issuedAt(),
                  original.expiresAt()));
      f.grant = Optional.of(grantWith(f.grant.orElseThrow(), g -> g.signed = resigned));
      assertThat(durable(f).map(Refused::reason))
          .as(e.getKey())
          .contains(DispatchRefusal.GRANT_BINDING_MISMATCH);
      assertThat(ExecutionChecks.grantSignature(VERIFIER, resigned, f.approval, SELF, NOW))
          .as(e.getKey())
          .contains(new Refused(DispatchRefusal.GRANT_BINDING_MISMATCH, e.getKey()));
    }
    // The current state moving (not the grant) is refused before any signature is consulted.
    DispatchFixture moved = new DispatchFixture(true);
    moved.task =
        Optional.of(new TaskRow(SampleContracts.TENANT.value(), "ACTIVE", 1, generation + 1));
    assertThat(durable(moved).map(Refused::reason)).contains(DispatchRefusal.TASK_STALE);
    DispatchFixture environment = new DispatchFixture(true);
    environment.contractRow =
        environment.contractRow.map(
            c -> new DurableState.ContractRow(c.digest(), Environment.PRODUCTION, c.contract()));
    assertThat(durable(environment).map(Refused::reason))
        .contains(DispatchRefusal.TASK_CONTRACT_MISMATCH);
  }

  /** The fixture action with other arguments (everything else as bound). */
  private static ResolvedAction withArguments(ResolvedAction a, RefundCreateArguments args) {
    return new ResolvedAction(
        a.actionId(),
        a.requestId(),
        a.idempotencyKey(),
        a.requestDigest(),
        a.identity(),
        a.task(),
        a.adapter(),
        args,
        a.targets(),
        a.destination(),
        a.capabilities(),
        a.dataClasses(),
        // An attacker substituting the amount must also raise the effect bound to match it.
        new EffectEstimate(
            Optional.of(args.amount()),
            a.effect().maxRecords(),
            a.effect().maxRecipients(),
            a.effect().maxBytes(),
            a.effect().reversibility(),
            a.effect().durableSideEffects()),
        a.resolvedAt());
  }

  private static ResolvedRefund fresh(DispatchFixture f, RefundCreateArguments args) {
    return new ResolvedRefund(
        args,
        new TargetSnapshot(
            SampleContracts.TENANT,
            f.ref.taskId(),
            f.ref.contractVersion(),
            args.orderId(),
            new ResourceId("cust-A"),
            new ResourceId("pay-A-1"),
            new ExternalRef("pi-card-A-0001"),
            PAYMENTS,
            RefundScope.Basis.EXACT_ORDER,
            "etag-7"),
        new Money(9_900, "USD"));
  }

  /**
   * An order whose arguments were substituted after the action was bound is refused against the
   * durable action (its digest), and a fresh resolution of other arguments is refused against the
   * order: the executor sends only the arguments that were verified (AT-MED-01).
   */
  @Property(tries = 1_000, seed = "20260926603")
  @net.jqwik.api.Tag("AT-TASK-23")
  void substitutedArgumentsAreNeverSent(
      @ForAll @LongRange(min = 1, max = 99_999) long amount,
      @ForAll @IntRange(min = 0, max = 2) int orderPick,
      @ForAll("reasons") RefundReason reason) {
    DispatchFixture f = new DispatchFixture(true);
    RefundCreateArguments bound = (RefundCreateArguments) f.action.arguments();
    RefundCreateArguments substitute =
        new RefundCreateArguments(
            new ResourceId(List.of("order-A-1", "order-A-2", "order-B-1").get(orderPick)),
            new Money(amount, "USD"),
            reason);
    assertThat(ExecutionChecks.resolution(f.order, fresh(f, bound))).isEmpty();
    if (substitute.equals(bound)) {
      return;
    }
    ResolvedAction substituted = withArguments(f.action, substitute);
    // The order itself binds the action digest through the intent's envelope: a substituted
    // action cannot even form an order for the committed intent.
    assertThatThrownBy(() -> new DispatchOrder(f.order.intent(), substituted))
        .isInstanceOf(ContractViolation.class);
    // Rebuilding the envelope around it changes the intent, which no longer matches the durable
    // intent row (or, with that row rebuilt too, the durable action's write-once digest).
    ExecutionEnvelope e = f.order.intent().envelope();
    ExecutionEnvelope rebuilt =
        new ExecutionEnvelope(
            e.actionId(),
            substituted.actionDigest(),
            e.tenant(),
            e.task(),
            e.state(),
            e.executor(),
            e.reservation(),
            e.grant(),
            e.approvalEnvelopeDigest(),
            e.providerIdempotencyKey(),
            e.notAfter());
    ExecutionIntent i = f.order.intent();
    DispatchOrder swapped =
        new DispatchOrder(
            new ExecutionIntent(
                i.id(), rebuilt, rebuilt.digest(), i.attemptNumber(), i.committedAt()),
            substituted);
    assertThat(ExecutionChecks.durable(swapped, f.state(), SELF).map(Refused::reason))
        .contains(DispatchRefusal.ENVELOPE_MISMATCH);
    f.intentRow =
        f.intentRow.map(
            r ->
                new DurableState.IntentRow(
                    r.intentId(),
                    r.actionId(),
                    r.attemptNumber(),
                    r.tenant(),
                    r.binding(),
                    rebuilt.digest().value(),
                    r.reservationId(),
                    r.grantId(),
                    r.providerKey(),
                    dev.fuzegate.contracts.json.CanonicalJson.string(swapped.intent().toJson())));
    assertThat(ExecutionChecks.durable(swapped, f.state(), SELF).map(Refused::reason))
        .contains(DispatchRefusal.ACTION_MISMATCH);
    assertThat(ExecutionChecks.resolution(f.order, fresh(f, substitute)).map(Refused::reason))
        .contains(DispatchRefusal.SCOPE_CHANGED);
  }

  @Provide
  Arbitrary<RefundReason> reasons() {
    return Arbitraries.of(RefundReason.class);
  }

  /** A fresh resolution at another provider version is refused (the approval bound the version). */
  @Test
  @Tag("AT-APPR-02")
  void aMovedProviderVersionIsRefused() {
    DispatchFixture f = new DispatchFixture(true);
    RefundCreateArguments bound = (RefundCreateArguments) f.action.arguments();
    ResolvedRefund same = fresh(f, bound);
    ResolvedRefund moved =
        new ResolvedRefund(
            bound,
            new TargetSnapshot(
                same.snapshot().tenant(),
                same.snapshot().task(),
                same.snapshot().contractVersion(),
                same.snapshot().order(),
                same.snapshot().customer(),
                same.snapshot().payment(),
                same.snapshot().recipient(),
                same.snapshot().destination(),
                same.snapshot().basis(),
                "etag-8"),
            same.refundableRemaining());
    assertThat(ExecutionChecks.resolution(f.order, moved).map(Refused::reason))
        .contains(DispatchRefusal.TARGET_VERSION_STALE);
  }
}
