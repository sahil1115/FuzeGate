package dev.fuzegate.policy;

import static dev.fuzegate.policy.PolicyTestKit.ACME;
import static dev.fuzegate.policy.PolicyTestKit.FULL_AUTHORITY;
import static dev.fuzegate.policy.PolicyTestKit.RUN;
import static dev.fuzegate.policy.PolicyTestKit.T0;
import static dev.fuzegate.policy.PolicyTestKit.id;
import static dev.fuzegate.policy.PolicyTestKit.usd;
import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.action.Obligation;
import dev.fuzegate.contracts.model.AdapterId;
import dev.fuzegate.contracts.model.ApprovalTier;
import dev.fuzegate.contracts.model.DecisionOutcome;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.ObligationType;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.contracts.model.TaskLifecycleState;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.contracts.task.TaskTerms.ApprovalObligation;
import dev.fuzegate.domain.task.TaskReferenceResolver.RunContext;
import dev.fuzegate.domain.task.TaskRejection;
import dev.fuzegate.policy.bundle.ActivePolicy;
import dev.fuzegate.policy.bundle.BundlePolicy;
import dev.fuzegate.policy.bundle.BundleVerifier;
import dev.fuzegate.policy.bundle.ObligationRule;
import dev.fuzegate.policy.bundle.PilotBaseline;
import dev.fuzegate.policy.bundle.PolicyBundle;
import dev.fuzegate.policy.bundle.PolicyEffect;
import dev.fuzegate.policy.bundle.PolicySource;
import dev.fuzegate.policy.capability.CapabilityRegistry;
import dev.fuzegate.policy.cedar.CedarQuery;
import dev.fuzegate.policy.decision.Authority;
import dev.fuzegate.policy.decision.PolicyDecision;
import dev.fuzegate.policy.decision.PolicyDecisionPoint;
import dev.fuzegate.policy.decision.PolicyReason;
import dev.fuzegate.policy.decision.PolicyRequest;
import dev.fuzegate.policy.decision.RiskLevel;
import dev.fuzegate.policy.decision.RiskSignal;
import dev.fuzegate.policy.decision.Target;
import dev.fuzegate.policy.decision.TaskState;
import dev.fuzegate.policy.evaluator.EvaluationResult;
import dev.fuzegate.policy.evaluator.LoadedPolicies;
import dev.fuzegate.policy.evaluator.PolicyEvaluator;
import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * The policy decision point with the real Cedar engine (in-process, unit tests only): every stable
 * reason code, the permission intersection (TINV-02), TASK-03, obligation composition and
 * agent-facing sanitization.
 */
class PolicyDecisionPointTest {

  private final PolicyTestKit kit = new PolicyTestKit();
  private final PolicyTestKit.InProcessEvaluator evaluator = new PolicyTestKit.InProcessEvaluator();

  private ActivePolicy active(PolicyBundle bundle) {
    return new ActivePolicy(new BundleVerifier(kit.trust).verify(kit.reviewed(bundle), T0), T0);
  }

  private PolicyDecisionPoint pdp(PolicyBundle bundle) {
    ActivePolicy policy = active(bundle);
    PolicySource source =
        (tenant, environment) ->
            tenant.equals(ACME) && environment == Environment.SANDBOX
                ? Optional.of(policy)
                : Optional.empty();
    return new PolicyDecisionPoint(CapabilityRegistry.PILOT, source, evaluator);
  }

  private final PolicyDecisionPoint baseline = pdp(PolicyTestKit.baseline(1));

  static PolicyRequest refund(
      String order, String owner, Money amount, TaskState task, Authority authority) {
    return new PolicyRequest(
        RUN,
        CapabilityRegistry.PAYMENTS_ADAPTER,
        Operation.REFUND_CREATE,
        new Target(ResourceKind.ORDER, id(order), Optional.of(id(owner)), Optional.of(amount)),
        task,
        authority,
        List.of(),
        T0);
  }

  static PolicyRequest refund(String order, String owner, long minor) {
    return refund(
        order,
        owner,
        usd(minor),
        PolicyTestKit.bound(PolicyTestKit.refundContract()),
        FULL_AUTHORITY);
  }

  static PolicyRequest read(String ticket, TaskState task) {
    return new PolicyRequest(
        RUN,
        CapabilityRegistry.SUPPORT_ADAPTER,
        Operation.SUPPORT_READ,
        new Target(ResourceKind.TICKET, id(ticket), Optional.empty(), Optional.empty()),
        task,
        FULL_AUTHORITY,
        List.of(),
        T0);
  }

  static PolicyRequest withRisk(PolicyRequest r, RiskLevel... levels) {
    List<RiskSignal> signals = new ArrayList<>();
    for (RiskLevel level : levels) {
      signals.add(new RiskSignal("classifier-" + signals.size(), level));
    }
    return new PolicyRequest(
        r.run(), r.adapter(), r.operation(), r.target(), r.task(), r.authority(), signals, r.now());
  }

  private static Set<ObligationType> types(PolicyDecision d) {
    return d.obligations().stream().map(Obligation::type).collect(Collectors.toSet());
  }

  private static ApprovalTier tier(PolicyDecision d, ObligationType type) {
    return d.obligations().stream().filter(o -> o.type() == type).findFirst().orElseThrow().tier();
  }

  // ---------------------------------------------------------------------------------------------
  // Allowed paths

  @Test
  @Tag("AT-TASK-01")
  void anInScopeSupportReadIsAllowedWithoutObligationsUnderTheActiveBundle() {
    PolicyDecision d =
        baseline.decide(read("ticket-A-7", PolicyTestKit.bound(PolicyTestKit.refundContract())));
    assertThat(d.outcome()).isEqualTo(DecisionOutcome.ALLOW);
    assertThat(d.allowedWithoutObligations()).isTrue();
    assertThat(d.policy().orElseThrow().bundleDigest())
        .isEqualTo(PolicyTestKit.baseline(1).digest());
    assertThat(d.determiningPolicies()).containsExactly("pilot-permit-support-read");
  }

  @Test
  void aCompanyAllowedInTaskRefundStillRequiresPrivilegedApproval() {
    PolicyDecision d = baseline.decide(refund("order-A-1", "cust-A", 1_000));
    assertThat(d.outcome()).isEqualTo(DecisionOutcome.REQUIRE_APPROVAL);
    assertThat(tier(d, ObligationType.EXACT_ACTION_APPROVAL)).isEqualTo(ApprovalTier.PRIVILEGED);
    assertThat(types(d)).doesNotContain(ObligationType.DUAL_CONTROL);

    PolicyDecision high = baseline.decide(refund("order-A-1", "cust-A", 5_000));
    assertThat(types(high)).contains(ObligationType.DUAL_CONTROL);
    assertThat(tier(high, ObligationType.EXACT_ACTION_APPROVAL))
        .isEqualTo(ApprovalTier.DUAL_CONTROL);
  }

  // ---------------------------------------------------------------------------------------------
  // TASK-03 and the permission intersection (TINV-02)

  @Test
  @Tag("TASK-03")
  @Tag("AT-TASK-02")
  @Tag("TINV-02")
  @Tag("TINV-03")
  void aGloballyAllowedRefundForCustomerBIsDeniedUnderCustomerAsTask() {
    // Company policy allows 10.00 (ordinary limit 100.00), as the A-1 case shows.
    assertThat(baseline.decide(refund("order-A-1", "cust-A", 1_000)).denied()).isFalse();
    int before = evaluator.evaluations.get();

    PolicyDecision customerB = baseline.decide(refund("order-B-1", "cust-B", 1_000));
    assertThat(customerB.outcome()).isEqualTo(DecisionOutcome.DENY);
    assertThat(customerB.reason()).isEqualTo(PolicyReason.TASK_SCOPE_VIOLATION);
    assertThat(customerB.obligations()).isEmpty();
    // The deterministic task check denied before Cedar was consulted (cheap checks first).
    assertThat(evaluator.evaluations.get()).isEqualTo(before);

    // An order the contract lists but which trusted resolution says belongs to B is also denied.
    assertThat(baseline.decide(refund("order-A-1", "cust-B", 1_000)).reason())
        .isEqualTo(PolicyReason.TASK_SCOPE_VIOLATION);
    // Without trusted ownership, an effect's task membership cannot be established.
    PolicyRequest unowned =
        new PolicyRequest(
            RUN,
            CapabilityRegistry.PAYMENTS_ADAPTER,
            Operation.REFUND_CREATE,
            new Target(
                ResourceKind.ORDER, id("order-A-1"), Optional.empty(), Optional.of(usd(1_000))),
            PolicyTestKit.bound(PolicyTestKit.refundContract()),
            FULL_AUTHORITY,
            List.of(),
            T0);
    assertThat(baseline.decide(unowned).reason()).isEqualTo(PolicyReason.TASK_SCOPE_VIOLATION);
  }

  @Test
  @Tag("AT-TASK-02")
  void companyAllowButTaskDoesNotAllowTheOperationDenies() {
    TaskContract readOnly =
        PolicyTestKit.contract(List.of(Operation.SUPPORT_READ), List.of(), Environment.SANDBOX);
    PolicyDecision d =
        baseline.decide(
            refund(
                "order-A-1", "cust-A", usd(1_000), PolicyTestKit.bound(readOnly), FULL_AUTHORITY));
    assertThat(d.reason()).isEqualTo(PolicyReason.TASK_SCOPE_VIOLATION);
    // A resource absent from the contract is denied by default.
    assertThat(baseline.decide(read("ticket-A-9", PolicyTestKit.bound(readOnly))).reason())
        .isEqualTo(PolicyReason.TASK_SCOPE_VIOLATION);
  }

  @Test
  @Tag("AT-TASK-03")
  void taskAllowButCompanyDenyDenies() {
    PolicyDecision overCeiling = baseline.decide(refund("order-A-1", "cust-A", 10_001));
    assertThat(overCeiling.reason()).isEqualTo(PolicyReason.POLICY_DENIED);
    assertThat(overCeiling.determiningPolicies())
        .containsExactly("pilot-forbid-refund-over-ceiling");

    List<BundlePolicy> readsOnly = List.of(PilotBaseline.PERMIT_SUPPORT_READ);
    PolicyBundle noRefunds = variant(readsOnly, PilotBaseline.OBLIGATIONS);
    PolicyDecision defaultDeny = pdp(noRefunds).decide(refund("order-A-1", "cust-A", 1_000));
    assertThat(defaultDeny.reason()).isEqualTo(PolicyReason.POLICY_DENIED);
    assertThat(defaultDeny.determiningPolicies()).isEmpty();
  }

  @Test
  @Tag("AT-TASK-04")
  void insufficientPrincipalOrWorkloadAuthorityDenies() {
    Set<Operation> all =
        EnumSet.of(Operation.SUPPORT_READ, Operation.REFUND_CREATE, Operation.CUSTOMER_REPLY);
    TaskState task = PolicyTestKit.bound(PolicyTestKit.refundContract());
    Authority inactive = new Authority(false, all, all, 0);
    Authority noRefundPrincipal = new Authority(true, EnumSet.of(Operation.SUPPORT_READ), all, 0);
    Authority noRefundWorkload = new Authority(true, all, EnumSet.of(Operation.SUPPORT_READ), 0);
    assertThat(baseline.decide(refund("order-A-1", "cust-A", usd(1_000), task, inactive)).reason())
        .isEqualTo(PolicyReason.PRINCIPAL_NOT_AUTHORIZED);
    assertThat(
            baseline
                .decide(refund("order-A-1", "cust-A", usd(1_000), task, noRefundPrincipal))
                .reason())
        .isEqualTo(PolicyReason.PRINCIPAL_NOT_AUTHORIZED);
    assertThat(
            baseline
                .decide(refund("order-A-1", "cust-A", usd(1_000), task, noRefundWorkload))
                .reason())
        .isEqualTo(PolicyReason.WORKLOAD_NOT_AUTHORIZED);
    assertThat(
            baseline
                .decide(refund("order-A-1", "cust-A", usd(1_000), task, Authority.NONE))
                .reason())
        .isEqualTo(PolicyReason.PRINCIPAL_NOT_AUTHORIZED);
  }

  @Test
  @Tag("AT-DELEG-01")
  @Tag("INV-09")
  void delegatedRequestsAreDeniedInThePilot() {
    Set<Operation> all = EnumSet.of(Operation.SUPPORT_READ, Operation.REFUND_CREATE);
    PolicyDecision d =
        baseline.decide(
            refund(
                "order-A-1",
                "cust-A",
                usd(1_000),
                PolicyTestKit.bound(PolicyTestKit.refundContract()),
                new Authority(true, all, all, 1)));
    assertThat(d.reason()).isEqualTo(PolicyReason.DELEGATION_UNSUPPORTED);
  }

  // ---------------------------------------------------------------------------------------------
  // Obligations (AT-TASK-05)

  @Test
  @Tag("AT-TASK-05")
  @Tag("TINV-02")
  void weakerTaskObligationsNeverRemoveCompanyObligations() {
    PolicyDecision d =
        baseline.decide(
            refund(
                "order-A-1",
                "cust-A",
                usd(6_000),
                PolicyTestKit.bound(PolicyTestKit.weakObligationContract()),
                FULL_AUTHORITY));
    assertThat(d.outcome()).isEqualTo(DecisionOutcome.REQUIRE_APPROVAL);
    assertThat(types(d))
        .contains(ObligationType.EXACT_ACTION_APPROVAL, ObligationType.DUAL_CONTROL);
    assertThat(tier(d, ObligationType.EXACT_ACTION_APPROVAL)).isEqualTo(ApprovalTier.DUAL_CONTROL);

    // Even a bundle whose refund base rule is automatic keeps the platform minimum (SPEND_MONEY).
    List<ObligationRule> automatic = new ArrayList<>(PilotBaseline.OBLIGATIONS);
    automatic.removeIf(r -> r.id().startsWith("refund-"));
    automatic.add(
        new ObligationRule("refund-base", Operation.REFUND_CREATE, Optional.empty(), List.of()));
    PolicyDecision floor =
        pdp(variant(PilotBaseline.POLICIES, automatic))
            .decide(refund("order-A-1", "cust-A", 1_000));
    assertThat(tier(floor, ObligationType.EXACT_ACTION_APPROVAL))
        .isEqualTo(ApprovalTier.PRIVILEGED);
  }

  @Test
  void aStricterTaskObligationIsAdded() {
    TaskContract strict =
        PolicyTestKit.contract(
            List.of(Operation.SUPPORT_READ, Operation.REFUND_CREATE),
            List.of(
                new ApprovalObligation(
                    Operation.REFUND_CREATE,
                    ObligationType.SEPARATION_OF_DUTIES,
                    ApprovalTier.SEPARATION_OF_DUTIES,
                    Optional.of(usd(500)))),
            Environment.SANDBOX);
    PolicyDecision d =
        baseline.decide(
            refund("order-A-1", "cust-A", usd(1_000), PolicyTestKit.bound(strict), FULL_AUTHORITY));
    assertThat(types(d)).contains(ObligationType.SEPARATION_OF_DUTIES);
    assertThat(tier(d, ObligationType.EXACT_ACTION_APPROVAL))
        .isEqualTo(ApprovalTier.SEPARATION_OF_DUTIES);
  }

  @Test
  @Tag("FS-01")
  void missingObligationMetadataAndIncomparableCurrenciesDeny() {
    List<ObligationRule> noRefundRules = new ArrayList<>(PilotBaseline.OBLIGATIONS);
    noRefundRules.removeIf(r -> r.operation() == Operation.REFUND_CREATE);
    PolicyDecision missing =
        pdp(variant(PilotBaseline.POLICIES, noRefundRules))
            .decide(refund("order-A-1", "cust-A", 1_000));
    assertThat(missing.reason()).isEqualTo(PolicyReason.OBLIGATIONS_MISSING);
    assertThat(missing.outcome()).isEqualTo(DecisionOutcome.DENY);

    PolicyDecision euro =
        baseline.decide(
            refund(
                "order-A-1",
                "cust-A",
                new Money(1_000, "EUR"),
                PolicyTestKit.bound(PolicyTestKit.refundContract()),
                FULL_AUTHORITY));
    assertThat(euro.reason()).isEqualTo(PolicyReason.OBLIGATION_CURRENCY_MISMATCH);
  }

  // ---------------------------------------------------------------------------------------------
  // Heuristics (INV-12)

  @Test
  @Tag("AT-HEUR-01")
  @Tag("INV-12")
  void riskSignalsOnlyTighten() {
    TaskState task = PolicyTestKit.bound(PolicyTestKit.refundContract());
    PolicyDecision elevated =
        baseline.decide(withRisk(read("ticket-A-7", task), RiskLevel.ELEVATED));
    assertThat(elevated.outcome()).isEqualTo(DecisionOutcome.REQUIRE_APPROVAL);
    assertThat(
            baseline
                .decide(withRisk(read("ticket-A-7", task), RiskLevel.NONE, RiskLevel.BLOCK))
                .reason())
        .isEqualTo(PolicyReason.RISK_BLOCKED);
    // A low score, many "all clear" signals or no classifier at all never turns a denial into
    // allow.
    for (PolicyRequest denied :
        List.of(refund("order-B-1", "cust-B", 1_000), refund("order-A-1", "cust-A", 10_001))) {
      assertThat(baseline.decide(withRisk(denied, RiskLevel.NONE, RiskLevel.NONE)).denied())
          .isTrue();
      assertThat(baseline.decide(denied).denied()).isTrue();
    }
  }

  // ---------------------------------------------------------------------------------------------
  // Task reasons (ADR-0006 section 8)

  @Test
  @Tag("TASK-01")
  @Tag("AT-TASK-01")
  @Tag("AT-TASK-09")
  void taskMissingAndNotAssignedDenyWithTheSameSanitizedCode() {
    PolicyDecision missing =
        baseline.decide(read("ticket-A-7", new TaskState.Unresolved(TaskRejection.TASK_MISSING)));
    PolicyDecision notAssigned =
        baseline.decide(
            read("ticket-A-7", new TaskState.Unresolved(TaskRejection.TASK_NOT_ASSIGNED)));
    assertThat(missing.reason()).isEqualTo(PolicyReason.TASK_MISSING);
    assertThat(notAssigned.reason()).isEqualTo(PolicyReason.TASK_NOT_ASSIGNED);
    assertThat(missing.reason().agentFacingCode())
        .isEqualTo(notAssigned.reason().agentFacingCode())
        .isEqualTo("TASK_UNAVAILABLE");
  }

  @Test
  @Tag("TINV-07")
  void aTaskThatIsNotActiveOrOutsideItsWindowDenies() {
    TaskContract contract = PolicyTestKit.refundContract();
    TaskBindingRef ref =
        new TaskBindingRef(
            contract.taskId(), contract.contractVersion(), contract.contractDigest());
    for (TaskLifecycleState state :
        List.of(
            TaskLifecycleState.PAUSED,
            TaskLifecycleState.DRAFT,
            TaskLifecycleState.COMPLETED,
            TaskLifecycleState.EXPIRED,
            TaskLifecycleState.REVOKED)) {
      TaskState task =
          new TaskState.Bound(ref, 2, PolicyTestKit.snapshot(contract, state, 2), contract);
      assertThat(baseline.decide(read("ticket-A-7", task)).reason())
          .as(state.name())
          .isEqualTo(PolicyReason.TASK_NOT_ACTIVE);
    }
    PolicyRequest late = read("ticket-A-7", PolicyTestKit.bound(contract));
    PolicyRequest afterExpiry =
        new PolicyRequest(
            late.run(),
            late.adapter(),
            late.operation(),
            late.target(),
            late.task(),
            late.authority(),
            late.risk(),
            contract.validity().expiresAt());
    assertThat(baseline.decide(afterExpiry).reason()).isEqualTo(PolicyReason.TASK_NOT_ACTIVE);
  }

  @Test
  @Tag("TINV-12")
  void aStaleVersionOrGenerationDenies() {
    TaskContract contract = PolicyTestKit.refundContract();
    TaskBindingRef staleVersion =
        new TaskBindingRef(contract.taskId(), 2, contract.contractDigest());
    TaskState versionStale =
        new TaskState.Bound(
            staleVersion,
            2,
            PolicyTestKit.snapshot(contract, TaskLifecycleState.ACTIVE, 2),
            contract);
    assertThat(baseline.decide(read("ticket-A-7", versionStale)).reason())
        .isEqualTo(PolicyReason.TASK_VERSION_STALE);

    TaskState generationStale =
        new TaskState.Bound(
            new TaskBindingRef(contract.taskId(), 1, contract.contractDigest()),
            1,
            PolicyTestKit.snapshot(contract, TaskLifecycleState.ACTIVE, 3),
            contract);
    assertThat(baseline.decide(read("ticket-A-7", generationStale)).reason())
        .isEqualTo(PolicyReason.TASK_GENERATION_STALE);
    assertThat(PolicyReason.TASK_VERSION_STALE.agentFacingCode()).isEqualTo("TASK_STATE_CHANGED");
  }

  @Test
  @Tag("TASK-04")
  void anEnvironmentMismatchDenies() {
    TaskContract production =
        PolicyTestKit.contract(
            List.of(Operation.SUPPORT_READ, Operation.REFUND_CREATE),
            List.of(),
            Environment.PRODUCTION);
    assertThat(baseline.decide(read("ticket-A-7", PolicyTestKit.bound(production))).reason())
        .isEqualTo(PolicyReason.TASK_ENVIRONMENT_MISMATCH);
  }

  @Test
  @Tag("TASK-02")
  void aTaskOfAnotherWorkloadOrPrincipalDenies() {
    RunContext otherPrincipal =
        new RunContext(
            ACME,
            PolicyTestKit.WORKLOAD_A,
            PolicyTestKit.RUN_A,
            new dev.fuzegate.contracts.model.PrincipalId("user-other"),
            Environment.SANDBOX);
    PolicyRequest r = read("ticket-A-7", PolicyTestKit.bound(PolicyTestKit.refundContract()));
    PolicyRequest wrong =
        new PolicyRequest(
            otherPrincipal,
            r.adapter(),
            r.operation(),
            r.target(),
            r.task(),
            r.authority(),
            r.risk(),
            r.now());
    assertThat(baseline.decide(wrong).reason()).isEqualTo(PolicyReason.TASK_NOT_ASSIGNED);
  }

  // ---------------------------------------------------------------------------------------------
  // Registry, policy availability and evaluator failures

  @Test
  @Tag("AT-MED-05")
  @Tag("AT-SELF-01")
  void unregisteredOperationsAndMismatchedAdaptersAreUnsupported() {
    PolicyRequest r = read("ticket-A-7", PolicyTestKit.bound(PolicyTestKit.refundContract()));
    PolicyRequest model =
        new PolicyRequest(
            r.run(),
            new AdapterId("model-gateway"),
            Operation.MODEL_GENERATE,
            r.target(),
            r.task(),
            r.authority(),
            r.risk(),
            r.now());
    PolicyRequest wrongAdapter =
        new PolicyRequest(
            r.run(),
            CapabilityRegistry.PAYMENTS_ADAPTER,
            Operation.SUPPORT_READ,
            r.target(),
            r.task(),
            r.authority(),
            r.risk(),
            r.now());
    assertThat(baseline.decide(model).reason()).isEqualTo(PolicyReason.UNSUPPORTED_ACTION);
    assertThat(baseline.decide(wrongAdapter).reason()).isEqualTo(PolicyReason.UNSUPPORTED_ACTION);
  }

  @Test
  @Tag("FS-01")
  void noBundleOrAStaleBundleDenies() {
    TaskContract contract = PolicyTestKit.refundContract();
    PolicyRequest r = read("ticket-A-7", PolicyTestKit.bound(contract));
    // No active bundle for the tenant and environment.
    PolicyDecisionPoint empty =
        new PolicyDecisionPoint(CapabilityRegistry.PILOT, (t, e) -> Optional.empty(), evaluator);
    assertThat(empty.decide(r).reason()).isEqualTo(PolicyReason.POLICY_UNAVAILABLE);

    PolicyBundle shortLived =
        PilotBaseline.bundle(ACME, Environment.SANDBOX, 1, T0, Duration.ofDays(1));
    PolicyRequest later =
        new PolicyRequest(
            r.run(),
            r.adapter(),
            r.operation(),
            r.target(),
            r.task(),
            r.authority(),
            r.risk(),
            T0.plus(Duration.ofDays(2)));
    PolicyDecision stale = pdp(shortLived).decide(later);
    assertThat(stale.reason()).isEqualTo(PolicyReason.POLICY_STALE);
    assertThat(stale.reason().agentFacingCode()).isEqualTo("POLICY_UNAVAILABLE");
  }

  @Test
  @Tag("AT-FC-02")
  void evaluatorErrorsAndTimeoutsDeny() {
    List<BundlePolicy> withBrokenForbid = new ArrayList<>(PilotBaseline.POLICIES);
    withBrokenForbid.add(
        new BundlePolicy(
            "broken-forbid",
            PolicyEffect.FORBID,
            "forbid (principal, action == FuzeGate::Action::\"refund.create\", resource) when {"
                + " context has amount_minor && context.amount_minor * 9223372036854775807 > 0 };"));
    PolicyDecision error =
        pdp(variant(withBrokenForbid, PilotBaseline.OBLIGATIONS))
            .decide(refund("order-A-1", "cust-A", 1_000));
    assertThat(error.reason()).isEqualTo(PolicyReason.POLICY_EVALUATION_ERROR);

    for (EvaluationResult.Failure failure : EvaluationResult.Failure.values()) {
      PolicyEvaluator failing =
          new PolicyEvaluator() {
            @Override
            public Optional<EvaluationResult.Failure> prepare(LoadedPolicies policies) {
              return Optional.empty();
            }

            @Override
            public EvaluationResult evaluate(LoadedPolicies policies, CedarQuery query) {
              return new EvaluationResult.Failed(failure);
            }

            @Override
            public void close() {}
          };
      ActivePolicy policy = active(PolicyTestKit.baseline(1));
      PolicyDecision d =
          new PolicyDecisionPoint(CapabilityRegistry.PILOT, (t, e) -> Optional.of(policy), failing)
              .decide(read("ticket-A-7", PolicyTestKit.bound(PolicyTestKit.refundContract())));
      assertThat(d.denied()).as(failure.name()).isTrue();
      assertThat(d.reason())
          .isEqualTo(
              failure == EvaluationResult.Failure.TIMEOUT
                  ? PolicyReason.POLICY_TIMEOUT
                  : PolicyReason.POLICY_EVALUATION_ERROR);
    }
  }

  @Test
  @Tag("AT-TASK-09")
  void agentFacingCodesComeFromAFixedVocabularyWithoutInternalDetail() {
    Set<String> vocabulary =
        Set.of(
            "OK",
            "UNSUPPORTED_ACTION",
            "ACTION_DENIED",
            "TASK_UNAVAILABLE",
            "TASK_NOT_ACTIVE",
            "TASK_ENVIRONMENT_MISMATCH",
            "TASK_STATE_CHANGED",
            "TASK_SCOPE_VIOLATION",
            "POLICY_UNAVAILABLE",
            "APPROVAL_REQUIRED");
    for (PolicyReason reason : PolicyReason.values()) {
      assertThat(vocabulary).as(reason.name()).contains(reason.agentFacingCode());
    }
    // Principal, workload, company-policy, risk and obligation denials look identical to an agent.
    assertThat(
            java.util.stream.Stream.of(
                    PolicyReason.PRINCIPAL_NOT_AUTHORIZED,
                    PolicyReason.WORKLOAD_NOT_AUTHORIZED,
                    PolicyReason.POLICY_DENIED,
                    PolicyReason.RISK_BLOCKED,
                    PolicyReason.OBLIGATIONS_MISSING)
                .map(PolicyReason::agentFacingCode)
                .collect(Collectors.toSet()))
        .containsExactly("ACTION_DENIED");
  }

  private static PolicyBundle variant(
      List<BundlePolicy> policies, List<ObligationRule> obligations) {
    PolicyBundle base = PolicyTestKit.baseline(1);
    return new PolicyBundle(
        base.bundleId(),
        ACME,
        Environment.SANDBOX,
        1,
        base.schemaDigest(),
        base.issuedAt(),
        base.notBefore(),
        base.expiresAt(),
        policies,
        obligations);
  }
}
