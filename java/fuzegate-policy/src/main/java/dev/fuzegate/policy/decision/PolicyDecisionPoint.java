package dev.fuzegate.policy.decision;

import dev.fuzegate.contracts.action.Obligation;
import dev.fuzegate.contracts.model.Capability;
import dev.fuzegate.contracts.model.DecisionOutcome;
import dev.fuzegate.contracts.model.ObligationType;
import dev.fuzegate.contracts.model.PolicyRef;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.domain.task.TaskReferenceResolver;
import dev.fuzegate.domain.task.TaskReferenceResolver.RunContext;
import dev.fuzegate.domain.task.TaskReferenceResolver.TaskSnapshot;
import dev.fuzegate.domain.task.TaskRejection;
import dev.fuzegate.domain.task.TaskScope;
import dev.fuzegate.policy.bundle.ActivePolicy;
import dev.fuzegate.policy.bundle.PolicySource;
import dev.fuzegate.policy.capability.CapabilityRegistry;
import dev.fuzegate.policy.capability.CapabilityRegistry.Registration;
import dev.fuzegate.policy.capability.EffectClass;
import dev.fuzegate.policy.cedar.CedarQuery;
import dev.fuzegate.policy.evaluator.EvaluationResult;
import dev.fuzegate.policy.evaluator.PolicyEvaluator;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * The FuzeGate policy decision point (source plan sections 6 and 8; ADR-0004, ADR-0006, ADR-0009).
 *
 * <pre>
 *   allow  ⇔ registered ∧ no delegation ∧ active assigned in-scope task ∧ principal authority
 *            ∧ workload authority ∧ not risk-blocked ∧ Cedar allow (company policy + guards)
 *            ∧ obligations composable
 *   obligations = company ∪ platform minimum ∪ task ∪ risk   (strongest tier per type)
 * </pre>
 *
 * <p>Cheap deterministic checks run first and deny with a precise internal reason; only then is the
 * Cedar evaluator consulted. A Cedar deny is final. A Cedar allow is necessary but not sufficient:
 * obligations can still deny or require approval. Evaluator timeouts, errors and diagnostics deny.
 * Nothing in a request can supply a capability, risk level, mode, approval or task state: those
 * come from the trusted registry, trusted records and trusted signals only.
 */
public final class PolicyDecisionPoint {

  private final CapabilityRegistry registry;
  private final PolicySource policies;
  private final PolicyEvaluator evaluator;

  public PolicyDecisionPoint(
      CapabilityRegistry registry, PolicySource policies, PolicyEvaluator evaluator) {
    this.registry = registry;
    this.policies = policies;
    this.evaluator = evaluator;
  }

  public PolicyDecision decide(PolicyRequest request) {
    Optional<Registration> registered = registry.lookup(request.adapter(), request.operation());
    if (registered.isEmpty()) {
      return PolicyDecision.deny(PolicyReason.UNSUPPORTED_ACTION);
    }
    Registration registration = registered.get();
    for (Capability capability : registration.capabilities()) {
      if (CapabilityRegistry.PILOT_DENIED.contains(capability)) {
        return PolicyDecision.deny(PolicyReason.CAPABILITY_DENIED);
      }
    }
    if (request.authority().delegationDepth() != 0) {
      return PolicyDecision.deny(PolicyReason.DELEGATION_UNSUPPORTED);
    }

    Optional<PolicyReason> taskDenial = checkTask(request, registration);
    if (taskDenial.isPresent()) {
      return PolicyDecision.deny(taskDenial.get());
    }
    TaskState.Bound task = (TaskState.Bound) request.task();

    Authority authority = request.authority();
    if (!authority.principalActive()
        || !authority.principalOperations().contains(request.operation())) {
      return PolicyDecision.deny(PolicyReason.PRINCIPAL_NOT_AUTHORIZED);
    }
    if (!authority.workloadOperations().contains(request.operation())) {
      return PolicyDecision.deny(PolicyReason.WORKLOAD_NOT_AUTHORIZED);
    }
    RiskLevel risk = request.riskLevel();
    if (risk == RiskLevel.BLOCK) {
      return PolicyDecision.deny(PolicyReason.RISK_BLOCKED);
    }

    RunContext run = request.run();
    Optional<ActivePolicy> activePolicy = policies.active(run.tenant(), run.environment());
    if (activePolicy.isEmpty()
        || !activePolicy.get().bundle().tenant().equals(run.tenant())
        || activePolicy.get().bundle().environment() != run.environment()) {
      return PolicyDecision.deny(PolicyReason.POLICY_UNAVAILABLE);
    }
    ActivePolicy active = activePolicy.get();
    PolicyRef ref = active.ref();
    if (!active.usableAt(request.now())) {
      return PolicyDecision.deny(PolicyReason.POLICY_STALE, ref, Set.of());
    }

    EvaluationResult result =
        evaluator.evaluate(active.loaded(), query(request, registration, task, risk));
    return switch (result) {
      case EvaluationResult.Failed failed ->
          PolicyDecision.deny(
              failed.failure() == EvaluationResult.Failure.TIMEOUT
                  ? PolicyReason.POLICY_TIMEOUT
                  : PolicyReason.POLICY_EVALUATION_ERROR,
              ref,
              Set.of());
      case EvaluationResult.Denied denied ->
          PolicyDecision.deny(PolicyReason.POLICY_DENIED, ref, denied.policies());
      case EvaluationResult.Allowed allowed ->
          switch (ObligationComposer.compose(
              active.bundle(),
              registration,
              request.target().amount(),
              task.contract().approvalObligations(),
              risk)) {
            case ObligationComposer.Refused refused ->
                PolicyDecision.deny(refused.reason(), ref, allowed.policies());
            case ObligationComposer.Composed ok ->
                permit(ok.obligations(), ref, allowed.policies());
          };
    };
  }

  private static PolicyDecision permit(
      List<Obligation> obligations, PolicyRef ref, Set<String> determining) {
    boolean approval =
        obligations.stream().anyMatch(o -> o.type() == ObligationType.EXACT_ACTION_APPROVAL);
    return new PolicyDecision(
        approval ? DecisionOutcome.REQUIRE_APPROVAL : DecisionOutcome.ALLOW,
        PolicyReason.POLICY_ALLOWED,
        obligations,
        Optional.of(ref),
        determining);
  }

  /** Deterministic task checks (TINV-01..03, TINV-05, TINV-07, TINV-12). */
  private static Optional<PolicyReason> checkTask(
      PolicyRequest request, Registration registration) {
    if (request.task() instanceof TaskState.Unresolved unresolved) {
      return Optional.of(PolicyReason.of(unresolved.rejection()));
    }
    TaskState.Bound task = (TaskState.Bound) request.task();
    RunContext run = request.run();
    TaskSnapshot current = task.current();
    TaskContract contract = task.contract();
    if (!current.tenant().equals(run.tenant()) || !contract.tenant().equals(run.tenant())) {
      return Optional.of(PolicyReason.TASK_NOT_ASSIGNED);
    }
    Optional<TaskRejection> fresh =
        TaskReferenceResolver.checkCurrent(
            task.binding(), task.boundGeneration(), current, request.now());
    if (fresh.isPresent()) {
      return fresh.map(PolicyReason::of);
    }
    if (!contract.taskId().equals(current.task())
        || contract.contractVersion() != current.contractVersion()
        || !contract.contractDigest().equals(current.contractDigest())) {
      return Optional.of(PolicyReason.TASK_VERSION_STALE);
    }
    if (current.environment() != run.environment()) {
      return Optional.of(PolicyReason.TASK_ENVIRONMENT_MISMATCH);
    }
    Optional<TaskRejection> scope =
        TaskScope.checkRun(contract, run)
            .or(() -> TaskScope.checkOperation(contract, request.operation()));
    if (scope.isPresent()) {
      return scope.map(PolicyReason::of);
    }
    Target target = request.target();
    if (registration.effectClass() != EffectClass.READ_ONLY && target.owningCustomer().isEmpty()) {
      // Membership of an effect's target cannot be established without trusted ownership.
      return Optional.of(PolicyReason.TASK_SCOPE_VIOLATION);
    }
    if (!TaskScope.admitTarget(contract, target.kind(), target.id(), target.owningCustomer())) {
      return Optional.of(PolicyReason.TASK_SCOPE_VIOLATION);
    }
    return Optional.empty();
  }

  private static CedarQuery query(
      PolicyRequest request, Registration registration, TaskState.Bound task, RiskLevel risk) {
    RunContext run = request.run();
    Target target = request.target();
    return new CedarQuery(
        run.tenant().value(),
        run.environment(),
        request.operation(),
        new CedarQuery.Initiator(
            run.principal().value(),
            request.authority().principalActive(),
            request.authority().principalOperations()),
        new CedarQuery.Workload(run.workload().value(), request.authority().workloadOperations()),
        new CedarQuery.Resource(
            target.kind(), target.id().value(), target.owningCustomer().map(c -> c.value())),
        new CedarQuery.Task(
            task.current().task().value(), task.current().state(), task.current().environment()),
        // Every task check above passed; the engine's guard policies re-check the same facts.
        CedarQuery.TaskFacts.ALL_TRUE,
        registration.capabilities(),
        registration.effectClass(),
        registration.dataClasses(),
        request.authority().delegationDepth() != 0,
        risk,
        target.amount());
  }
}
