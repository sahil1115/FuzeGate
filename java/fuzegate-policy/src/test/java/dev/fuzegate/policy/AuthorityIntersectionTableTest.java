package dev.fuzegate.policy;

import static dev.fuzegate.policy.PolicyTestKit.ACME;
import static dev.fuzegate.policy.PolicyTestKit.GLOBEX;
import static dev.fuzegate.policy.PolicyTestKit.RUN;
import static dev.fuzegate.policy.PolicyTestKit.T0;
import static dev.fuzegate.policy.PolicyTestKit.id;
import static dev.fuzegate.policy.PolicyTestKit.usd;
import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.action.Obligation;
import dev.fuzegate.contracts.model.ApprovalTier;
import dev.fuzegate.contracts.model.DecisionOutcome;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.ObligationType;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.contracts.model.TaskLifecycleState;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.contracts.task.TaskTerms.ApprovalObligation;
import dev.fuzegate.domain.task.TaskReferenceResolver.TaskSnapshot;
import dev.fuzegate.domain.task.TaskRejection;
import dev.fuzegate.policy.bundle.ActivePolicy;
import dev.fuzegate.policy.bundle.BundleVerifier;
import dev.fuzegate.policy.bundle.PilotBaseline;
import dev.fuzegate.policy.bundle.PolicyBundle;
import dev.fuzegate.policy.bundle.PolicySource;
import dev.fuzegate.policy.capability.CapabilityRegistry;
import dev.fuzegate.policy.cedar.CedarSchema;
import dev.fuzegate.policy.decision.Authority;
import dev.fuzegate.policy.decision.PolicyDecision;
import dev.fuzegate.policy.decision.PolicyDecisionPoint;
import dev.fuzegate.policy.decision.PolicyReason;
import dev.fuzegate.policy.decision.PolicyRequest;
import dev.fuzegate.policy.decision.RiskLevel;
import dev.fuzegate.policy.decision.RiskSignal;
import dev.fuzegate.policy.decision.Target;
import dev.fuzegate.policy.decision.TaskState;
import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Checkpoint B1: the permission intersection (TINV-02) as an exhaustive table over the real Cedar
 * engine. Every combination of company policy, task scope and lifecycle, bound version and
 * generation, environment, target, tenant, initiating-principal and workload authority, trusted
 * risk and task obligations is decided, and compared with an oracle restated from the security
 * invariants rather than from the decision point:
 *
 * <pre>
 *   allow ⇔ company permits ∧ task resolved, ACTIVE, same tenant, current version and generation,
 *           same environment, operation and target in scope ∧ principal active and holding the
 *           operation ∧ workload registered for it ∧ risk below BLOCK
 * </pre>
 *
 * Any single failing authority denies with its own stable reason; several failing authorities deny.
 * Where the request is permitted, task obligations and risk can only add to company obligations,
 * never weaken them.
 */
@Tag("TINV-01")
@Tag("TINV-02")
@Tag("TINV-03")
@Tag("TINV-05")
@Tag("TINV-07")
@Tag("TINV-12")
@Tag("TASK-01")
@Tag("TASK-02")
@Tag("TASK-03")
@Tag("TASK-04")
@Tag("AT-TASK-01")
@Tag("AT-TASK-02")
@Tag("AT-TASK-03")
@Tag("AT-TASK-04")
@Tag("AT-TASK-05")
@Tag("AT-TASK-09")
@Tag("AT-TASK-12")
@Tag("AT-TASK-26")
@Tag("AT-HEUR-01")
@Tag("INV-12")
class AuthorityIntersectionTableTest {

  private final PolicyTestKit kit = new PolicyTestKit();
  private final PolicyTestKit.InProcessEvaluator evaluator = new PolicyTestKit.InProcessEvaluator();

  enum Company {
    BASELINE,
    READS_ONLY
  }

  enum TaskOps {
    REFUNDS,
    READS_ONLY
  }

  enum Lifecycle {
    ACTIVE,
    PAUSED,
    REVOKED,
    MISSING,
    NOT_ASSIGNED
  }

  enum Principal {
    OK,
    INACTIVE,
    LACKS_OPERATION
  }

  enum Risk {
    NO_CLASSIFIER,
    LOW_SCORES,
    ELEVATED,
    HIGH,
    BLOCK
  }

  enum TaskObligations {
    NONE,
    WEAKER,
    STRICTER
  }

  private final Map<Company, PolicyDecisionPoint> pdps = new EnumMap<>(Company.class);
  private final Map<String, TaskContract> contracts = new HashMap<>();

  private PolicyDecisionPoint pdp(Company company) {
    return pdps.computeIfAbsent(
        company,
        c -> {
          PolicyBundle bundle =
              new PolicyBundle(
                  "b1-table-" + c.name().toLowerCase(java.util.Locale.ROOT).replace('_', '-'),
                  ACME,
                  Environment.SANDBOX,
                  1,
                  CedarSchema.DIGEST,
                  T0,
                  T0,
                  T0.plus(Duration.ofDays(7)),
                  c == Company.BASELINE
                      ? PilotBaseline.POLICIES
                      : List.of(PilotBaseline.PERMIT_SUPPORT_READ),
                  PilotBaseline.OBLIGATIONS);
          ActivePolicy policy =
              new ActivePolicy(new BundleVerifier(kit.trust).verify(kit.reviewed(bundle), T0), T0);
          PolicySource source =
              (tenant, environment) ->
                  tenant.equals(ACME) && environment == Environment.SANDBOX
                      ? Optional.of(policy)
                      : Optional.empty();
          return new PolicyDecisionPoint(CapabilityRegistry.PILOT, source, evaluator);
        });
  }

  private TaskContract contract(TaskOps ops, boolean production, TaskObligations obligations) {
    return contracts.computeIfAbsent(
        ops + "/" + production + "/" + obligations,
        k ->
            PolicyTestKit.contract(
                ops == TaskOps.REFUNDS
                    ? List.of(Operation.SUPPORT_READ, Operation.REFUND_CREATE)
                    : List.of(Operation.SUPPORT_READ),
                // A contract's obligations may only name its allowed operations.
                ops == TaskOps.READS_ONLY
                    ? List.of()
                    : switch (obligations) {
                      case NONE -> List.of();
                      case WEAKER ->
                          List.of(
                              new ApprovalObligation(
                                  Operation.REFUND_CREATE,
                                  ObligationType.OUTPUT_BUFFERING,
                                  ApprovalTier.AUTOMATIC,
                                  Optional.empty()));
                      case STRICTER ->
                          List.of(
                              new ApprovalObligation(
                                  Operation.REFUND_CREATE,
                                  ObligationType.DUAL_CONTROL,
                                  ApprovalTier.DUAL_CONTROL,
                                  Optional.empty()));
                    },
                production ? Environment.PRODUCTION : Environment.SANDBOX));
  }

  /** The same contract at version 2 (the task was amended after the request was bound). */
  private static TaskContract nextVersion(TaskContract c) {
    return new TaskContract(
        c.taskId(),
        c.contractVersion() + 1,
        c.tenant(),
        c.initiatingPrincipal(),
        c.workloads(),
        c.lineage(),
        c.environment(),
        c.objective(),
        c.allowedOperations(),
        c.prohibitedOperations(),
        c.resources(),
        c.destinations(),
        c.ceilings(),
        c.approvalObligations(),
        c.validity(),
        c.completionConditions(),
        c.provenance());
  }

  private static TaskState task(
      Lifecycle lifecycle,
      TaskContract bound,
      boolean staleVersion,
      boolean staleGeneration,
      boolean crossTenant) {
    if (lifecycle == Lifecycle.MISSING) {
      return new TaskState.Unresolved(TaskRejection.TASK_MISSING);
    }
    if (lifecycle == Lifecycle.NOT_ASSIGNED) {
      return new TaskState.Unresolved(TaskRejection.TASK_NOT_ASSIGNED);
    }
    TaskContract current = staleVersion ? nextVersion(bound) : bound;
    TaskSnapshot snapshot =
        new TaskSnapshot(
            current.taskId(),
            crossTenant ? GLOBEX : current.tenant(),
            TaskLifecycleState.valueOf(lifecycle.name()),
            3,
            current.contractVersion(),
            current.contractDigest(),
            current.environment(),
            current.validity().notBefore(),
            current.validity().expiresAt());
    return new TaskState.Bound(
        new TaskBindingRef(bound.taskId(), bound.contractVersion(), bound.contractDigest()),
        staleGeneration ? 2 : 3,
        snapshot,
        current);
  }

  private static Authority authority(Principal principal, boolean workloadHoldsRefunds) {
    Set<Operation> all =
        EnumSet.of(Operation.SUPPORT_READ, Operation.REFUND_CREATE, Operation.CUSTOMER_REPLY);
    Set<Operation> reads = EnumSet.of(Operation.SUPPORT_READ);
    return new Authority(
        principal != Principal.INACTIVE,
        principal == Principal.LACKS_OPERATION ? reads : all,
        workloadHoldsRefunds ? all : reads,
        0);
  }

  private static List<RiskSignal> risk(Risk risk) {
    return switch (risk) {
      case NO_CLASSIFIER -> List.of();
      case LOW_SCORES ->
          List.of(
              new RiskSignal("classifier-low-score", RiskLevel.NONE),
              new RiskSignal("classifier-all-clear", RiskLevel.NONE));
      case ELEVATED -> List.of(new RiskSignal("classifier", RiskLevel.ELEVATED));
      case HIGH -> List.of(new RiskSignal("classifier", RiskLevel.HIGH));
      case BLOCK ->
          List.of(
              new RiskSignal("classifier-low-score", RiskLevel.NONE),
              new RiskSignal("classifier", RiskLevel.BLOCK));
    };
  }

  private static ApprovalTier tier(PolicyDecision d, ObligationType type) {
    return d.obligations().stream()
        .filter(o -> o.type() == type)
        .map(Obligation::tier)
        .findFirst()
        .orElse(null);
  }

  @Test
  void everyCombinationOfAuthoritiesIsDecidedAsTheIntersection() {
    List<String> mismatches = new ArrayList<>();
    int mismatchCount = 0;
    int rows = 0;
    int allowed = 0;
    int singleFault = 0;
    for (Company company : Company.values()) {
      for (long amount : new long[] {1_000, 6_000, 10_001}) {
        for (TaskOps ops : TaskOps.values()) {
          for (Lifecycle lifecycle : Lifecycle.values()) {
            for (boolean staleVersion : new boolean[] {false, true}) {
              for (boolean staleGeneration : new boolean[] {false, true}) {
                for (boolean production : new boolean[] {false, true}) {
                  for (boolean outOfScope : new boolean[] {false, true}) {
                    for (boolean crossTenant : new boolean[] {false, true}) {
                      for (Principal principal : Principal.values()) {
                        for (boolean workload : new boolean[] {true, false}) {
                          for (Risk risk : Risk.values()) {
                            for (TaskObligations obligations : TaskObligations.values()) {
                              rows++;
                              TaskContract bound = contract(ops, production, obligations);
                              PolicyRequest request =
                                  new PolicyRequest(
                                      RUN,
                                      CapabilityRegistry.PAYMENTS_ADAPTER,
                                      Operation.REFUND_CREATE,
                                      new Target(
                                          ResourceKind.ORDER,
                                          id(outOfScope ? "order-B-1" : "order-A-1"),
                                          Optional.of(id(outOfScope ? "cust-B" : "cust-A")),
                                          Optional.of(usd(amount))),
                                      task(
                                          lifecycle,
                                          bound,
                                          staleVersion,
                                          staleGeneration,
                                          crossTenant),
                                      authority(principal, workload),
                                      risk(risk),
                                      T0);
                              // The oracle: every authority that fails, with its own reason.
                              List<PolicyReason> faults = new ArrayList<>();
                              boolean resolved =
                                  lifecycle != Lifecycle.MISSING
                                      && lifecycle != Lifecycle.NOT_ASSIGNED;
                              if (!resolved) {
                                faults.add(
                                    lifecycle == Lifecycle.MISSING
                                        ? PolicyReason.TASK_MISSING
                                        : PolicyReason.TASK_NOT_ASSIGNED);
                              } else {
                                if (crossTenant) {
                                  faults.add(PolicyReason.TASK_NOT_ASSIGNED);
                                }
                                if (lifecycle != Lifecycle.ACTIVE) {
                                  faults.add(PolicyReason.TASK_NOT_ACTIVE);
                                }
                                if (staleVersion) {
                                  faults.add(PolicyReason.TASK_VERSION_STALE);
                                }
                                if (staleGeneration) {
                                  faults.add(PolicyReason.TASK_GENERATION_STALE);
                                }
                                if (production) {
                                  faults.add(PolicyReason.TASK_ENVIRONMENT_MISMATCH);
                                }
                                if (ops == TaskOps.READS_ONLY || outOfScope) {
                                  faults.add(PolicyReason.TASK_SCOPE_VIOLATION);
                                }
                              }
                              if (principal != Principal.OK) {
                                faults.add(PolicyReason.PRINCIPAL_NOT_AUTHORIZED);
                              }
                              if (!workload) {
                                faults.add(PolicyReason.WORKLOAD_NOT_AUTHORIZED);
                              }
                              if (risk == Risk.BLOCK) {
                                faults.add(PolicyReason.RISK_BLOCKED);
                              }
                              if (company == Company.READS_ONLY || amount > 10_000) {
                                faults.add(PolicyReason.POLICY_DENIED);
                              }

                              PolicyDecision decision = pdp(company).decide(request);
                              String row =
                                  String.join(
                                      " ",
                                      company.name(),
                                      Long.toString(amount),
                                      ops.name(),
                                      lifecycle.name(),
                                      "staleVersion=" + staleVersion,
                                      "staleGeneration=" + staleGeneration,
                                      "production=" + production,
                                      "outOfScope=" + outOfScope,
                                      "crossTenant=" + crossTenant,
                                      principal.name(),
                                      "workload=" + workload,
                                      risk.name(),
                                      obligations.name());
                              if (!faults.isEmpty()) {
                                if (!decision.denied()
                                    || (faults.size() == 1 && decision.reason() != faults.get(0))) {
                                  mismatchCount++;
                                  mismatches.add(
                                      row
                                          + ": expected DENY "
                                          + faults
                                          + " but was "
                                          + decision.outcome()
                                          + " "
                                          + decision.reason());
                                }
                                if (faults.size() == 1) {
                                  singleFault++;
                                }
                                continue;
                              }
                              allowed++;
                              // Permitted: exact-action approval is always required for a refund,
                              // at least PRIVILEGED (company base rule); nothing weakens it.
                              ApprovalTier exact =
                                  tier(decision, ObligationType.EXACT_ACTION_APPROVAL);
                              boolean ok =
                                  decision.outcome() == DecisionOutcome.REQUIRE_APPROVAL
                                      && exact != null
                                      && exact.compareTo(ApprovalTier.PRIVILEGED) >= 0;
                              if (amount >= PilotBaseline.DUAL_CONTROL_MINOR
                                  || obligations == TaskObligations.STRICTER) {
                                ApprovalTier dual = tier(decision, ObligationType.DUAL_CONTROL);
                                ok &=
                                    dual != null
                                        && dual.compareTo(ApprovalTier.DUAL_CONTROL) >= 0
                                        && exact != null
                                        && exact.compareTo(dual) >= 0;
                              }
                              if (!ok) {
                                mismatchCount++;
                                mismatches.add(
                                    row
                                        + ": expected REQUIRE_APPROVAL with company obligations"
                                        + " but was "
                                        + decision.outcome()
                                        + " "
                                        + decision.obligations());
                              }
                            }
                          }
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
    assertThat(mismatches.subList(0, Math.min(20, mismatches.size())))
        .as("first of %d mismatches", mismatchCount)
        .isEmpty();
    // The table covered every combination, with permitted and single-fault rows of each kind.
    assertThat(rows).isEqualTo(2 * 3 * 2 * 5 * 2 * 2 * 2 * 2 * 2 * 3 * 2 * 5 * 3);
    assertThat(allowed).isEqualTo(2 * 4 * 3); // two in-ceiling amounts, four risks, 3 obligations
    assertThat(singleFault).isGreaterThan(300);
  }
}
