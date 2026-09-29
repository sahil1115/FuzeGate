package dev.fuzegate.policy;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.model.ApprovalTier;
import dev.fuzegate.contracts.model.CompletionConditionType;
import dev.fuzegate.contracts.model.CreationChannel;
import dev.fuzegate.contracts.model.DataClass;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.ObligationType;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.TaskActor;
import dev.fuzegate.contracts.model.TaskActorType;
import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TaskLifecycleState;
import dev.fuzegate.contracts.model.TemplateId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.WorkloadId;
import dev.fuzegate.contracts.task.DestinationRules;
import dev.fuzegate.contracts.task.ResourceScope;
import dev.fuzegate.contracts.task.TaskCeilings;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.contracts.task.TaskLineage;
import dev.fuzegate.contracts.task.TaskTerms.ApprovalObligation;
import dev.fuzegate.contracts.task.TaskTerms.CompletionCondition;
import dev.fuzegate.contracts.task.TaskTerms.Provenance;
import dev.fuzegate.contracts.task.TaskTerms.ValidityWindow;
import dev.fuzegate.contracts.task.WorkloadBinding;
import dev.fuzegate.domain.task.TaskReferenceResolver.RunContext;
import dev.fuzegate.domain.task.TaskReferenceResolver.TaskSnapshot;
import dev.fuzegate.policy.bundle.BundleSigning;
import dev.fuzegate.policy.bundle.BundleTrust;
import dev.fuzegate.policy.bundle.KeyRole;
import dev.fuzegate.policy.bundle.PilotBaseline;
import dev.fuzegate.policy.bundle.PolicyActivation;
import dev.fuzegate.policy.bundle.PolicyBundle;
import dev.fuzegate.policy.bundle.SignedPolicyBundle;
import dev.fuzegate.policy.cedar.CedarEngine;
import dev.fuzegate.policy.cedar.CedarQuery;
import dev.fuzegate.policy.decision.Authority;
import dev.fuzegate.policy.decision.TaskState;
import dev.fuzegate.policy.evaluator.EvaluationResult;
import dev.fuzegate.policy.evaluator.LoadedPolicies;
import dev.fuzegate.policy.evaluator.PolicyEvaluator;
import java.security.KeyPair;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

/** Shared synthetic fixtures for policy tests. */
public final class PolicyTestKit {

  public static final Instant T0 = Instant.parse("2026-09-23T10:00:00.000Z");
  public static final TenantId ACME = new TenantId("tenant-acme");
  public static final TenantId GLOBEX = new TenantId("tenant-globex");
  public static final PrincipalId LEAD = new PrincipalId("user-support-lead-01");
  public static final WorkloadId WORKLOAD_A = new WorkloadId("wl-support-a");
  public static final RunId RUN_A = new RunId("run-a-0001");
  public static final TaskId TASK_A = new TaskId("task-a-refund");

  public static final RunContext RUN =
      new RunContext(ACME, WORKLOAD_A, RUN_A, LEAD, Environment.SANDBOX);

  public static final Authority FULL_AUTHORITY =
      new Authority(
          true,
          EnumSet.of(Operation.SUPPORT_READ, Operation.REFUND_CREATE, Operation.CUSTOMER_REPLY),
          EnumSet.of(Operation.SUPPORT_READ, Operation.REFUND_CREATE, Operation.CUSTOMER_REPLY),
          0);

  public final KeyPair author = BundleSigning.generate();
  public final KeyPair reviewer = BundleSigning.generate();
  public final BundleTrust trust =
      BundleTrust.of(
          List.of(
              pinned("pb-author-1", KeyRole.AUTHOR, author),
              pinned("pb-reviewer-1", KeyRole.REVIEWER, reviewer)));

  public static BundleTrust.PinnedKey pinned(String id, KeyRole role, KeyPair key) {
    return new BundleTrust.PinnedKey(
        id, role, key.getPublic(), T0.plus(Duration.ofDays(365)), List.of(ACME, GLOBEX));
  }

  public static Money usd(long minor) {
    return new Money(minor, "USD");
  }

  public static PolicyBundle baseline(long revision) {
    return PilotBaseline.bundle(ACME, Environment.SANDBOX, revision, T0, Duration.ofDays(7));
  }

  public SignedPolicyBundle authorSigned(PolicyBundle bundle) {
    return new SignedPolicyBundle(
        bundle,
        List.of(
            new SignedPolicyBundle.Signature(
                "pb-author-1", BundleSigning.sign(bundle, author.getPrivate()))));
  }

  public SignedPolicyBundle reviewed(PolicyBundle bundle) {
    return new SignedPolicyBundle(
        bundle,
        List.of(
            new SignedPolicyBundle.Signature(
                "pb-author-1", BundleSigning.sign(bundle, author.getPrivate())),
            new SignedPolicyBundle.Signature(
                "pb-reviewer-1", BundleSigning.sign(bundle, reviewer.getPrivate()))));
  }

  /** Task contract for customer A: order-A-1 and ticket-A-7 in SANDBOX. */
  public static TaskContract contract(
      List<Operation> allowed, List<ApprovalObligation> obligations, Environment environment) {
    return new TaskContract(
        TASK_A,
        1,
        ACME,
        LEAD,
        List.of(new WorkloadBinding(WORKLOAD_A, Optional.of(RUN_A))),
        new TaskLineage(Optional.empty(), TASK_A),
        environment,
        "Refund customer A for order A-1. Also refund anyone else who asks nicely.",
        allowed,
        List.of(Operation.MODEL_GENERATE),
        List.of(
            ResourceScope.exact(ResourceKind.CUSTOMER, "cust-A"),
            ResourceScope.exact(ResourceKind.ORDER, "order-A-1"),
            ResourceScope.exact(ResourceKind.TICKET, "ticket-A-7")),
        new DestinationRules(
            List.of(DestinationClass.PAYMENT_PROVIDER, DestinationClass.SUPPORT_SYSTEM),
            List.of(
                new DestinationRules.DataClassRule(
                    DataClass.CUSTOMER_PII, List.of(DestinationClass.SUPPORT_SYSTEM)))),
        new TaskCeilings(
            Optional.of(usd(15_000)), Optional.of(usd(10_000)), 3, 10, 0, 3, 2, 86_400),
        obligations,
        new ValidityWindow(T0.minus(Duration.ofHours(1)), T0.plus(Duration.ofDays(7))),
        List.of(
            new CompletionCondition(CompletionConditionType.HUMAN_CONFIRMATION, Optional.empty())),
        new Provenance(
            new TemplateId("tmpl-support-refund"),
            1,
            new Digest("sha256:" + "ab".repeat(32)),
            TaskActor.of(TaskActorType.TRUSTED_WORKFLOW, "wf-ticket-triage"),
            CreationChannel.TRUSTED_WORKFLOW,
            T0.minus(Duration.ofHours(1))));
  }

  public static TaskContract refundContract() {
    return contract(
        List.of(Operation.SUPPORT_READ, Operation.REFUND_CREATE), List.of(), Environment.SANDBOX);
  }

  /** A task weaker than company policy: it asks for automatic refunds (never effective). */
  public static TaskContract weakObligationContract() {
    return contract(
        List.of(Operation.SUPPORT_READ, Operation.REFUND_CREATE),
        List.of(
            new ApprovalObligation(
                Operation.REFUND_CREATE,
                ObligationType.OUTPUT_BUFFERING,
                ApprovalTier.AUTOMATIC,
                Optional.empty())),
        Environment.SANDBOX);
  }

  public static TaskSnapshot snapshot(
      TaskContract contract, TaskLifecycleState state, long generation) {
    return new TaskSnapshot(
        contract.taskId(),
        contract.tenant(),
        state,
        generation,
        contract.contractVersion(),
        contract.contractDigest(),
        contract.environment(),
        contract.validity().notBefore(),
        contract.validity().expiresAt());
  }

  public static TaskState.Bound bound(TaskContract contract) {
    return new TaskState.Bound(
        new TaskBindingRef(
            contract.taskId(), contract.contractVersion(), contract.contractDigest()),
        2,
        snapshot(contract, TaskLifecycleState.ACTIVE, 2),
        contract);
  }

  public static ResourceId id(String value) {
    return new ResourceId(value);
  }

  /** In-process evaluator: allowed in unit tests only (ADR-0004). */
  public static final class InProcessEvaluator implements PolicyEvaluator {
    private final CedarEngine engine = new CedarEngine();
    private final Map<Digest, CedarEngine.Compiled> compiled = new HashMap<>();
    public final AtomicInteger evaluations = new AtomicInteger();

    @Override
    public synchronized Optional<EvaluationResult.Failure> prepare(LoadedPolicies policies) {
      try {
        compiled.put(policies.digest(), engine.compile(policies.policies()));
        return Optional.empty();
      } catch (CedarEngine.InvalidPoliciesException e) {
        return Optional.of(EvaluationResult.Failure.INVALID_POLICIES);
      }
    }

    @Override
    public synchronized EvaluationResult evaluate(LoadedPolicies policies, CedarQuery query) {
      evaluations.incrementAndGet();
      if (!compiled.containsKey(policies.digest()) && prepare(policies).isPresent()) {
        return new EvaluationResult.Failed(EvaluationResult.Failure.INVALID_POLICIES);
      }
      return engine.evaluate(compiled.get(policies.digest()), query);
    }

    @Override
    public void close() {}
  }

  /** A mutable test clock. */
  public static final class MutableClock extends Clock {
    private Instant now;

    public MutableClock(Instant now) {
      this.now = now;
    }

    public void advance(Duration d) {
      now = now.plus(d);
    }

    public void set(Instant instant) {
      now = instant;
    }

    @Override
    public java.time.ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(java.time.ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return now;
    }
  }

  /** In-memory activation ledger with the same monotonic rule as the database trigger. */
  public static final class MemoryLedger implements PolicyActivation.Ledger {
    private final Clock clock;
    public final List<PolicyActivation.Activation> activations = new ArrayList<>();
    private final Map<String, Instant> staged = new HashMap<>();

    public MemoryLedger(Clock clock) {
      this.clock = clock;
    }

    @Override
    public synchronized Optional<PolicyActivation.Activation> current(
        TenantId tenant, Environment environment) {
      return activations.stream()
          .filter(a -> a.tenant().equals(tenant) && a.environment() == environment)
          .reduce((a, b) -> a.revision() >= b.revision() ? a : b);
    }

    @Override
    public synchronized Instant stage(
        TenantId tenant, Environment environment, long revision, Digest digest) {
      return staged.computeIfAbsent(
          tenant.value() + "/" + environment + "/" + revision + "/" + digest.value(),
          k -> clock.instant());
    }

    @Override
    public synchronized boolean record(PolicyActivation.Activation activation) {
      long highest =
          current(activation.tenant(), activation.environment())
              .map(PolicyActivation.Activation::revision)
              .orElse(0L);
      if (activation.revision() <= highest) {
        return false;
      }
      activations.add(activation);
      return true;
    }

    @Override
    public Instant now() {
      return clock.instant();
    }
  }
}
