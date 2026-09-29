package dev.fuzegate.domain.approval;

import dev.fuzegate.contracts.SampleContracts;
import dev.fuzegate.contracts.action.ActionIdentity;
import dev.fuzegate.contracts.action.ApprovalEnvelope;
import dev.fuzegate.contracts.action.EffectCeiling;
import dev.fuzegate.contracts.action.EffectEstimate;
import dev.fuzegate.contracts.action.MutableStateBinding;
import dev.fuzegate.contracts.action.Obligation;
import dev.fuzegate.contracts.action.RefundCreateArguments;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.AdapterId;
import dev.fuzegate.contracts.model.ApprovalTier;
import dev.fuzegate.contracts.model.Capability;
import dev.fuzegate.contracts.model.DataClass;
import dev.fuzegate.contracts.model.DecisionOutcome;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.DestinationId;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.ExecutorId;
import dev.fuzegate.contracts.model.ExternalRef;
import dev.fuzegate.contracts.model.IdempotencyKey;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.ObligationType;
import dev.fuzegate.contracts.model.PolicyRef;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.RefundReason;
import dev.fuzegate.contracts.model.RequestId;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.Reversibility;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.WorkloadId;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.domain.resolution.RefundScope;
import dev.fuzegate.domain.resolution.RegisteredDestination;
import dev.fuzegate.domain.resolution.ResolvedRefund;
import dev.fuzegate.domain.resolution.TargetSnapshot;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * TEST-ONLY: a consistent refund awaiting approval (resolved action, trusted resolution, approval
 * envelope, decision and requirement), with every trusted input settable, so tests can change one
 * input at a time. Shared with the control and e2e tests through the domain test-jar.
 */
public final class ApprovalFixture {

  public static final Digest BUNDLE = new Digest("sha256:" + "1a".repeat(32));
  public static final Obligation PRIVILEGED =
      new Obligation(ObligationType.EXACT_ACTION_APPROVAL, ApprovalTier.PRIVILEGED);
  public static final Obligation DUAL =
      new Obligation(ObligationType.DUAL_CONTROL, ApprovalTier.DUAL_CONTROL);

  /**
   * One consistent refund awaiting approval.
   *
   * @param action resolved action
   * @param refund trusted resolution
   * @param envelope approval envelope
   * @param decision REQUIRE_APPROVAL decision
   * @param requirement approval requirement
   */
  public record Refund(
      ResolvedAction action,
      ResolvedRefund refund,
      ApprovalEnvelope envelope,
      DecisionFacts decision,
      ApprovalRequirement requirement) {

    public ApprovalPreview preview() {
      return RefundPreviews.of(envelope, action, refund, decision, requirement);
    }
  }

  // Everything below is a settable trusted input (defaults form a valid privileged refund).
  public TaskContract task = SampleContracts.taskContract();
  public String actionId = "act-fixture-0001";
  public TenantId tenant = SampleContracts.TENANT;
  public PrincipalId principal = SampleContracts.INITIATOR;
  public WorkloadId workload = SampleContracts.WORKLOAD;
  public RunId run = SampleContracts.RUN;
  public String order = "order-A-1";
  public String customer = "cust-A";
  public String payment = "pay-order-A-1";
  public String recipient = "pm-card-A-4242";
  public long amountMinor = 2_500;
  public long remainingMinor = 9_900;
  public String orderVersion = "etag-7";
  public long generation = 2;
  public PolicyRef policy = new PolicyRef(BUNDLE, 12);
  public long riskRevision = 4;
  public long killGeneration = 0;
  public ExecutorId executor = SampleContracts.EXECUTOR;
  public List<Obligation> obligations = List.of(PRIVILEGED);
  public String riskLevel = "NONE";
  public Instant resolvedAt = SampleContracts.T0;

  public Refund build() {
    Money amount = new Money(amountMinor, "USD");
    RefundCreateArguments args =
        new RefundCreateArguments(new ResourceId(order), amount, RefundReason.DAMAGED);
    TargetSnapshot snapshot =
        new TargetSnapshot(
            tenant,
            task.taskId(),
            task.contractVersion(),
            new ResourceId(order),
            new ResourceId(customer),
            new ResourceId(payment),
            new ExternalRef(recipient),
            new RegisteredDestination(
                new DestinationId("dest-synthetic-payments"),
                DestinationClass.PAYMENT_PROVIDER,
                Environment.SANDBOX),
            RefundScope.Basis.EXACT_ORDER,
            orderVersion);
    ResolvedRefund refund = new ResolvedRefund(args, snapshot, new Money(remainingMinor, "USD"));
    ActionIdentity identity =
        new ActionIdentity(tenant, principal, workload, run, Optional.empty(), List.of());
    TaskBindingRef taskRef =
        new TaskBindingRef(task.taskId(), task.contractVersion(), task.contractDigest());
    ResolvedAction action =
        new ResolvedAction(
            new ActionId(actionId),
            new RequestId("req-" + actionId),
            new IdempotencyKey("idem-" + actionId),
            SampleContracts.ZERO_DIGEST,
            identity,
            taskRef,
            new AdapterId("payments"),
            args,
            refund.targets(),
            Optional.of(refund.destination()),
            List.of(Capability.SPEND_MONEY),
            List.of(DataClass.PAYMENT, DataClass.CUSTOMER_PII),
            new EffectEstimate(Optional.of(amount), 1, 1, 0, Reversibility.IRREVERSIBLE, true),
            resolvedAt);
    ApprovalRequirement requirement =
        ApprovalRequirement.of(obligations, action.effect()).orElseThrow();
    ApprovalEnvelope envelope =
        new ApprovalEnvelope(
            action.actionId(),
            action.actionDigest(),
            identity,
            taskRef,
            new MutableStateBinding(
                refund.resourceVersions(), policy, riskRevision, killGeneration, generation),
            new EffectCeiling(Optional.of(amount), 1, 1),
            executor,
            requirement.tier());
    DecisionFacts decision =
        new DecisionFacts(
            DecisionOutcome.REQUIRE_APPROVAL,
            "POLICY_ALLOWED",
            obligations,
            policy,
            List.of("refund-within-limit"),
            riskLevel,
            riskRevision);
    return new Refund(action, refund, envelope, decision, requirement);
  }
}
