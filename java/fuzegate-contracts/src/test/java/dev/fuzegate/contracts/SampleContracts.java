package dev.fuzegate.contracts;

import dev.fuzegate.contracts.action.ActionIdentity;
import dev.fuzegate.contracts.action.ApprovalEnvelope;
import dev.fuzegate.contracts.action.ApprovalGrant;
import dev.fuzegate.contracts.action.Decision;
import dev.fuzegate.contracts.action.DurableEffect;
import dev.fuzegate.contracts.action.EffectCeiling;
import dev.fuzegate.contracts.action.EffectEstimate;
import dev.fuzegate.contracts.action.ExecutionEnvelope;
import dev.fuzegate.contracts.action.ExecutionIntent;
import dev.fuzegate.contracts.action.MutableStateBinding;
import dev.fuzegate.contracts.action.Obligation;
import dev.fuzegate.contracts.action.OutcomeReceipt;
import dev.fuzegate.contracts.action.RefundCreateArguments;
import dev.fuzegate.contracts.action.Reservation;
import dev.fuzegate.contracts.action.ReservationLine;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.action.ResolvedDestination;
import dev.fuzegate.contracts.action.ResourceVersion;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.AdapterId;
import dev.fuzegate.contracts.model.ApprovalTier;
import dev.fuzegate.contracts.model.BindingId;
import dev.fuzegate.contracts.model.Capability;
import dev.fuzegate.contracts.model.ChangeRequestId;
import dev.fuzegate.contracts.model.ChangeRequestStatus;
import dev.fuzegate.contracts.model.CompletionConditionType;
import dev.fuzegate.contracts.model.CreationChannel;
import dev.fuzegate.contracts.model.DataClass;
import dev.fuzegate.contracts.model.DecisionId;
import dev.fuzegate.contracts.model.DecisionOutcome;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.DestinationId;
import dev.fuzegate.contracts.model.EffectId;
import dev.fuzegate.contracts.model.EffectStatus;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.EventId;
import dev.fuzegate.contracts.model.ExecutionOutcome;
import dev.fuzegate.contracts.model.ExecutorId;
import dev.fuzegate.contracts.model.ExternalRef;
import dev.fuzegate.contracts.model.GrantId;
import dev.fuzegate.contracts.model.IdempotencyKey;
import dev.fuzegate.contracts.model.IntentId;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.ObligationType;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.PolicyRef;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.Quantity;
import dev.fuzegate.contracts.model.QuantityUnit;
import dev.fuzegate.contracts.model.ReceiptId;
import dev.fuzegate.contracts.model.ReceiptSource;
import dev.fuzegate.contracts.model.RefundReason;
import dev.fuzegate.contracts.model.RequestId;
import dev.fuzegate.contracts.model.ReservationDimension;
import dev.fuzegate.contracts.model.ReservationId;
import dev.fuzegate.contracts.model.ReservationState;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.ResourceRef;
import dev.fuzegate.contracts.model.Reversibility;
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
import dev.fuzegate.contracts.task.TaskBinding;
import dev.fuzegate.contracts.task.TaskCeilings;
import dev.fuzegate.contracts.task.TaskChangeRequest;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.contracts.task.TaskLifecycleEvent;
import dev.fuzegate.contracts.task.TaskLineage;
import dev.fuzegate.contracts.task.TaskTerms.ApprovalObligation;
import dev.fuzegate.contracts.task.TaskTerms.CompletionCondition;
import dev.fuzegate.contracts.task.TaskTerms.Provenance;
import dev.fuzegate.contracts.task.TaskTerms.ValidityWindow;
import dev.fuzegate.contracts.task.WorkloadBinding;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * Synthetic, deterministic samples of every contract for the pilot scenario: tenant-acme, customer
 * A (cust-A / order-A-1 / ticket-A-7) in SANDBOX, task task-refund-cust-a-0001. Shared with other
 * modules' tests through the fuzegate-contracts test-jar.
 */
public final class SampleContracts {

  public static final Instant T0 = Instant.parse("2026-09-23T10:00:00.000Z");
  public static final TenantId TENANT = new TenantId("tenant-acme");
  public static final TaskId TASK_A = new TaskId("task-refund-cust-a-0001");
  public static final WorkloadId WORKLOAD = new WorkloadId("wl-support-agent");
  public static final RunId RUN = new RunId("run-0001");
  public static final PrincipalId INITIATOR = new PrincipalId("user-support-lead-01");
  public static final ExecutorId EXECUTOR = new ExecutorId("executor-refunds-01");
  public static final Digest ZERO_DIGEST = new Digest("sha256:" + "0".repeat(64));
  public static final Digest BUNDLE_DIGEST = new Digest("sha256:" + "1a".repeat(32));

  private SampleContracts() {}

  public static Money usd(long minorUnits) {
    return new Money(minorUnits, "USD");
  }

  public static TaskContract taskContract() {
    return new TaskContract(
        TASK_A,
        1,
        TENANT,
        INITIATOR,
        List.of(new WorkloadBinding(WORKLOAD, Optional.of(RUN))),
        new TaskLineage(Optional.empty(), TASK_A),
        Environment.SANDBOX,
        "Refund customer A for the damaged item on order A-1 and read the related ticket.",
        List.of(Operation.REFUND_CREATE, Operation.SUPPORT_READ),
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
        new TaskCeilings(Optional.of(usd(5000)), Optional.of(usd(5000)), 3, 10, 0, 1, 2, 86_400),
        List.of(
            new ApprovalObligation(
                Operation.REFUND_CREATE,
                ObligationType.EXACT_ACTION_APPROVAL,
                ApprovalTier.PRIVILEGED,
                Optional.empty())),
        new ValidityWindow(
            Instant.parse("2026-09-23T00:00:00.000Z"), Instant.parse("2026-09-30T00:00:00.000Z")),
        List.of(
            new CompletionCondition(
                CompletionConditionType.REFUND_RECORDED_FOR_ORDER,
                Optional.of(new ResourceRef(ResourceKind.ORDER, new ResourceId("order-A-1"))))),
        new Provenance(
            new TemplateId("tmpl-support-refund"),
            3,
            new Digest("sha256:" + "ab".repeat(32)),
            TaskActor.of(TaskActorType.TRUSTED_WORKFLOW, "wf-ticket-triage"),
            CreationChannel.TRUSTED_WORKFLOW,
            Instant.parse("2026-09-23T00:00:00.000Z")));
  }

  public static TaskBindingRef taskRef() {
    TaskContract contract = taskContract();
    return new TaskBindingRef(
        contract.taskId(), contract.contractVersion(), contract.contractDigest());
  }

  public static ActionIdentity identity() {
    return new ActionIdentity(TENANT, INITIATOR, WORKLOAD, RUN, Optional.empty(), List.of());
  }

  public static ResolvedAction resolvedRefund(String orderId, long minorUnits) {
    return new ResolvedAction(
        new ActionId("act-0001"),
        new RequestId("req-refund-0001"),
        new IdempotencyKey("idem-refund-0001"),
        ZERO_DIGEST,
        identity(),
        taskRef(),
        new AdapterId("adapter-refunds-synthetic"),
        new RefundCreateArguments(new ResourceId(orderId), usd(minorUnits), RefundReason.DAMAGED),
        List.of(
            new ResourceRef(ResourceKind.ORDER, new ResourceId(orderId)),
            new ResourceRef(ResourceKind.PAYMENT, new ResourceId("pay-" + orderId))),
        Optional.of(
            new ResolvedDestination(
                new DestinationId("dest-synthetic-payments"), DestinationClass.PAYMENT_PROVIDER)),
        List.of(Capability.SPEND_MONEY),
        List.of(DataClass.PAYMENT, DataClass.CUSTOMER_PII),
        new EffectEstimate(Optional.of(usd(minorUnits)), 1, 0, 0, Reversibility.IRREVERSIBLE, true),
        T0);
  }

  public static ResolvedAction resolvedRefund() {
    return resolvedRefund("order-A-1", 2500);
  }

  public static MutableStateBinding state() {
    return new MutableStateBinding(
        List.of(
            new ResourceVersion(
                new ResourceRef(ResourceKind.ORDER, new ResourceId("order-A-1")), "etag-7"),
            new ResourceVersion(
                new ResourceRef(ResourceKind.PAYMENT, new ResourceId("pay-order-A-1")), "etag-3")),
        new PolicyRef(BUNDLE_DIGEST, 12),
        4,
        0,
        2);
  }

  public static Decision decision() {
    ResolvedAction action = resolvedRefund();
    return new Decision(
        new DecisionId("dec-0001"),
        action.actionId(),
        action.actionDigest(),
        TENANT,
        taskRef(),
        2,
        DecisionOutcome.REQUIRE_APPROVAL,
        List.of("REFUND_REQUIRES_PRIVILEGED_APPROVAL", "TASK_SCOPE_OK"),
        List.of(new Obligation(ObligationType.EXACT_ACTION_APPROVAL, ApprovalTier.PRIVILEGED)),
        new PolicyRef(BUNDLE_DIGEST, 12),
        4,
        T0.plusSeconds(1));
  }

  public static ApprovalEnvelope envelope() {
    ResolvedAction action = resolvedRefund();
    return new ApprovalEnvelope(
        action.actionId(),
        action.actionDigest(),
        identity(),
        taskRef(),
        state(),
        new EffectCeiling(Optional.of(usd(2500)), 1, 0),
        EXECUTOR,
        ApprovalTier.PRIVILEGED);
  }

  public static ApprovalGrant grant() {
    ApprovalEnvelope envelope = envelope();
    return new ApprovalGrant(
        new GrantId("grant-0001"),
        envelope,
        envelope.digest(),
        List.of(new PrincipalId("user-approver-07")),
        "0123456789abcdef0123456789abcdef",
        T0.plusSeconds(60),
        T0.plusSeconds(660));
  }

  public static Reservation reservation() {
    ResolvedAction action = resolvedRefund();
    return new Reservation(
        new ReservationId("rsv-0001"),
        action.actionId(),
        action.actionDigest(),
        TENANT,
        taskRef(),
        TASK_A,
        List.of(
            new ReservationLine(
                ReservationDimension.TENANT, TENANT.value(), Quantity.of(usd(2500))),
            new ReservationLine(ReservationDimension.TASK, TASK_A.value(), Quantity.of(usd(2500))),
            new ReservationLine(
                ReservationDimension.ROOT_LINEAGE, TASK_A.value(), Quantity.of(usd(2500))),
            new ReservationLine(
                ReservationDimension.TASK, TASK_A.value(), Quantity.count(QuantityUnit.COUNT, 1))),
        ReservationState.HELD,
        T0.plusSeconds(700),
        T0.plusSeconds(1600));
  }

  public static ExecutionEnvelope executionEnvelope() {
    ResolvedAction action = resolvedRefund();
    return new ExecutionEnvelope(
        action.actionId(),
        action.actionDigest(),
        TENANT,
        taskRef(),
        state(),
        EXECUTOR,
        new ReservationId("rsv-0001"),
        Optional.of(new GrantId("grant-0001")),
        Optional.of(envelope().digest()),
        new IdempotencyKey("prov-idem-act-0001"),
        T0.plusSeconds(900));
  }

  public static ExecutionIntent intent() {
    ExecutionEnvelope envelope = executionEnvelope();
    return new ExecutionIntent(
        new IntentId("int-0001"), envelope, envelope.digest(), 1, T0.plusSeconds(710));
  }

  public static OutcomeReceipt receipt(ExecutionOutcome outcome) {
    ResolvedAction action = resolvedRefund();
    boolean succeeded = outcome == ExecutionOutcome.SUCCEEDED;
    return new OutcomeReceipt(
        new ReceiptId("rcpt-0001"),
        new IntentId("int-0001"),
        action.actionId(),
        action.actionDigest(),
        TENANT,
        taskRef(),
        2,
        outcome,
        ReceiptSource.PROVIDER_RESPONSE,
        succeeded ? Optional.of(new ExternalRef("synthetic-refund-88121")) : Optional.empty(),
        succeeded ? Optional.of(new Digest("sha256:" + "cd".repeat(32))) : Optional.empty(),
        succeeded ? Optional.of(Quantity.of(usd(2500))) : Optional.empty(),
        T0.plusSeconds(712));
  }

  public static DurableEffect effect() {
    ResolvedAction action = resolvedRefund();
    return new DurableEffect(
        new EffectId("eff-0001"),
        TENANT,
        taskRef(),
        TASK_A,
        action.actionId(),
        new ReceiptId("rcpt-0001"),
        Capability.SPEND_MONEY,
        new ResourceRef(ResourceKind.ORDER, new ResourceId("order-A-1")),
        Quantity.of(usd(2500)),
        Reversibility.IRREVERSIBLE,
        EffectStatus.CONFIRMED,
        T0.plusSeconds(713));
  }

  public static TaskBinding binding() {
    return new TaskBinding(
        new BindingId("bind-0001"),
        TENANT,
        TASK_A,
        WORKLOAD,
        RUN,
        INITIATOR,
        Environment.SANDBOX,
        TaskActor.of(TaskActorType.TRUSTED_WORKFLOW, "wf-ticket-triage"),
        T0,
        Optional.of(T0.plusSeconds(86_400)));
  }

  /** Amendment proposing version 2 with a lower total spend ceiling (a narrowing change). */
  public static TaskChangeRequest changeRequest() {
    TaskContract base = taskContract();
    TaskContract next =
        new TaskContract(
            base.taskId(),
            2,
            base.tenant(),
            base.initiatingPrincipal(),
            base.workloads(),
            base.lineage(),
            base.environment(),
            base.objective(),
            base.allowedOperations(),
            base.prohibitedOperations(),
            base.resources(),
            base.destinations(),
            new TaskCeilings(
                Optional.of(usd(3000)), Optional.of(usd(3000)), 3, 10, 0, 1, 2, 86_400),
            base.approvalObligations(),
            base.validity(),
            base.completionConditions(),
            base.provenance());
    return new TaskChangeRequest(
        new ChangeRequestId("chg-0001"),
        TENANT,
        TASK_A,
        1,
        base.contractDigest(),
        2,
        next,
        TaskActor.of(TaskActorType.MODEL, "model-support-assistant"),
        "Lower the spend ceiling to the refundable remainder.",
        ChangeRequestStatus.PROPOSED,
        T0);
  }

  public static TaskLifecycleEvent activation() {
    return new TaskLifecycleEvent(
        new EventId("evt-0002"),
        TENANT,
        TASK_A,
        1,
        Optional.of(TaskLifecycleState.DRAFT),
        TaskLifecycleState.ACTIVE,
        1,
        2,
        TaskActor.of(TaskActorType.TRUSTED_WORKFLOW, "wf-ticket-triage"),
        "TEMPLATE_BOUNDED_ACTIVATION",
        Optional.empty(),
        T0);
  }
}
