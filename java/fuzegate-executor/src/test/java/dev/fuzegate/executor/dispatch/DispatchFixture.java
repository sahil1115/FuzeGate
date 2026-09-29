package dev.fuzegate.executor.dispatch;

import static dev.fuzegate.contracts.SampleContracts.INITIATOR;
import static dev.fuzegate.contracts.SampleContracts.RUN;
import static dev.fuzegate.contracts.SampleContracts.T0;
import static dev.fuzegate.contracts.SampleContracts.TENANT;
import static dev.fuzegate.contracts.SampleContracts.WORKLOAD;

import dev.fuzegate.adapters.payments.RefundAdapter;
import dev.fuzegate.contracts.SampleContracts;
import dev.fuzegate.contracts.action.ApprovalEnvelope;
import dev.fuzegate.contracts.action.ApprovalGrant;
import dev.fuzegate.contracts.action.Decision;
import dev.fuzegate.contracts.action.EffectCeiling;
import dev.fuzegate.contracts.action.EffectEstimate;
import dev.fuzegate.contracts.action.ExecutionEnvelope;
import dev.fuzegate.contracts.action.ExecutionIntent;
import dev.fuzegate.contracts.action.MutableStateBinding;
import dev.fuzegate.contracts.action.Obligation;
import dev.fuzegate.contracts.action.RefundCreateArguments;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.action.ResourceVersion;
import dev.fuzegate.contracts.dispatch.DispatchOrder;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.ApprovalTier;
import dev.fuzegate.contracts.model.Capability;
import dev.fuzegate.contracts.model.DataClass;
import dev.fuzegate.contracts.model.DecisionId;
import dev.fuzegate.contracts.model.DecisionOutcome;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.DestinationId;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.ExecutorId;
import dev.fuzegate.contracts.model.GrantId;
import dev.fuzegate.contracts.model.IdempotencyKey;
import dev.fuzegate.contracts.model.IntentId;
import dev.fuzegate.contracts.model.ObligationType;
import dev.fuzegate.contracts.model.PolicyRef;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.RefundReason;
import dev.fuzegate.contracts.model.RequestId;
import dev.fuzegate.contracts.model.ReservationId;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.ResourceRef;
import dev.fuzegate.contracts.model.Reversibility;
import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.domain.resolution.RegisteredDestination;
import dev.fuzegate.executor.dispatch.DurableState.ActionRow;
import dev.fuzegate.executor.dispatch.DurableState.AttemptRow;
import dev.fuzegate.executor.dispatch.DurableState.Binding;
import dev.fuzegate.executor.dispatch.DurableState.ContractRow;
import dev.fuzegate.executor.dispatch.DurableState.GrantRow;
import dev.fuzegate.executor.dispatch.DurableState.IdempotencyRow;
import dev.fuzegate.executor.dispatch.DurableState.IntentRow;
import dev.fuzegate.executor.dispatch.DurableState.ReservationRow;
import dev.fuzegate.executor.dispatch.DurableState.RunRow;
import dev.fuzegate.executor.dispatch.DurableState.TaskRow;
import dev.fuzegate.identity.grant.GrantKeys;
import dev.fuzegate.identity.grant.GrantSigning;
import dev.fuzegate.identity.grant.SignedGrant;
import java.security.KeyPair;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * TEST-ONLY: one fully consistent dispatch order and the durable records it names, in memory. Each
 * field is mutable so a test can change exactly one thing and expect exactly one refusal.
 */
final class DispatchFixture {

  static final ExecutorId SELF = SampleContracts.EXECUTOR;
  static final KeyPair KEYS = GrantSigning.generate();
  static final GrantKeys.Trust TRUST = new GrantKeys.Trust(Map.of("grant-k1", KEYS.getPublic()));
  static final RegisteredDestination PAYMENTS =
      new RegisteredDestination(
          new DestinationId("dest-synthetic-payments"),
          DestinationClass.PAYMENT_PROVIDER,
          Environment.SANDBOX);
  static final Instant NOW = T0.plusSeconds(720);
  static final PolicyRef POLICY = new PolicyRef(SampleContracts.BUNDLE_DIGEST, 12);
  static final String DOWNSTREAM_KEY = "fgk-" + "5e".repeat(16);

  final TaskContract contract = SampleContracts.taskContract();
  final TaskBindingRef ref = SampleContracts.taskRef();
  final Binding binding;
  final ResolvedAction action;
  final MutableStateBinding bound;
  final ApprovalEnvelope approval;
  final SignedGrant signed;
  final ExecutionIntent intent;
  final DispatchOrder order;

  Optional<IntentRow> intentRow;
  Optional<ActionRow> actionRow;
  Optional<TaskRow> task;
  Optional<ContractRow> contractRow;
  Optional<IdempotencyRow> idempotency;
  Optional<ReservationRow> reservation;
  Optional<RunRow> run;
  boolean workloadActive = true;
  boolean bindingActive = true;
  Optional<Decision> decision;
  Optional<PolicyRef> activePolicy = Optional.of(POLICY);
  Optional<GrantRow> grant;
  Optional<AttemptRow> attempt;
  boolean dispatchRecorded;
  Instant dbNow = NOW;

  /** A consistent fixture; {@code approval} selects the REQUIRE_APPROVAL (grant) path. */
  DispatchFixture(boolean withApproval) {
    this(withApproval, envelope -> envelope);
  }

  /**
   * A fixture whose order carries a changed envelope while the durable intent keeps the original:
   * the tampered-envelope case.
   */
  DispatchFixture(
      boolean withApproval, java.util.function.UnaryOperator<ExecutionEnvelope> tamper) {
    binding =
        new Binding(ref.taskId().value(), ref.contractVersion(), ref.contractDigest().value(), 2);
    action =
        new ResolvedAction(
            new ActionId("act-p8-0001"),
            new RequestId("req-p8-0001"),
            new IdempotencyKey("idem-p8-0001"),
            SampleContracts.ZERO_DIGEST,
            SampleContracts.identity(),
            ref,
            RefundAdapter.ADAPTER,
            new RefundCreateArguments(
                new ResourceId("order-A-1"), SampleContracts.usd(2500), RefundReason.DAMAGED),
            List.of(
                new ResourceRef(ResourceKind.CUSTOMER, new ResourceId("cust-A")),
                new ResourceRef(ResourceKind.ORDER, new ResourceId("order-A-1")),
                new ResourceRef(ResourceKind.PAYMENT, new ResourceId("pay-A-1"))),
            Optional.of(PAYMENTS.resolved()),
            List.of(Capability.SPEND_MONEY),
            List.of(DataClass.PAYMENT, DataClass.CUSTOMER_PII),
            new EffectEstimate(
                Optional.of(SampleContracts.usd(2500)), 1, 1, 0, Reversibility.IRREVERSIBLE, true),
            T0);
    bound =
        new MutableStateBinding(
            List.of(
                new ResourceVersion(
                    new ResourceRef(ResourceKind.ORDER, new ResourceId("order-A-1")), "etag-7")),
            POLICY,
            4,
            0,
            2);
    approval =
        new ApprovalEnvelope(
            action.actionId(),
            action.actionDigest(),
            action.identity(),
            ref,
            bound,
            new EffectCeiling(Optional.of(SampleContracts.usd(2500)), 1, 1),
            SELF,
            ApprovalTier.PRIVILEGED);
    ApprovalGrant payload =
        new ApprovalGrant(
            new GrantId("grant-p8-0001"),
            approval,
            approval.digest(),
            List.of(new PrincipalId("user-approver-07")),
            "0123456789abcdef0123456789abcdef",
            NOW.minusSeconds(60),
            NOW.plusSeconds(540));
    signed = new GrantKeys.Signer("grant-k1", KEYS.getPrivate()).sign(payload);
    ExecutionEnvelope envelope =
        new ExecutionEnvelope(
            action.actionId(),
            action.actionDigest(),
            TENANT,
            ref,
            bound,
            SELF,
            new ReservationId("rsv-p8-0001"),
            withApproval ? Optional.of(payload.id()) : Optional.empty(),
            withApproval ? Optional.of(approval.digest()) : Optional.empty(),
            new IdempotencyKey(DOWNSTREAM_KEY),
            NOW.plusSeconds(300));
    intent =
        new ExecutionIntent(
            new IntentId("att-1-act-p8-0001"),
            envelope,
            envelope.digest(),
            1,
            NOW.minusSeconds(10));
    ExecutionEnvelope presented = tamper.apply(envelope);
    order =
        new DispatchOrder(
            new ExecutionIntent(
                intent.id(), presented, presented.digest(), 1, intent.committedAt()),
            action);

    intentRow =
        Optional.of(
            new IntentRow(
                intent.id().value(),
                action.actionId().value(),
                1,
                TENANT.value(),
                binding,
                envelope.digest().value(),
                "rsv-p8-0001",
                envelope.grant().map(GrantId::value),
                DOWNSTREAM_KEY,
                CanonicalJson.string(intent.toJson())));
    actionRow =
        Optional.of(
            new ActionRow(
                TENANT.value(),
                "refund.create",
                Optional.of(action.actionDigest().value()),
                Optional.of(binding),
                "INTENT_COMMITTED",
                action.requestDigest().value(),
                action.idempotencyKey().value()));
    task = Optional.of(new TaskRow(TENANT.value(), "ACTIVE", 1, 2));
    contractRow =
        Optional.of(
            new ContractRow(
                contract.contractDigest().value(), Environment.SANDBOX, Optional.of(contract)));
    idempotency =
        Optional.of(
            new IdempotencyRow(
                TENANT.value(),
                INITIATOR.value(),
                WORKLOAD.value(),
                "refund.create",
                action.idempotencyKey().value(),
                action.requestDigest().value(),
                DOWNSTREAM_KEY,
                true));
    reservation =
        Optional.of(
            new ReservationRow(
                action.actionId().value(),
                TENANT.value(),
                binding,
                "HELD",
                true,
                RUN.value(),
                INITIATOR.value(),
                WORKLOAD.value()));
    run =
        Optional.of(
            new RunRow(
                TENANT.value(),
                WORKLOAD.value(),
                INITIATOR.value(),
                Environment.SANDBOX,
                "ACTIVE",
                true));
    decision =
        Optional.of(
            decision(
                withApproval ? DecisionOutcome.REQUIRE_APPROVAL : DecisionOutcome.ALLOW,
                POLICY,
                4));
    grant =
        withApproval
            ? Optional.of(
                new GrantRow(
                    signed,
                    TENANT.value(),
                    action.actionId().value(),
                    binding,
                    approval.digest().value(),
                    SELF.value(),
                    Optional.of(intent.id().value()),
                    false,
                    Optional.of("APPROVED")))
            : Optional.empty();
    attempt =
        withApproval
            ? Optional.of(
                new AttemptRow(
                    intent.id().value(),
                    payload.id().value(),
                    SELF.value(),
                    action.actionId().value(),
                    1,
                    binding,
                    approval.digest().value()))
            : Optional.empty();
  }

  Decision decision(DecisionOutcome outcome, PolicyRef policy, long risk) {
    return new Decision(
        new DecisionId("dec-p8-0001"),
        action.actionId(),
        action.actionDigest(),
        TENANT,
        ref,
        2,
        outcome,
        List.of("TASK_SCOPE_OK"),
        outcome == DecisionOutcome.REQUIRE_APPROVAL
            ? List.of(new Obligation(ObligationType.EXACT_ACTION_APPROVAL, ApprovalTier.PRIVILEGED))
            : List.of(),
        policy,
        risk,
        NOW.minusSeconds(100));
  }

  DurableState state() {
    return new DurableState(
        dbNow,
        intentRow,
        actionRow,
        task,
        contractRow,
        idempotency,
        reservation,
        run,
        workloadActive,
        bindingActive,
        decision,
        activePolicy,
        grant,
        attempt,
        dispatchRecorded);
  }
}
