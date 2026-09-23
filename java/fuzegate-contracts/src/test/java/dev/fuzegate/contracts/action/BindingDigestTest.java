package dev.fuzegate.contracts.action;

import static dev.fuzegate.contracts.SampleContracts.usd;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.SampleContracts;
import dev.fuzegate.contracts.ViolationCode;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.AdapterId;
import dev.fuzegate.contracts.model.ApprovalTier;
import dev.fuzegate.contracts.model.Capability;
import dev.fuzegate.contracts.model.DataClass;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.DestinationId;
import dev.fuzegate.contracts.model.ExecutorId;
import dev.fuzegate.contracts.model.GrantId;
import dev.fuzegate.contracts.model.IdempotencyKey;
import dev.fuzegate.contracts.model.PolicyRef;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.RefundReason;
import dev.fuzegate.contracts.model.RequestId;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.ResourceRef;
import dev.fuzegate.contracts.model.Reversibility;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.WorkloadId;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * Acceptance: materially different actions cannot share an approval binding. Every material field
 * of the resolved action, and every field of the approval/execution envelopes (including task
 * version, digest and lifecycle generation), changes the bound digest. AT-CANON-05, AT-APPR-02
 * (contract part), AT-TASK-23 (contract part).
 */
@Tag("AT-CANON-05")
@Tag("AT-APPR-02")
@Tag("AT-TASK-23")
class BindingDigestTest {

  private static final ResolvedAction BASE = SampleContracts.resolvedRefund();

  private static ResolvedAction with(
      ActionIdentity identity,
      TaskBindingRef task,
      AdapterId adapter,
      ActionArguments arguments,
      List<ResourceRef> targets,
      Optional<ResolvedDestination> destination,
      List<Capability> capabilities,
      List<DataClass> dataClasses,
      EffectEstimate effect) {
    return new ResolvedAction(
        BASE.actionId(),
        BASE.requestId(),
        BASE.idempotencyKey(),
        BASE.requestDigest(),
        identity,
        task,
        adapter,
        arguments,
        targets,
        destination,
        capabilities,
        dataClasses,
        effect,
        BASE.resolvedAt());
  }

  private static ResolvedAction change(String what) {
    ActionIdentity id = BASE.identity();
    RefundCreateArguments args = (RefundCreateArguments) BASE.arguments();
    return switch (what) {
      case "amount" ->
          with(
              id,
              BASE.task(),
              BASE.adapter(),
              new RefundCreateArguments(args.orderId(), usd(2501), args.reason()),
              BASE.targets(),
              BASE.destination(),
              BASE.capabilities(),
              BASE.dataClasses(),
              new EffectEstimate(
                  Optional.of(usd(2501)), 1, 0, 0, Reversibility.IRREVERSIBLE, true));
      case "currency" ->
          with(
              id,
              BASE.task(),
              BASE.adapter(),
              new RefundCreateArguments(
                  args.orderId(),
                  new dev.fuzegate.contracts.model.Money(2500, "EUR"),
                  args.reason()),
              BASE.targets(),
              BASE.destination(),
              BASE.capabilities(),
              BASE.dataClasses(),
              new EffectEstimate(
                  Optional.of(new dev.fuzegate.contracts.model.Money(2500, "EUR")),
                  1,
                  0,
                  0,
                  Reversibility.IRREVERSIBLE,
                  true));
      case "order (customer B)" -> SampleContracts.resolvedRefund("order-B-1", 2500);
      case "reason" ->
          with(
              id,
              BASE.task(),
              BASE.adapter(),
              new RefundCreateArguments(args.orderId(), args.amount(), RefundReason.GOODWILL),
              BASE.targets(),
              BASE.destination(),
              BASE.capabilities(),
              BASE.dataClasses(),
              BASE.effect());
      case "recipient/payment target" ->
          with(
              id,
              BASE.task(),
              BASE.adapter(),
              args,
              List.of(
                  new ResourceRef(ResourceKind.ORDER, new ResourceId("order-A-1")),
                  new ResourceRef(ResourceKind.PAYMENT, new ResourceId("pay-attacker"))),
              BASE.destination(),
              BASE.capabilities(),
              BASE.dataClasses(),
              BASE.effect());
      case "destination" ->
          with(
              id,
              BASE.task(),
              BASE.adapter(),
              args,
              BASE.targets(),
              Optional.of(
                  new ResolvedDestination(
                      new DestinationId("dest-other"), DestinationClass.PAYMENT_PROVIDER)),
              BASE.capabilities(),
              BASE.dataClasses(),
              BASE.effect());
      case "adapter" ->
          with(
              id,
              BASE.task(),
              new AdapterId("adapter-other"),
              args,
              BASE.targets(),
              BASE.destination(),
              BASE.capabilities(),
              BASE.dataClasses(),
              BASE.effect());
      case "capabilities" ->
          with(
              id,
              BASE.task(),
              BASE.adapter(),
              args,
              BASE.targets(),
              BASE.destination(),
              List.of(Capability.SPEND_MONEY, Capability.DATA_EGRESS),
              BASE.dataClasses(),
              BASE.effect());
      case "data classes" ->
          with(
              id,
              BASE.task(),
              BASE.adapter(),
              args,
              BASE.targets(),
              BASE.destination(),
              BASE.capabilities(),
              List.of(DataClass.PAYMENT),
              BASE.effect());
      case "effect reversibility" ->
          with(
              id,
              BASE.task(),
              BASE.adapter(),
              args,
              BASE.targets(),
              BASE.destination(),
              BASE.capabilities(),
              BASE.dataClasses(),
              new EffectEstimate(Optional.of(usd(2500)), 1, 0, 0, Reversibility.REVERSIBLE, true));
      case "tenant" ->
          with(
              new ActionIdentity(
                  new TenantId("tenant-other"),
                  id.initiatingPrincipal(),
                  id.workload(),
                  id.run(),
                  id.parentAction(),
                  id.delegationChain()),
              BASE.task(),
              BASE.adapter(),
              args,
              BASE.targets(),
              BASE.destination(),
              BASE.capabilities(),
              BASE.dataClasses(),
              BASE.effect());
      case "initiating principal" ->
          with(
              new ActionIdentity(
                  id.tenant(),
                  new PrincipalId("user-other"),
                  id.workload(),
                  id.run(),
                  id.parentAction(),
                  id.delegationChain()),
              BASE.task(),
              BASE.adapter(),
              args,
              BASE.targets(),
              BASE.destination(),
              BASE.capabilities(),
              BASE.dataClasses(),
              BASE.effect());
      case "workload" ->
          with(
              new ActionIdentity(
                  id.tenant(),
                  id.initiatingPrincipal(),
                  new WorkloadId("wl-other"),
                  id.run(),
                  id.parentAction(),
                  id.delegationChain()),
              BASE.task(),
              BASE.adapter(),
              args,
              BASE.targets(),
              BASE.destination(),
              BASE.capabilities(),
              BASE.dataClasses(),
              BASE.effect());
      case "run" ->
          with(
              new ActionIdentity(
                  id.tenant(),
                  id.initiatingPrincipal(),
                  id.workload(),
                  new RunId("run-other"),
                  id.parentAction(),
                  id.delegationChain()),
              BASE.task(),
              BASE.adapter(),
              args,
              BASE.targets(),
              BASE.destination(),
              BASE.capabilities(),
              BASE.dataClasses(),
              BASE.effect());
      case "task id" ->
          with(
              id,
              new TaskBindingRef(new TaskId("task-other"), 1, BASE.task().contractDigest()),
              BASE.adapter(),
              args,
              BASE.targets(),
              BASE.destination(),
              BASE.capabilities(),
              BASE.dataClasses(),
              BASE.effect());
      case "contract version" ->
          with(
              id,
              new TaskBindingRef(BASE.task().taskId(), 2, BASE.task().contractDigest()),
              BASE.adapter(),
              args,
              BASE.targets(),
              BASE.destination(),
              BASE.capabilities(),
              BASE.dataClasses(),
              BASE.effect());
      case "contract digest" ->
          with(
              id,
              new TaskBindingRef(BASE.task().taskId(), 1, SampleContracts.ZERO_DIGEST),
              BASE.adapter(),
              args,
              BASE.targets(),
              BASE.destination(),
              BASE.capabilities(),
              BASE.dataClasses(),
              BASE.effect());
      default -> throw new IllegalArgumentException(what);
    };
  }

  static Stream<String> materialChanges() {
    return Stream.of(
        "amount",
        "currency",
        "order (customer B)",
        "reason",
        "recipient/payment target",
        "destination",
        "adapter",
        "capabilities",
        "data classes",
        "effect reversibility",
        "tenant",
        "initiating principal",
        "workload",
        "run",
        "task id",
        "contract version",
        "contract digest");
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("materialChanges")
  void everyMaterialChangeChangesTheActionDigest(String what) {
    assertThat(change(what).actionDigest()).isNotEqualTo(BASE.actionDigest());
  }

  @Test
  void surrogateAndCorrelationFieldsDoNotChangeTheActionDigest() {
    ResolvedAction other =
        new ResolvedAction(
            new ActionId("act-9999"),
            new RequestId("req-9999"),
            new IdempotencyKey("idem-9999"),
            new Digest("sha256:" + "9".repeat(64)),
            BASE.identity(),
            BASE.task(),
            BASE.adapter(),
            BASE.arguments(),
            BASE.targets(),
            BASE.destination(),
            BASE.capabilities(),
            BASE.dataClasses(),
            BASE.effect(),
            BASE.resolvedAt().plusSeconds(30));
    assertThat(other.actionDigest()).isEqualTo(BASE.actionDigest());
  }

  static Stream<Arguments> envelopeChanges() {
    ApprovalEnvelope e = SampleContracts.envelope();
    MutableStateBinding s = e.state();
    Map<String, UnaryOperator<ApprovalEnvelope>> changes =
        Map.ofEntries(
            Map.entry(
                "action digest (other action)",
                x ->
                    new ApprovalEnvelope(
                        x.actionId(),
                        change("amount").actionDigest(),
                        x.identity(),
                        x.task(),
                        x.state(),
                        x.maxEffect(),
                        x.executor(),
                        x.tier())),
            Map.entry(
                "action id",
                x ->
                    new ApprovalEnvelope(
                        new ActionId("act-other"),
                        x.actionDigest(),
                        x.identity(),
                        x.task(),
                        x.state(),
                        x.maxEffect(),
                        x.executor(),
                        x.tier())),
            Map.entry(
                "resource version",
                x ->
                    new ApprovalEnvelope(
                        x.actionId(),
                        x.actionDigest(),
                        x.identity(),
                        x.task(),
                        new MutableStateBinding(
                            List.of(
                                new ResourceVersion(
                                    new ResourceRef(
                                        ResourceKind.ORDER, new ResourceId("order-A-1")),
                                    "etag-8"),
                                s.resourceVersions().get(1)),
                            s.policy(),
                            s.riskRevision(),
                            s.killGeneration(),
                            s.taskLifecycleGeneration()),
                        x.maxEffect(),
                        x.executor(),
                        x.tier())),
            Map.entry(
                "policy revision",
                x ->
                    new ApprovalEnvelope(
                        x.actionId(),
                        x.actionDigest(),
                        x.identity(),
                        x.task(),
                        new MutableStateBinding(
                            s.resourceVersions(),
                            new PolicyRef(s.policy().bundleDigest(), 13),
                            s.riskRevision(),
                            s.killGeneration(),
                            s.taskLifecycleGeneration()),
                        x.maxEffect(),
                        x.executor(),
                        x.tier())),
            Map.entry(
                "policy bundle",
                x ->
                    new ApprovalEnvelope(
                        x.actionId(),
                        x.actionDigest(),
                        x.identity(),
                        x.task(),
                        new MutableStateBinding(
                            s.resourceVersions(),
                            new PolicyRef(SampleContracts.ZERO_DIGEST, 12),
                            s.riskRevision(),
                            s.killGeneration(),
                            s.taskLifecycleGeneration()),
                        x.maxEffect(),
                        x.executor(),
                        x.tier())),
            Map.entry(
                "risk revision",
                x ->
                    new ApprovalEnvelope(
                        x.actionId(),
                        x.actionDigest(),
                        x.identity(),
                        x.task(),
                        new MutableStateBinding(
                            s.resourceVersions(),
                            s.policy(),
                            5,
                            s.killGeneration(),
                            s.taskLifecycleGeneration()),
                        x.maxEffect(),
                        x.executor(),
                        x.tier())),
            Map.entry(
                "kill generation",
                x ->
                    new ApprovalEnvelope(
                        x.actionId(),
                        x.actionDigest(),
                        x.identity(),
                        x.task(),
                        new MutableStateBinding(
                            s.resourceVersions(),
                            s.policy(),
                            s.riskRevision(),
                            1,
                            s.taskLifecycleGeneration()),
                        x.maxEffect(),
                        x.executor(),
                        x.tier())),
            Map.entry(
                "task lifecycle generation",
                x ->
                    new ApprovalEnvelope(
                        x.actionId(),
                        x.actionDigest(),
                        x.identity(),
                        x.task(),
                        new MutableStateBinding(
                            s.resourceVersions(),
                            s.policy(),
                            s.riskRevision(),
                            s.killGeneration(),
                            3),
                        x.maxEffect(),
                        x.executor(),
                        x.tier())),
            Map.entry(
                "task contract version",
                x ->
                    new ApprovalEnvelope(
                        x.actionId(),
                        x.actionDigest(),
                        x.identity(),
                        new TaskBindingRef(x.task().taskId(), 2, x.task().contractDigest()),
                        x.state(),
                        x.maxEffect(),
                        x.executor(),
                        x.tier())),
            Map.entry(
                "max effect",
                x ->
                    new ApprovalEnvelope(
                        x.actionId(),
                        x.actionDigest(),
                        x.identity(),
                        x.task(),
                        x.state(),
                        new EffectCeiling(Optional.of(usd(2600)), 1, 0),
                        x.executor(),
                        x.tier())),
            Map.entry(
                "executor",
                x ->
                    new ApprovalEnvelope(
                        x.actionId(),
                        x.actionDigest(),
                        x.identity(),
                        x.task(),
                        x.state(),
                        x.maxEffect(),
                        new ExecutorId("executor-other"),
                        x.tier())),
            Map.entry(
                "tier",
                x ->
                    new ApprovalEnvelope(
                        x.actionId(),
                        x.actionDigest(),
                        x.identity(),
                        x.task(),
                        x.state(),
                        x.maxEffect(),
                        x.executor(),
                        ApprovalTier.DUAL_CONTROL)));
    return changes.entrySet().stream()
        .map(entry -> Arguments.of(entry.getKey(), entry.getValue().apply(e)));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("envelopeChanges")
  void aGrantNeverBindsAChangedEnvelope(String what, ApprovalEnvelope changed) {
    ApprovalGrant grant = SampleContracts.grant();
    assertThat(changed.digest()).as(what).isNotEqualTo(grant.envelopeDigest());
    assertThat(grant.binds(changed)).as(what).isFalse();
    assertThat(grant.binds(SampleContracts.envelope())).isTrue();
  }

  @Test
  void grantWithMismatchedEnvelopeDigestIsRejected() {
    ApprovalGrant grant = SampleContracts.grant();
    assertThatThrownBy(
            () ->
                new ApprovalGrant(
                    grant.id(),
                    grant.envelope(),
                    SampleContracts.ZERO_DIGEST,
                    grant.approvers(),
                    grant.nonce(),
                    grant.issuedAt(),
                    grant.expiresAt()))
        .isInstanceOf(ContractViolation.class)
        .extracting(e -> ((ContractViolation) e).code())
        .isEqualTo(ViolationCode.DIGEST_MISMATCH);
  }

  @Test
  void grantsAreShortLivedAndDualControlNeedsTwoApprovers() {
    ApprovalGrant grant = SampleContracts.grant();
    assertThatThrownBy(
            () ->
                new ApprovalGrant(
                    grant.id(),
                    grant.envelope(),
                    grant.envelopeDigest(),
                    grant.approvers(),
                    grant.nonce(),
                    grant.issuedAt(),
                    grant.issuedAt().plusSeconds(3601)))
        .isInstanceOf(ContractViolation.class);
    ApprovalEnvelope dual =
        new ApprovalEnvelope(
            grant.envelope().actionId(),
            grant.envelope().actionDigest(),
            grant.envelope().identity(),
            grant.envelope().task(),
            grant.envelope().state(),
            grant.envelope().maxEffect(),
            grant.envelope().executor(),
            ApprovalTier.DUAL_CONTROL);
    assertThatThrownBy(
            () ->
                new ApprovalGrant(
                    new GrantId("g2"),
                    dual,
                    dual.digest(),
                    grant.approvers(),
                    grant.nonce(),
                    grant.issuedAt(),
                    grant.expiresAt()))
        .isInstanceOf(ContractViolation.class);
  }

  @Test
  void executionEnvelopeBindsTaskGenerationAndGrant() {
    ExecutionEnvelope base = SampleContracts.executionEnvelope();
    MutableStateBinding s = base.state();
    ExecutionEnvelope paused =
        new ExecutionEnvelope(
            base.actionId(),
            base.actionDigest(),
            base.tenant(),
            base.task(),
            new MutableStateBinding(
                s.resourceVersions(), s.policy(), s.riskRevision(), s.killGeneration(), 3),
            base.executor(),
            base.reservation(),
            base.grant(),
            base.approvalEnvelopeDigest(),
            base.providerIdempotencyKey(),
            base.notAfter());
    ExecutionEnvelope otherTask =
        new ExecutionEnvelope(
            base.actionId(),
            base.actionDigest(),
            base.tenant(),
            new TaskBindingRef(new TaskId("task-other"), 1, base.task().contractDigest()),
            base.state(),
            base.executor(),
            base.reservation(),
            base.grant(),
            base.approvalEnvelopeDigest(),
            base.providerIdempotencyKey(),
            base.notAfter());
    assertThat(paused.digest()).isNotEqualTo(base.digest());
    assertThat(otherTask.digest()).isNotEqualTo(base.digest());
    assertThatThrownBy(
            () ->
                new ExecutionEnvelope(
                    base.actionId(),
                    base.actionDigest(),
                    base.tenant(),
                    base.task(),
                    base.state(),
                    base.executor(),
                    base.reservation(),
                    base.grant(),
                    Optional.empty(),
                    base.providerIdempotencyKey(),
                    base.notAfter()))
        .isInstanceOf(ContractViolation.class);
    ExecutionIntent intent = SampleContracts.intent();
    assertThatThrownBy(
            () ->
                new ExecutionIntent(
                    intent.id(), paused, intent.envelopeDigest(), 1, intent.committedAt()))
        .isInstanceOf(ContractViolation.class)
        .extracting(e -> ((ContractViolation) e).code())
        .isEqualTo(ViolationCode.DIGEST_MISMATCH);
  }

  @Test
  void refundEffectBoundMustCoverTheAmountInTheSameCurrency() {
    assertThatThrownBy(
            () ->
                with(
                    BASE.identity(),
                    BASE.task(),
                    BASE.adapter(),
                    BASE.arguments(),
                    BASE.targets(),
                    BASE.destination(),
                    BASE.capabilities(),
                    BASE.dataClasses(),
                    new EffectEstimate(
                        Optional.of(usd(100)), 1, 0, 0, Reversibility.IRREVERSIBLE, true)))
        .isInstanceOf(ContractViolation.class);
    assertThatThrownBy(
            () ->
                with(
                    BASE.identity(),
                    BASE.task(),
                    BASE.adapter(),
                    BASE.arguments(),
                    BASE.targets(),
                    BASE.destination(),
                    List.of(Capability.DATA_EGRESS),
                    BASE.dataClasses(),
                    BASE.effect()))
        .isInstanceOf(ContractViolation.class);
  }
}
