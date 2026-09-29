package dev.fuzegate.policy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.model.Capability;
import dev.fuzegate.contracts.model.DataClass;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.TaskLifecycleState;
import dev.fuzegate.policy.bundle.BundlePolicy;
import dev.fuzegate.policy.bundle.PilotBaseline;
import dev.fuzegate.policy.bundle.PolicyEffect;
import dev.fuzegate.policy.capability.EffectClass;
import dev.fuzegate.policy.cedar.CedarEngine;
import dev.fuzegate.policy.cedar.CedarEngine.InvalidPoliciesException;
import dev.fuzegate.policy.cedar.CedarQuery;
import dev.fuzegate.policy.cedar.CedarQuery.TaskFacts;
import dev.fuzegate.policy.cedar.GuardPolicies;
import dev.fuzegate.policy.decision.RiskLevel;
import dev.fuzegate.policy.evaluator.EvaluationResult;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * The actual Cedar engine (cedar-java, in-process as allowed for unit tests) with the platform
 * schema and guards: default deny, forbid precedence, guards over permissive company policy,
 * erroring forbids, and strict policy validation.
 */
class CedarEngineTest {

  private static final CedarEngine ENGINE = new CedarEngine();

  private static final BundlePolicy PERMIT_ALL =
      new BundlePolicy("permit-all", PolicyEffect.PERMIT, "permit (principal, action, resource);");

  static CedarQuery refund(long amountMinor) {
    return query(Operation.REFUND_CREATE, ResourceKind.ORDER, "order-A-1", Optional.of(amountMinor))
        .build();
  }

  static QueryBuilder query(
      Operation operation, ResourceKind kind, String resource, Optional<Long> amountMinor) {
    return new QueryBuilder(operation, kind, resource, amountMinor);
  }

  /** Builder for queries that pass every guard unless changed. */
  static final class QueryBuilder {
    String tenant = "tenant-acme";
    String resourceTenantCustomer = "cust-A";
    Operation operation;
    ResourceKind kind;
    String resource;
    Optional<Long> amount;
    TaskFacts facts = TaskFacts.ALL_TRUE;
    boolean delegated;
    RiskLevel risk = RiskLevel.NONE;
    Set<Capability> capabilities = EnumSet.of(Capability.SPEND_MONEY);
    boolean initiatorActive = true;
    Environment taskEnvironment = Environment.SANDBOX;

    QueryBuilder(Operation operation, ResourceKind kind, String resource, Optional<Long> amount) {
      this.operation = operation;
      this.kind = kind;
      this.resource = resource;
      this.amount = amount;
    }

    CedarQuery build() {
      Set<Operation> ops =
          EnumSet.of(Operation.SUPPORT_READ, Operation.REFUND_CREATE, Operation.CUSTOMER_REPLY);
      return new CedarQuery(
          tenant,
          Environment.SANDBOX,
          operation,
          new CedarQuery.Initiator("user-support-lead-01", initiatorActive, ops),
          new CedarQuery.Workload("wl-support-a", ops),
          new CedarQuery.Resource(kind, resource, Optional.of(resourceTenantCustomer)),
          new CedarQuery.Task("task-a-refund", TaskLifecycleState.ACTIVE, taskEnvironment),
          facts,
          capabilities,
          EffectClass.IRREVERSIBLE_EXTERNAL_EFFECT,
          Set.of(DataClass.PAYMENT),
          delegated,
          risk,
          amount.map(PolicyTestKit::usd));
    }
  }

  private static EvaluationResult evaluate(List<BundlePolicy> policies, CedarQuery query)
      throws InvalidPoliciesException {
    return ENGINE.evaluate(ENGINE.compile(policies), query);
  }

  @Test
  @Tag("AT-MED-05")
  void withNoPermitEverythingIsDeniedByDefault() throws Exception {
    BundlePolicy onlyReads = PilotBaseline.PERMIT_SUPPORT_READ;
    EvaluationResult result = evaluate(List.of(onlyReads), refund(1000));
    assertThat(result).isInstanceOf(EvaluationResult.Denied.class);
    assertThat(((EvaluationResult.Denied) result).policies()).isEmpty();
  }

  @Test
  void theBaselineAllowsARefundWithinTheOrdinaryLimit() throws Exception {
    assertThat(evaluate(PilotBaseline.POLICIES, refund(1000)))
        .isInstanceOf(EvaluationResult.Allowed.class);
  }

  @Test
  void forbidTakesPrecedenceOverPermit() throws Exception {
    EvaluationResult overCeiling = evaluate(PilotBaseline.POLICIES, refund(10_001));
    assertThat(overCeiling).isInstanceOf(EvaluationResult.Denied.class);
    assertThat(((EvaluationResult.Denied) overCeiling).policies())
        .containsExactly("pilot-forbid-refund-over-ceiling");
    // Even a company permit-all cannot beat the ceiling forbid.
    List<BundlePolicy> withPermitAll =
        List.of(PERMIT_ALL, PilotBaseline.FORBID_REFUND_OVER_CEILING);
    assertThat(evaluate(withPermitAll, refund(10_001))).isInstanceOf(EvaluationResult.Denied.class);
    // A refund without an amount is forbidden too (unless has amount_minor).
    assertThat(
            evaluate(
                withPermitAll,
                query(Operation.REFUND_CREATE, ResourceKind.ORDER, "o-1", Optional.empty())
                    .build()))
        .isInstanceOf(EvaluationResult.Denied.class);
  }

  @Test
  @Tag("AT-TASK-02")
  @Tag("TINV-02")
  void platformGuardsDenyEvenUnderACompanyPermitAll() throws Exception {
    // Sanity: permit-all allows a query that passes every guard.
    assertThat(evaluate(List.of(PERMIT_ALL), refund(1000)))
        .isInstanceOf(EvaluationResult.Allowed.class);

    List<CedarQuery> guarded = new java.util.ArrayList<>();
    for (int i = 0; i < 6; i++) {
      QueryBuilder b =
          query(Operation.REFUND_CREATE, ResourceKind.ORDER, "order-B-1", Optional.of(1000L));
      boolean[] f = {true, true, true, true, true, true};
      f[i] = false;
      b.facts = new TaskFacts(f[0], f[1], f[2], f[3], f[4], f[5]);
      guarded.add(b.build());
    }
    QueryBuilder delegated =
        query(Operation.REFUND_CREATE, ResourceKind.ORDER, "o", Optional.of(1L));
    delegated.delegated = true;
    guarded.add(delegated.build());
    QueryBuilder blocked = query(Operation.REFUND_CREATE, ResourceKind.ORDER, "o", Optional.of(1L));
    blocked.risk = RiskLevel.BLOCK;
    guarded.add(blocked.build());
    QueryBuilder selfModify =
        query(Operation.REFUND_CREATE, ResourceKind.ORDER, "o", Optional.of(1L));
    selfModify.capabilities = EnumSet.of(Capability.SPEND_MONEY, Capability.MODIFY_SELF);
    guarded.add(selfModify.build());
    QueryBuilder inactive =
        query(Operation.REFUND_CREATE, ResourceKind.ORDER, "o", Optional.of(1L));
    inactive.initiatorActive = false;
    guarded.add(inactive.build());
    QueryBuilder envMismatch =
        query(Operation.REFUND_CREATE, ResourceKind.ORDER, "o", Optional.of(1L));
    envMismatch.taskEnvironment = Environment.PRODUCTION;
    guarded.add(envMismatch.build());

    for (CedarQuery q : guarded) {
      EvaluationResult result = evaluate(List.of(PERMIT_ALL), q);
      assertThat(result).as(q.toString()).isInstanceOf(EvaluationResult.Denied.class);
      assertThat(((EvaluationResult.Denied) result).policies())
          .allMatch(id -> id.startsWith(GuardPolicies.PREFIX));
    }
  }

  @Test
  @Tag("AT-FC-02")
  @Tag("FS-01")
  void aForbidThatErrorsAtRuntimeDeniesInsteadOfBeingSkipped() throws Exception {
    // Cedar skips a policy whose evaluation errors (here: integer overflow) and would still
    // answer Allow from the permit. FuzeGate must treat the diagnostic as a failure.
    BundlePolicy brokenForbid =
        new BundlePolicy(
            "broken-forbid",
            PolicyEffect.FORBID,
            "forbid (principal, action, resource) when { context has amount_minor &&"
                + " context.amount_minor * 9223372036854775807 > 0 };");
    EvaluationResult result = evaluate(List.of(PERMIT_ALL, brokenForbid), refund(5));
    assertThat(result)
        .isEqualTo(new EvaluationResult.Failed(EvaluationResult.Failure.EVALUATION_ERROR));
  }

  @Test
  void policiesAreValidatedStrictlyAgainstThePlatformSchema() {
    String[] invalid = {
      // unknown attribute
      "permit (principal, action, resource) when { context.maintenance_mode };",
      // optional attribute without a presence test
      "permit (principal, action == FuzeGate::Action::\"refund.create\", resource)"
          + " when { context.amount_minor < 10 };",
      // unknown entity type
      "permit (principal == FuzeGate::Admin::\"root\", action, resource);",
      // unknown action (shell passthrough is not a schema action)
      "permit (principal, action == FuzeGate::Action::\"shell.exec\", resource);",
      // syntax error
      "permit (principal, action, resource) when { ",
    };
    for (String text : invalid) {
      assertThatThrownBy(
              () -> ENGINE.compile(List.of(new BundlePolicy("p", PolicyEffect.PERMIT, text))))
          .as(text)
          .isInstanceOf(InvalidPoliciesException.class);
    }
  }

  @Test
  void templatesMultiplePoliciesAndMisdeclaredEffectsAreRefused() {
    assertThatThrownBy(
            () ->
                ENGINE.compile(
                    List.of(
                        new BundlePolicy(
                            "t",
                            PolicyEffect.PERMIT,
                            "permit (principal == ?principal, action, resource);"))))
        .hasMessage("TEMPLATES_NOT_ALLOWED");
    assertThatThrownBy(
            () ->
                ENGINE.compile(
                    List.of(
                        new BundlePolicy(
                            "two",
                            PolicyEffect.FORBID,
                            "forbid (principal, action, resource); permit (principal, action,"
                                + " resource);"))))
        .hasMessage("EXACTLY_ONE_POLICY_PER_ENTRY");
    // A permit declared as a forbid would be misclassified as narrowing; refused at load.
    assertThatThrownBy(
            () ->
                ENGINE.compile(
                    List.of(
                        new BundlePolicy(
                            "liar", PolicyEffect.FORBID, "permit (principal, action, resource);"))))
        .hasMessage("DECLARED_EFFECT_MISMATCH");
  }

  @Test
  void bundlePoliciesCannotImpersonateOrRemoveAGuard() {
    assertThatThrownBy(
            () ->
                new BundlePolicy(
                    GuardPolicies.PREFIX + "task",
                    PolicyEffect.PERMIT,
                    "permit (principal, action, resource);"))
        .isInstanceOf(ContractViolation.class);
  }
}
