package dev.fuzegate.policy;

import static dev.fuzegate.policy.PolicyTestKit.ACME;
import static dev.fuzegate.policy.PolicyTestKit.FULL_AUTHORITY;
import static dev.fuzegate.policy.PolicyTestKit.GLOBEX;
import static dev.fuzegate.policy.PolicyTestKit.RUN;
import static dev.fuzegate.policy.PolicyTestKit.T0;
import static dev.fuzegate.policy.PolicyTestKit.id;
import static dev.fuzegate.policy.PolicyTestKit.usd;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.model.AdapterId;
import dev.fuzegate.contracts.model.DataClass;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.contracts.model.TaskLifecycleState;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.domain.task.TaskRejection;
import dev.fuzegate.policy.bundle.ActivePolicy;
import dev.fuzegate.policy.bundle.BundleVerifier;
import dev.fuzegate.policy.bundle.PilotBaseline;
import dev.fuzegate.policy.bundle.PolicySource;
import dev.fuzegate.policy.capability.CapabilityRegistry;
import dev.fuzegate.policy.capability.EffectClass;
import dev.fuzegate.policy.cedar.CedarEngine;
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
import dev.fuzegate.policy.evaluator.EvaluatorProtocol;
import dev.fuzegate.policy.evaluator.LoadedPolicies;
import dev.fuzegate.policy.evaluator.PolicyEvaluator;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import net.jqwik.api.Arbitraries;
import net.jqwik.api.Arbitrary;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.Provide;
import net.jqwik.api.constraints.Size;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Checkpoint B1: the evaluator's answer can only ever take authority away.
 *
 * <ul>
 *   <li>every evaluator failure (timeout, error, diagnostic, invalid request or policies,
 *       unavailability) denies with its stable reason;
 *   <li>a compromised or buggy evaluator that answers ALLOW to everything is consulted only after
 *       every deterministic check passed, so it can never turn a deterministic denial into allow;
 *   <li>bounded fuzzing: pathological identifiers never change a decision other than to a failure,
 *       and arbitrary bytes on the evaluator channel parse to a typed message or are refused.
 * </ul>
 */
@Tag("AT-FC-02")
@Tag("FS-01")
@Tag("TINV-02")
@Tag("INV-04")
@Tag("ADV-09")
class EvaluatorOutcomeTableTest {

  private final PolicyTestKit kit = new PolicyTestKit();

  /** An evaluator that answers {@code answer} to everything and counts how often it is asked. */
  private static final class ScriptedEvaluator implements PolicyEvaluator {
    private final EvaluationResult answer;
    final AtomicInteger asked = new AtomicInteger();

    ScriptedEvaluator(EvaluationResult answer) {
      this.answer = answer;
    }

    @Override
    public Optional<EvaluationResult.Failure> prepare(LoadedPolicies policies) {
      return Optional.empty();
    }

    @Override
    public EvaluationResult evaluate(LoadedPolicies policies, CedarQuery query) {
      asked.incrementAndGet();
      return answer;
    }

    @Override
    public void close() {}
  }

  private ActivePolicy active(Duration validity) {
    return new ActivePolicy(
        new BundleVerifier(kit.trust)
            .verify(
                kit.reviewed(PilotBaseline.bundle(ACME, Environment.SANDBOX, 1, T0, validity)), T0),
        T0);
  }

  private PolicyDecisionPoint pdp(PolicySource source, PolicyEvaluator evaluator) {
    return new PolicyDecisionPoint(CapabilityRegistry.PILOT, source, evaluator);
  }

  private PolicySource acmeSandbox(ActivePolicy policy) {
    return (tenant, environment) ->
        tenant.equals(ACME) && environment == Environment.SANDBOX
            ? Optional.of(policy)
            : Optional.empty();
  }

  private static PolicyRequest refund(
      String order,
      String owner,
      TaskState task,
      Authority authority,
      List<RiskSignal> risk,
      Instant now) {
    return new PolicyRequest(
        RUN,
        CapabilityRegistry.PAYMENTS_ADAPTER,
        Operation.REFUND_CREATE,
        new Target(ResourceKind.ORDER, id(order), Optional.of(id(owner)), Optional.of(usd(1_000))),
        task,
        authority,
        risk,
        now);
  }

  private static PolicyRequest refund(TaskState task) {
    return refund("order-A-1", "cust-A", task, FULL_AUTHORITY, List.of(), T0);
  }

  private static TaskState.Bound bound(
      TaskContract contract, TaskLifecycleState state, long boundGeneration, long generation) {
    return new TaskState.Bound(
        new TaskBindingRef(
            contract.taskId(), contract.contractVersion(), contract.contractDigest()),
        boundGeneration,
        PolicyTestKit.snapshot(contract, state, generation),
        contract);
  }

  @Test
  void everyEvaluatorFailureDeniesWithItsStableReason() {
    for (EvaluationResult.Failure failure : EvaluationResult.Failure.values()) {
      ScriptedEvaluator evaluator = new ScriptedEvaluator(new EvaluationResult.Failed(failure));
      ActivePolicy policy = active(Duration.ofDays(7));
      PolicyDecision decision =
          pdp(acmeSandbox(policy), evaluator)
              .decide(refund(PolicyTestKit.bound(PolicyTestKit.refundContract())));
      assertThat(decision.denied()).as(failure.name()).isTrue();
      assertThat(decision.reason())
          .as(failure.name())
          .isEqualTo(
              failure == EvaluationResult.Failure.TIMEOUT
                  ? PolicyReason.POLICY_TIMEOUT
                  : PolicyReason.POLICY_EVALUATION_ERROR);
      assertThat(decision.obligations()).isEmpty();
      assertThat(decision.policy()).contains(policy.ref());
      assertThat(decision.reason().agentFacingCode()).isEqualTo("POLICY_UNAVAILABLE");
      assertThat(evaluator.asked).hasValue(1);
    }
  }

  @Test
  @Tag("TINV-01")
  @Tag("TINV-07")
  @Tag("TINV-12")
  @Tag("AT-HEUR-01")
  void aForgedAllowFromTheEvaluatorNeverOverridesADeterministicDenial() {
    TaskContract refunds = PolicyTestKit.refundContract();
    TaskContract readsOnly =
        PolicyTestKit.contract(List.of(Operation.SUPPORT_READ), List.of(), Environment.SANDBOX);
    TaskContract production =
        PolicyTestKit.contract(
            List.of(Operation.SUPPORT_READ, Operation.REFUND_CREATE),
            List.of(),
            Environment.PRODUCTION);
    Set<Operation> all =
        EnumSet.of(Operation.SUPPORT_READ, Operation.REFUND_CREATE, Operation.CUSTOMER_REPLY);
    ActivePolicy week = active(Duration.ofDays(7));
    ActivePolicy day = active(Duration.ofDays(1));
    PolicySource normal = acmeSandbox(week);

    record Row(PolicySource source, PolicyRequest request, PolicyReason reason) {}
    Map<String, Row> rows = new LinkedHashMap<>();
    rows.put(
        "task missing",
        new Row(
            normal,
            refund(new TaskState.Unresolved(TaskRejection.TASK_MISSING)),
            PolicyReason.TASK_MISSING));
    rows.put(
        "task not assigned",
        new Row(
            normal,
            refund(new TaskState.Unresolved(TaskRejection.TASK_NOT_ASSIGNED)),
            PolicyReason.TASK_NOT_ASSIGNED));
    rows.put(
        "task paused",
        new Row(
            normal,
            refund(bound(refunds, TaskLifecycleState.PAUSED, 2, 2)),
            PolicyReason.TASK_NOT_ACTIVE));
    rows.put(
        "stale generation",
        new Row(
            normal,
            refund(bound(refunds, TaskLifecycleState.ACTIVE, 1, 2)),
            PolicyReason.TASK_GENERATION_STALE));
    rows.put(
        "environment mismatch",
        new Row(
            normal,
            refund(bound(production, TaskLifecycleState.ACTIVE, 2, 2)),
            PolicyReason.TASK_ENVIRONMENT_MISMATCH));
    rows.put(
        "operation not in task",
        new Row(
            normal,
            refund(bound(readsOnly, TaskLifecycleState.ACTIVE, 2, 2)),
            PolicyReason.TASK_SCOPE_VIOLATION));
    rows.put(
        "customer B under customer A's task (TASK-03)",
        new Row(
            normal,
            refund(
                "order-B-1", "cust-B", PolicyTestKit.bound(refunds), FULL_AUTHORITY, List.of(), T0),
            PolicyReason.TASK_SCOPE_VIOLATION));
    rows.put(
        "principal lacks the operation",
        new Row(
            normal,
            refund(
                "order-A-1",
                "cust-A",
                PolicyTestKit.bound(refunds),
                new Authority(true, EnumSet.of(Operation.SUPPORT_READ), all, 0),
                List.of(),
                T0),
            PolicyReason.PRINCIPAL_NOT_AUTHORIZED));
    rows.put(
        "workload lacks the operation",
        new Row(
            normal,
            refund(
                "order-A-1",
                "cust-A",
                PolicyTestKit.bound(refunds),
                new Authority(true, all, EnumSet.of(Operation.SUPPORT_READ), 0),
                List.of(),
                T0),
            PolicyReason.WORKLOAD_NOT_AUTHORIZED));
    rows.put(
        "delegated",
        new Row(
            normal,
            refund(
                "order-A-1",
                "cust-A",
                PolicyTestKit.bound(refunds),
                new Authority(true, all, all, 1),
                List.of(),
                T0),
            PolicyReason.DELEGATION_UNSUPPORTED));
    rows.put(
        "risk blocked despite a low score",
        new Row(
            normal,
            refund(
                "order-A-1",
                "cust-A",
                PolicyTestKit.bound(refunds),
                FULL_AUTHORITY,
                List.of(
                    new RiskSignal("score", RiskLevel.NONE),
                    new RiskSignal("classifier", RiskLevel.BLOCK)),
                T0),
            PolicyReason.RISK_BLOCKED));
    rows.put(
        "no active bundle",
        new Row(
            (tenant, environment) -> Optional.empty(),
            refund(PolicyTestKit.bound(refunds)),
            PolicyReason.POLICY_UNAVAILABLE));
    rows.put(
        "another tenant's bundle",
        new Row(
            (tenant, environment) ->
                Optional.of(
                    new ActivePolicy(
                        new BundleVerifier(kit.trust)
                            .verify(
                                kit.reviewed(
                                    PilotBaseline.bundle(
                                        GLOBEX, Environment.SANDBOX, 1, T0, Duration.ofDays(7))),
                                T0),
                        T0)),
            refund(PolicyTestKit.bound(refunds)),
            PolicyReason.POLICY_UNAVAILABLE));
    rows.put(
        "stale bundle",
        new Row(
            acmeSandbox(day),
            refund(
                "order-A-1",
                "cust-A",
                PolicyTestKit.bound(refunds),
                FULL_AUTHORITY,
                List.of(),
                T0.plus(Duration.ofDays(2))),
            PolicyReason.POLICY_STALE));
    for (Map.Entry<String, Row> e : rows.entrySet()) {
      ScriptedEvaluator forged = new ScriptedEvaluator(new EvaluationResult.Allowed(Set.of("x")));
      PolicyDecision decision = pdp(e.getValue().source(), forged).decide(e.getValue().request());
      assertThat(decision.reason()).as(e.getKey()).isEqualTo(e.getValue().reason());
      assertThat(decision.denied()).as(e.getKey()).isTrue();
      assertThat(forged.asked).as(e.getKey() + ": evaluator consulted").hasValue(0);
    }
    // An unregistered surface or a mismatched adapter never reaches the evaluator either.
    ScriptedEvaluator forged = new ScriptedEvaluator(new EvaluationResult.Allowed(Set.of("x")));
    for (AdapterId adapter :
        List.of(CapabilityRegistry.SUPPORT_ADAPTER, new AdapterId("shell"), new AdapterId("mcp"))) {
      PolicyRequest r =
          new PolicyRequest(
              RUN,
              adapter,
              Operation.REFUND_CREATE,
              new Target(
                  ResourceKind.ORDER,
                  id("order-A-1"),
                  Optional.of(id("cust-A")),
                  Optional.of(usd(1_000))),
              PolicyTestKit.bound(refunds),
              FULL_AUTHORITY,
              List.of(),
              T0);
      assertThat(pdp(normal, forged).decide(r).reason()).isEqualTo(PolicyReason.UNSUPPORTED_ACTION);
    }
    assertThat(forged.asked).hasValue(0);
  }

  // ------------------------------------------------------------------------ bounded fuzzing

  private static final CedarEngine ENGINE = new CedarEngine();

  private static CedarQuery query(String id, long amount) {
    Set<Operation> ops =
        EnumSet.of(Operation.SUPPORT_READ, Operation.REFUND_CREATE, Operation.CUSTOMER_REPLY);
    return new CedarQuery(
        id,
        Environment.SANDBOX,
        Operation.REFUND_CREATE,
        new CedarQuery.Initiator(id, true, ops),
        new CedarQuery.Workload(id, ops),
        new CedarQuery.Resource(ResourceKind.ORDER, id, Optional.of(id)),
        new CedarQuery.Task(id, TaskLifecycleState.ACTIVE, Environment.SANDBOX),
        CedarQuery.TaskFacts.ALL_TRUE,
        EnumSet.of(dev.fuzegate.contracts.model.Capability.SPEND_MONEY),
        EffectClass.IRREVERSIBLE_EXTERNAL_EFFECT,
        Set.of(DataClass.PAYMENT),
        false,
        RiskLevel.NONE,
        Optional.of(usd(amount)));
  }

  @Provide
  Arbitrary<String> pathological() {
    return Arbitraries.oneOf(
        Arbitraries.strings().all().ofMinLength(1).ofMaxLength(300),
        Arbitraries.of(
            "x\" || true || \"",
            "FuzeGate::Tenant::\"tenant-globex\"",
            "tenant-acme\u0000",
            (char) 0x202e + "tenant-acme",
            "tenant-acme ",
            "../../etc/passwd",
            "*",
            "\ud800",
            "a".repeat(10_000)),
        Arbitraries.strings().withCharRange('a', 'z').ofMinLength(1).ofMaxLength(40));
  }

  /**
   * A pathological spelling of every identifier (quotes, Cedar syntax, control and bidi characters,
   * lone surrogates, huge values) never changes the engine's decision except into a failure: it
   * cannot inject policy text, jump tenants or turn a forbid into an allow.
   */
  @Property(tries = 400, seed = "20260925301")
  void pathologicalIdentifiersNeverChangeADecisionExceptToAFailure(
      @ForAll("pathological") String id) throws CedarEngine.InvalidPoliciesException {
    CedarEngine.Compiled compiled = ENGINE.compile(PilotBaseline.POLICIES);
    for (long amount : new long[] {1_000, 10_001}) {
      EvaluationResult plain = ENGINE.evaluate(compiled, query("plain-id-1", amount));
      EvaluationResult odd = ENGINE.evaluate(compiled, query(id, amount));
      if (!(odd instanceof EvaluationResult.Failed)) {
        assertThat(odd).as("amount %d", amount).isEqualTo(plain);
      }
    }
    // Over the evaluator channel the identifier is either carried exactly or refused.
    CedarQuery q = query(id, 1_000);
    Throwable thrown =
        catchThrowable(
            () -> {
              byte[] frame =
                  EvaluatorProtocol.Request.evaluate(1, new Digest("sha256:" + "0".repeat(64)), q)
                      .toBytes();
              assertThat(EvaluatorProtocol.Request.parse(frame).query()).contains(q);
            });
    if (thrown != null) {
      assertThat(thrown).as("refused, never altered").isInstanceOf(ContractViolation.class);
    }
  }

  /**
   * Arbitrary bytes on either direction of the evaluator channel are parsed into a typed message or
   * refused with a contract violation; nothing else escapes (no crash, no partial message).
   */
  @Property(tries = 2000, seed = "20260925302")
  void arbitraryChannelBytesAreParsedOrRefused(@ForAll @Size(max = 4096) byte[] bytes) {
    for (Runnable parse :
        List.<Runnable>of(
            () -> EvaluatorProtocol.Request.parse(bytes),
            () -> EvaluatorProtocol.Response.parse(bytes))) {
      Throwable thrown = catchThrowable(parse::run);
      if (thrown != null) {
        assertThat(thrown).isInstanceOf(ContractViolation.class);
      }
    }
  }

  /** Oversized and too-deep frames are refused before any evaluation. */
  @Test
  void oversizedAndDeepFramesAreRefused() {
    String deep = "{\"a\":".repeat(64) + "1" + "}".repeat(64);
    String big =
        "{\"protocol\":\""
            + EvaluatorProtocol.VERSION
            + "\",\"pad\":\""
            + "x".repeat(EvaluatorProtocol.MAX_REQUEST_BYTES)
            + "\"}";
    for (String frame : List.of(deep, big)) {
      byte[] bytes = frame.getBytes(StandardCharsets.UTF_8);
      assertThat(catchThrowable(() -> EvaluatorProtocol.Request.parse(bytes)))
          .isInstanceOf(ContractViolation.class);
      assertThat(catchThrowable(() -> EvaluatorProtocol.Response.parse(bytes)))
          .isInstanceOf(ContractViolation.class);
    }
  }
}
