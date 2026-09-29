package dev.fuzegate.policy;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.policy.bundle.BundlePolicy;
import dev.fuzegate.policy.bundle.PolicyEffect;
import dev.fuzegate.policy.cedar.CedarEngine;
import dev.fuzegate.policy.cedar.CedarQuery;
import dev.fuzegate.policy.cedar.GuardPolicies;
import dev.fuzegate.policy.decision.RiskLevel;
import dev.fuzegate.policy.evaluator.EvaluationResult;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import net.jqwik.api.Arbitraries;
import net.jqwik.api.Arbitrary;
import net.jqwik.api.Combinators;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.Provide;
import net.jqwik.api.constraints.LongRange;
import org.junit.jupiter.api.Tag;

/**
 * Checkpoint B1: Cedar default deny and forbid precedence as a property of the actual engine
 * (cedar-java, in-process as allowed for unit tests), over randomly generated company policy sets
 * and queries. The oracle restates Cedar's semantics independently, including short-circuit
 * evaluation and runtime errors:
 *
 * <ul>
 *   <li>any policy whose condition errors makes the answer a failure (never a skipped forbid);
 *   <li>otherwise a satisfied forbid (company or platform guard) denies, and the determining
 *       policies are exactly the satisfied forbids;
 *   <li>otherwise a satisfied permit allows, determined by exactly the satisfied permits;
 *   <li>otherwise the default is deny, with no determining policy.
 * </ul>
 */
@Tag("AT-MED-05")
@Tag("AT-FC-02")
@Tag("FS-01")
@Tag("TINV-02")
class CedarPrecedencePropertiesTest {

  private static final CedarEngine ENGINE = new CedarEngine();

  enum Truth {
    TRUE,
    FALSE,
    ERROR
  }

  /** The facts of one query that conditions can observe. */
  record Facts(Optional<Long> amount, ResourceKind kind, RiskLevel risk, Operation operation) {}

  /** One atomic condition, with its Cedar text and its independent meaning. */
  record Atom(int kind, long n) {
    String text() {
      return switch (kind) {
        case 0 -> "true";
        case 1 -> "(context has amount_minor && context.amount_minor <= " + n + ")";
        case 2 -> "(context has amount_minor && context.amount_minor > " + n + ")";
        case 3 -> "resource.kind == \"ORDER\"";
        case 4 -> "context.risk_level == \"ELEVATED\"";
        case 5 -> "context.data_classes.contains(\"CUSTOMER_PII\")";
        case 6 -> "context.operation == \"refund.create\"";
        // Integer overflow for any amount of 2 or more: a runtime error Cedar would skip.
        default -> "(context has amount_minor && context.amount_minor * 9223372036854775807 > 0)";
      };
    }

    Truth eval(Facts f) {
      return switch (kind) {
        case 0 -> Truth.TRUE;
        case 1 -> of(f.amount().map(a -> a <= n).orElse(false));
        case 2 -> of(f.amount().map(a -> a > n).orElse(false));
        case 3 -> of(f.kind() == ResourceKind.ORDER);
        case 4 -> of(f.risk() == RiskLevel.ELEVATED);
        case 5 -> Truth.FALSE; // the query's data classes are PAYMENT only
        case 6 -> of(f.operation() == Operation.REFUND_CREATE);
        default ->
            f.amount().isEmpty()
                ? Truth.FALSE
                : f.amount().get() >= 2 ? Truth.ERROR : of(f.amount().get() == 1);
      };
    }

    private static Truth of(boolean b) {
      return b ? Truth.TRUE : Truth.FALSE;
    }
  }

  /** {@code left} alone, or {@code left && right} / {@code left || right} (short-circuit). */
  record Condition(Atom left, Optional<Atom> right, boolean or) {
    String text() {
      return right
          .map(r -> "(" + left.text() + (or ? " || " : " && ") + r.text() + ")")
          .orElse(left.text());
    }

    Truth eval(Facts f) {
      Truth l = left.eval(f);
      if (right.isEmpty() || l == Truth.ERROR) {
        return l;
      }
      if (or ? l == Truth.TRUE : l == Truth.FALSE) {
        return l;
      }
      return right.get().eval(f);
    }
  }

  record Generated(boolean forbid, Condition condition) {}

  @Provide
  Arbitrary<List<Generated>> policySets() {
    Arbitrary<Atom> atoms =
        Combinators.combine(
                Arbitraries.integers().between(0, 7),
                Arbitraries.oneOf(
                    Arbitraries.of(0L, 1L, 2L, 5_000L, 10_000L),
                    Arbitraries.longs().between(0, 20_000)))
            .as(Atom::new);
    Arbitrary<Condition> conditions =
        Combinators.combine(atoms, atoms.optional(0.5), Arbitraries.of(true, false))
            .as(Condition::new);
    return Combinators.combine(Arbitraries.of(true, false), conditions)
        .as(Generated::new)
        .list()
        .ofMaxSize(6);
  }

  @Provide
  Arbitrary<RiskLevel> risks() {
    return Arbitraries.of(RiskLevel.class);
  }

  @Property(tries = 600, seed = "20260925201")
  void defaultDenyAndForbidPrecedenceHoldForEveryPolicySetAndQuery(
      @ForAll("policySets") List<Generated> generated,
      @ForAll @LongRange(min = 0, max = 20_000) long amount,
      @ForAll boolean hasAmount,
      @ForAll boolean order,
      @ForAll("risks") RiskLevel risk,
      @ForAll boolean delegated,
      @ForAll boolean refund)
      throws CedarEngine.InvalidPoliciesException {
    List<BundlePolicy> policies = new ArrayList<>();
    for (int i = 0; i < generated.size(); i++) {
      Generated g = generated.get(i);
      String text =
          (g.forbid() ? "forbid" : "permit")
              + " (principal, action, resource) when { "
              + g.condition().text()
              + " };";
      policies.add(
          new BundlePolicy("p" + i, g.forbid() ? PolicyEffect.FORBID : PolicyEffect.PERMIT, text));
    }
    Operation operation = refund ? Operation.REFUND_CREATE : Operation.SUPPORT_READ;
    ResourceKind kind = order ? ResourceKind.ORDER : ResourceKind.TICKET;
    Optional<Long> amountFact = hasAmount ? Optional.of(amount) : Optional.empty();
    CedarEngineTest.QueryBuilder builder =
        CedarEngineTest.query(operation, kind, "res-1", amountFact);
    builder.risk = risk;
    builder.delegated = delegated;
    CedarQuery query = builder.build();

    // An empty company set still compiles (guards only): Cedar's default deny must hold.
    EvaluationResult actual = ENGINE.evaluate(ENGINE.compile(policies), query);

    Facts facts = new Facts(amountFact, kind, risk, operation);
    boolean error = false;
    Set<String> forbids = new TreeSet<>();
    Set<String> permits = new TreeSet<>();
    for (int i = 0; i < generated.size(); i++) {
      Truth t = generated.get(i).condition().eval(facts);
      if (t == Truth.ERROR) {
        error = true;
      } else if (t == Truth.TRUE) {
        (generated.get(i).forbid() ? forbids : permits).add("p" + i);
      }
    }
    if (risk == RiskLevel.BLOCK) {
      forbids.add(GuardPolicies.PREFIX + "risk");
    }
    if (delegated) {
      forbids.add(GuardPolicies.PREFIX + "delegation");
    }
    EvaluationResult expected;
    if (error) {
      expected = new EvaluationResult.Failed(EvaluationResult.Failure.EVALUATION_ERROR);
    } else if (!forbids.isEmpty()) {
      expected = new EvaluationResult.Denied(forbids);
    } else if (!permits.isEmpty()) {
      expected = new EvaluationResult.Allowed(permits);
    } else {
      expected = new EvaluationResult.Denied(Set.of());
    }
    assertThat(actual).as("%s on %s", policies, facts).isEqualTo(expected);
  }
}
