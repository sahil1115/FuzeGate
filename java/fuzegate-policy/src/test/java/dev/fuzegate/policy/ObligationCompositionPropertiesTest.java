package dev.fuzegate.policy;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.action.Obligation;
import dev.fuzegate.contracts.model.ApprovalTier;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.ObligationType;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.task.TaskTerms.ApprovalObligation;
import dev.fuzegate.policy.bundle.ObligationRule;
import dev.fuzegate.policy.bundle.PilotBaseline;
import dev.fuzegate.policy.bundle.PolicyBundle;
import dev.fuzegate.policy.capability.CapabilityRegistry;
import dev.fuzegate.policy.capability.CapabilityRegistry.Registration;
import dev.fuzegate.policy.cedar.CedarSchema;
import dev.fuzegate.policy.decision.ObligationComposer;
import dev.fuzegate.policy.decision.PolicyReason;
import dev.fuzegate.policy.decision.RiskLevel;
import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import net.jqwik.api.Arbitraries;
import net.jqwik.api.Arbitrary;
import net.jqwik.api.Combinators;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.Provide;
import org.junit.jupiter.api.Tag;

/**
 * Checkpoint B1: obligation composition (ADR-0006, ADR-0009, TINV-02) against an oracle restated
 * from the rules, over random company rules, task obligations, trusted risk and amounts:
 *
 * <ul>
 *   <li>a company rule or task obligation whose threshold is in another currency than the amount
 *       refuses (company rules first), and a bundle without a base rule for the operation refuses;
 *   <li>otherwise, per obligation type, the strongest tier of every applicable source wins: company
 *       rules (threshold reached or not comparable because the amount is unknown), the registry's
 *       platform minimum, the task's own obligations and trusted risk;
 *   <li>any form of human approval implies exact-action approval at least at its tier, and an
 *       exact-action approval is never automatic;
 *   <li>adding a task obligation or raising risk never removes an obligation or lowers a tier.
 * </ul>
 */
@Tag("AT-TASK-05")
@Tag("TINV-02")
@Tag("INV-12")
@Tag("AT-HEUR-01")
class ObligationCompositionPropertiesTest {

  /** Every pilot registration: support reads have no platform minimum, refunds and replies do. */
  @Provide
  Arbitrary<Registration> registrations() {
    return Arbitraries.of(Operation.SUPPORT_READ, Operation.REFUND_CREATE, Operation.CUSTOMER_REPLY)
        .map(
            op ->
                CapabilityRegistry.PILOT
                    .lookup(CapabilityRegistry.PILOT.adapterFor(op).orElseThrow(), op)
                    .orElseThrow());
  }

  private static final Registration REFUND =
      CapabilityRegistry.PILOT
          .lookup(CapabilityRegistry.PAYMENTS_ADAPTER, Operation.REFUND_CREATE)
          .orElseThrow();

  record Rule(
      Operation operation, Optional<Money> threshold, Map<ObligationType, ApprovalTier> adds) {}

  record TaskItem(
      Operation operation, ObligationType type, ApprovalTier tier, Optional<Money> threshold) {}

  @Provide
  Arbitrary<Optional<Money>> thresholds() {
    return Arbitraries.oneOf(
        Arbitraries.just(Optional.empty()),
        Combinators.combine(
                Arbitraries.oneOf(
                    Arbitraries.of(0L, 4_999L, 5_000L, 5_001L),
                    Arbitraries.longs().between(0, 20_000)),
                Arbitraries.of("USD", "USD", "USD", "EUR"))
            .as((m, c) -> Optional.of(new Money(m, c))));
  }

  @Provide
  Arbitrary<Map<ObligationType, ApprovalTier>> additions() {
    return Arbitraries.maps(
            Arbitraries.of(ObligationType.class), Arbitraries.of(ApprovalTier.class))
        .ofMaxSize(3)
        .map(
            m -> {
              Map<ObligationType, ApprovalTier> copy = new EnumMap<>(ObligationType.class);
              copy.putAll(m);
              // A signed rule may never carry an automatic exact-action approval (bundle schema).
              copy.computeIfPresent(
                  ObligationType.EXACT_ACTION_APPROVAL,
                  (t, tier) -> tier == ApprovalTier.AUTOMATIC ? ApprovalTier.PRIVILEGED : tier);
              return copy;
            });
  }

  @Provide
  Arbitrary<List<Rule>> rules() {
    return Combinators.combine(
            Arbitraries.of(
                Operation.REFUND_CREATE,
                Operation.SUPPORT_READ,
                Operation.CUSTOMER_REPLY,
                Operation.REFUND_CREATE),
            thresholds(),
            additions())
        .as(Rule::new)
        .list()
        .ofMaxSize(4);
  }

  @Provide
  Arbitrary<List<TaskItem>> taskItems() {
    return Combinators.combine(
            Arbitraries.of(
                Operation.REFUND_CREATE,
                Operation.SUPPORT_READ,
                Operation.CUSTOMER_REPLY,
                Operation.REFUND_CREATE),
            Arbitraries.of(ObligationType.class),
            Arbitraries.of(ApprovalTier.class),
            thresholds())
        .as(TaskItem::new)
        .list()
        .ofMaxSize(3);
  }

  @Provide
  Arbitrary<Optional<Money>> amounts() {
    return Arbitraries.oneOf(
        Arbitraries.just(Optional.empty()),
        Arbitraries.longs().between(0, 20_000).map(m -> Optional.of(new Money(m, "USD"))));
  }

  @Provide
  Arbitrary<RiskLevel> risks() {
    return Arbitraries.of(RiskLevel.NONE, RiskLevel.ELEVATED, RiskLevel.HIGH);
  }

  private static PolicyBundle bundle(
      boolean base, Map<ObligationType, ApprovalTier> baseAdds, List<Rule> rules) {
    return bundle(Operation.REFUND_CREATE, base, baseAdds, rules);
  }

  private static PolicyBundle bundle(
      Operation operation,
      boolean base,
      Map<ObligationType, ApprovalTier> baseAdds,
      List<Rule> rules) {
    List<ObligationRule> obligations = new ArrayList<>();
    if (base) {
      obligations.add(
          new ObligationRule("op-base", operation, Optional.empty(), obligations(baseAdds)));
    }
    for (int i = 0; i < rules.size(); i++) {
      Rule r = rules.get(i);
      obligations.add(
          new ObligationRule("rule-" + i, r.operation(), r.threshold(), obligations(r.adds())));
    }
    if (obligations.isEmpty()) {
      // A bundle needs one rule; this placeholder is a base rule for another operation only.
      Operation other =
          operation == Operation.SUPPORT_READ ? Operation.CUSTOMER_REPLY : Operation.SUPPORT_READ;
      obligations.add(new ObligationRule("other-base", other, Optional.empty(), List.of()));
    }
    return new PolicyBundle(
        "b1-obligations",
        PolicyTestKit.ACME,
        Environment.SANDBOX,
        1,
        CedarSchema.DIGEST,
        PolicyTestKit.T0,
        PolicyTestKit.T0,
        PolicyTestKit.T0.plus(Duration.ofDays(1)),
        PilotBaseline.POLICIES,
        obligations);
  }

  private static List<Obligation> obligations(Map<ObligationType, ApprovalTier> adds) {
    List<Obligation> list = new ArrayList<>();
    adds.forEach((t, tier) -> list.add(new Obligation(t, tier)));
    return list;
  }

  private static List<ApprovalObligation> task(List<TaskItem> items) {
    return items.stream()
        .map(i -> new ApprovalObligation(i.operation(), i.type(), i.tier(), i.threshold()))
        .toList();
  }

  /** Empty when not comparable (another currency). */
  private static Optional<Boolean> applies(Optional<Money> threshold, Optional<Money> amount) {
    if (threshold.isEmpty() || amount.isEmpty()) {
      return Optional.of(true);
    }
    if (!threshold.get().currency().equals(amount.get().currency())) {
      return Optional.empty();
    }
    return Optional.of(amount.get().minorUnits() >= threshold.get().minorUnits());
  }

  private static void raise(Map<ObligationType, ApprovalTier> m, ObligationType t, ApprovalTier x) {
    m.merge(t, x, (a, b) -> a.compareTo(b) >= 0 ? a : b);
  }

  /** The oracle, for the registration's operation and platform minimum. */
  private static ObligationComposer.Result expected(
      Registration registration,
      boolean base,
      Map<ObligationType, ApprovalTier> baseAdds,
      List<Rule> rules,
      List<TaskItem> items,
      Optional<Money> amount,
      RiskLevel risk) {
    Map<ObligationType, ApprovalTier> m = new EnumMap<>(ObligationType.class);
    if (base) {
      baseAdds.forEach((t, x) -> raise(m, t, x));
    }
    for (Rule r : rules) {
      if (r.operation() != registration.operation()) {
        continue;
      }
      Optional<Boolean> a = applies(r.threshold(), amount);
      if (a.isEmpty()) {
        return new ObligationComposer.Refused(PolicyReason.OBLIGATION_CURRENCY_MISMATCH);
      }
      if (a.get()) {
        r.adds().forEach((t, x) -> raise(m, t, x));
      }
    }
    // Any rule for the operation without a threshold is a base rule.
    boolean hasBase =
        base
            || rules.stream()
                .anyMatch(
                    r -> r.operation() == registration.operation() && r.threshold().isEmpty());
    if (!hasBase) {
      return new ObligationComposer.Refused(PolicyReason.OBLIGATIONS_MISSING);
    }
    registration.minimumObligations().forEach(o -> raise(m, o.type(), o.tier()));
    for (TaskItem i : items) {
      if (i.operation() != registration.operation()) {
        continue;
      }
      Optional<Boolean> a = applies(i.threshold(), amount);
      if (a.isEmpty()) {
        return new ObligationComposer.Refused(PolicyReason.OBLIGATION_CURRENCY_MISMATCH);
      }
      if (a.get()) {
        raise(m, i.type(), i.tier());
      }
    }
    if (risk == RiskLevel.ELEVATED) {
      raise(m, ObligationType.EXACT_ACTION_APPROVAL, ApprovalTier.USER_CONFIRMATION);
    } else if (risk == RiskLevel.HIGH) {
      raise(m, ObligationType.EXACT_ACTION_APPROVAL, ApprovalTier.PRIVILEGED);
    }
    for (ObligationType form :
        List.of(
            ObligationType.DUAL_CONTROL,
            ObligationType.TYPED_CONFIRMATION,
            ObligationType.SEPARATION_OF_DUTIES)) {
      if (m.containsKey(form)) {
        raise(m, ObligationType.EXACT_ACTION_APPROVAL, m.get(form));
      }
    }
    if (m.get(ObligationType.EXACT_ACTION_APPROVAL) == ApprovalTier.AUTOMATIC) {
      m.put(ObligationType.EXACT_ACTION_APPROVAL, ApprovalTier.USER_CONFIRMATION);
    }
    List<Obligation> list = new ArrayList<>();
    m.forEach((t, x) -> list.add(new Obligation(t, x)));
    return new ObligationComposer.Composed(List.copyOf(list));
  }

  @Property(tries = 4000, seed = "20260925403")
  void compositionTakesTheStrongestTierOfEverySourceOrRefuses(
      @ForAll("registrations") Registration registration,
      @ForAll boolean base,
      @ForAll("additions") Map<ObligationType, ApprovalTier> baseAdds,
      @ForAll("rules") List<Rule> rules,
      @ForAll("taskItems") List<TaskItem> items,
      @ForAll("amounts") Optional<Money> amount,
      @ForAll("risks") RiskLevel risk) {
    ObligationComposer.Result actual =
        ObligationComposer.compose(
            bundle(registration.operation(), base, baseAdds, rules),
            registration,
            amount,
            task(items),
            risk);
    assertThat(actual)
        .isEqualTo(expected(registration, base, baseAdds, rules, items, amount, risk));
    if (actual instanceof ObligationComposer.Composed c) {
      assertThat(c.obligations())
          .noneMatch(
              o ->
                  o.type() == ObligationType.EXACT_ACTION_APPROVAL
                      && o.tier() == ApprovalTier.AUTOMATIC);
    }
  }

  /** Monotonicity: one more task obligation, or higher risk, never weakens the composition. */
  @Property(tries = 2000, seed = "20260925402")
  void moreTaskObligationsOrHigherRiskNeverWeakenCompanyObligations(
      @ForAll("additions") Map<ObligationType, ApprovalTier> baseAdds,
      @ForAll("rules") List<Rule> rules,
      @ForAll("taskItems") List<TaskItem> items,
      @ForAll("taskItems") List<TaskItem> extra,
      @ForAll("amounts") Optional<Money> amount,
      @ForAll("risks") RiskLevel risk) {
    PolicyBundle b = bundle(true, baseAdds, rules);
    ObligationComposer.Result less =
        ObligationComposer.compose(b, REFUND, amount, task(items), risk);
    List<TaskItem> more = new ArrayList<>(items);
    more.addAll(extra);
    ObligationComposer.Result withMore =
        ObligationComposer.compose(b, REFUND, amount, task(more), RiskLevel.HIGH);
    if (less instanceof ObligationComposer.Composed l
        && withMore instanceof ObligationComposer.Composed m) {
      Map<ObligationType, ApprovalTier> after = new EnumMap<>(ObligationType.class);
      m.obligations().forEach(o -> after.put(o.type(), o.tier()));
      for (Obligation o : l.obligations()) {
        assertThat(after).containsKey(o.type());
        assertThat(after.get(o.type())).isGreaterThanOrEqualTo(o.tier());
      }
    } else if (less instanceof ObligationComposer.Refused) {
      // A refusal is never lifted by adding obligations.
      assertThat(withMore).isInstanceOf(ObligationComposer.Refused.class);
    }
  }
}
