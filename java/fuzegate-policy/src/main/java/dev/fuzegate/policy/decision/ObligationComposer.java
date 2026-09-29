package dev.fuzegate.policy.decision;

import dev.fuzegate.contracts.action.Obligation;
import dev.fuzegate.contracts.model.ApprovalTier;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.ObligationType;
import dev.fuzegate.contracts.task.TaskTerms.ApprovalObligation;
import dev.fuzegate.policy.bundle.ObligationRule;
import dev.fuzegate.policy.bundle.PolicyBundle;
import dev.fuzegate.policy.capability.CapabilityRegistry.Registration;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Composes obligations after a Cedar allow (TINV-02): signed company obligation metadata, platform
 * minimums from the registry, the task's own obligations and trusted risk signals are all applied,
 * and per obligation type the strongest tier wins. Nothing here can remove an obligation, so a task
 * that asks for weaker obligations never weakens company approval or data-release obligations.
 *
 * <p>Fail-closed rules: a bundle without a base rule for the operation denies
 * (OBLIGATIONS_MISSING); a threshold in a different currency than the amount denies
 * (OBLIGATION_CURRENCY_MISMATCH); a threshold that cannot be compared because the amount is unknown
 * applies.
 */
public final class ObligationComposer {

  /**
   * Obligation types that are forms of human approval and therefore imply exact-action approval.
   */
  static final Set<ObligationType> APPROVAL_FORMS =
      EnumSet.of(
          ObligationType.DUAL_CONTROL,
          ObligationType.TYPED_CONFIRMATION,
          ObligationType.SEPARATION_OF_DUTIES);

  /** Result of composition. */
  public sealed interface Result permits Composed, Refused {}

  /**
   * Composed obligations, sorted by type.
   *
   * @param obligations obligations
   */
  public record Composed(List<Obligation> obligations) implements Result {}

  /**
   * Composition failed closed.
   *
   * @param reason why
   */
  public record Refused(PolicyReason reason) implements Result {}

  private ObligationComposer() {}

  public static Result compose(
      PolicyBundle bundle,
      Registration registration,
      Optional<Money> amount,
      List<ApprovalObligation> taskObligations,
      RiskLevel risk) {
    Map<ObligationType, ApprovalTier> merged = new EnumMap<>(ObligationType.class);
    boolean base = false;
    for (ObligationRule rule : bundle.obligations()) {
      if (rule.operation() != registration.operation()) {
        continue;
      }
      if (rule.isBaseRule()) {
        base = true;
      }
      Optional<Boolean> applies = applies(rule.minAmount(), amount);
      if (applies.isEmpty()) {
        return new Refused(PolicyReason.OBLIGATION_CURRENCY_MISMATCH);
      }
      if (applies.get()) {
        rule.obligations().forEach(o -> add(merged, o.type(), o.tier()));
      }
    }
    if (!base) {
      return new Refused(PolicyReason.OBLIGATIONS_MISSING);
    }
    registration.minimumObligations().forEach(o -> add(merged, o.type(), o.tier()));
    for (ApprovalObligation task : taskObligations) {
      if (task.operation() != registration.operation()) {
        continue;
      }
      Optional<Boolean> applies = applies(task.threshold(), amount);
      if (applies.isEmpty()) {
        return new Refused(PolicyReason.OBLIGATION_CURRENCY_MISMATCH);
      }
      if (applies.get()) {
        add(merged, task.obligation(), task.tier());
      }
    }
    switch (risk) {
      case ELEVATED ->
          add(merged, ObligationType.EXACT_ACTION_APPROVAL, ApprovalTier.USER_CONFIRMATION);
      case HIGH -> add(merged, ObligationType.EXACT_ACTION_APPROVAL, ApprovalTier.PRIVILEGED);
      case NONE, BLOCK -> {
        // NONE adds nothing; BLOCK is a denial handled before evaluation.
      }
    }
    for (ObligationType form : APPROVAL_FORMS) {
      ApprovalTier tier = merged.get(form);
      if (tier != null) {
        add(merged, ObligationType.EXACT_ACTION_APPROVAL, tier);
      }
    }
    // An exact-action approval is never automatic.
    merged.computeIfPresent(
        ObligationType.EXACT_ACTION_APPROVAL,
        (type, tier) -> tier == ApprovalTier.AUTOMATIC ? ApprovalTier.USER_CONFIRMATION : tier);
    List<Obligation> obligations = new ArrayList<>();
    merged.forEach((type, tier) -> obligations.add(new Obligation(type, tier)));
    return new Composed(List.copyOf(obligations));
  }

  /** Empty when the threshold and amount use different currencies (not comparable). */
  private static Optional<Boolean> applies(Optional<Money> threshold, Optional<Money> amount) {
    if (threshold.isEmpty() || amount.isEmpty()) {
      return Optional.of(true);
    }
    if (!threshold.get().currency().equals(amount.get().currency())) {
      return Optional.empty();
    }
    return Optional.of(amount.get().minorUnits() >= threshold.get().minorUnits());
  }

  private static void add(
      Map<ObligationType, ApprovalTier> merged, ObligationType type, ApprovalTier tier) {
    merged.merge(type, tier, (a, b) -> a.compareTo(b) >= 0 ? a : b);
  }
}
