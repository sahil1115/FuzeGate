package dev.fuzegate.domain.task.admin;

import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.task.TaskCeilings;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/** Component-wise comparison of task ceilings. Money compares only within one currency. */
public final class Ceilings {

  private Ceilings() {}

  /**
   * The ceiling fields in which {@code ceilings} exceeds {@code bound}. Spending where the bound
   * allows none, or in another currency, exceeds it. Single spend is compared by its effective
   * value on both sides: without a single-spend ceiling one action may spend the whole total (as
   * the reservation planner enforces), so dropping the ceiling can widen (C1-D1).
   */
  public static List<String> violations(TaskCeilings ceilings, TaskCeilings bound) {
    List<String> out = new ArrayList<>();
    if (exceeds(ceilings.maxTotalSpend(), bound.maxTotalSpend())) {
      out.add("max_total_spend");
    }
    if (exceeds(
        ceilings.maxSingleSpend().or(ceilings::maxTotalSpend),
        bound.maxSingleSpend().or(bound::maxTotalSpend))) {
      out.add("max_single_spend");
    }
    check(out, "max_effects", ceilings.maxEffects(), bound.maxEffects());
    check(out, "max_records", ceilings.maxRecords(), bound.maxRecords());
    check(out, "max_recipients", ceilings.maxRecipients(), bound.maxRecipients());
    check(
        out,
        "max_irreversible_effects",
        ceilings.maxIrreversibleEffects(),
        bound.maxIrreversibleEffects());
    check(
        out, "max_retries_per_action", ceilings.maxRetriesPerAction(), bound.maxRetriesPerAction());
    check(out, "max_duration_seconds", ceilings.maxDurationSeconds(), bound.maxDurationSeconds());
    return List.copyOf(out);
  }

  private static boolean exceeds(Optional<Money> value, Optional<Money> bound) {
    if (value.isEmpty()) {
      return false;
    }
    if (bound.isEmpty()) {
      return true;
    }
    return !value.get().currency().equals(bound.get().currency())
        || value.get().minorUnits() > bound.get().minorUnits();
  }

  private static void check(List<String> out, String field, long value, long bound) {
    if (value > bound) {
      out.add(field);
    }
  }
}
