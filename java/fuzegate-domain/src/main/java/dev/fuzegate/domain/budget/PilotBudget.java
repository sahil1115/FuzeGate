package dev.fuzegate.domain.budget;

import dev.fuzegate.contracts.model.QuantityUnit;
import dev.fuzegate.contracts.model.ReservationDimension;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * The pilot's conservative company ceilings for one synthetic tenant (ADR-0011; pilot action
 * schemas §3). Operators install them as budget policies; tests and the development fixtures use
 * exactly these values. Money is in USD minor units.
 */
public final class PilotBudget {

  /** How long a reservation may be held before an execution intent is committed. */
  public static final Duration RESERVATION_TTL = Duration.ofMinutes(5);

  /** Consecutive actions of one run that ended without an effect before the run is stopped. */
  public static final int MAX_CONSECUTIVE_NO_PROGRESS = 5;

  private PilotBudget() {}

  /** The pilot policies for {@code currency}. */
  public static List<BudgetPolicy> policies(String currency) {
    List<BudgetPolicy> p = new ArrayList<>();
    // Company-wide caps: new tasks and new runs all draw from these.
    p.add(money(ReservationDimension.TENANT, currency, BudgetPeriod.DAY, 100_000)); // 1,000.00
    p.add(count(ReservationDimension.TENANT, QuantityUnit.COUNT, BudgetPeriod.DAY, 500));
    p.add(count(ReservationDimension.TENANT, QuantityUnit.IN_FLIGHT, BudgetPeriod.CUMULATIVE, 8));
    p.add(count(ReservationDimension.TENANT, QuantityUnit.EFFECTS, BudgetPeriod.DAY, 50));
    p.add(money(ReservationDimension.USER, currency, BudgetPeriod.DAY, 30_000)); // 300.00
    p.add(count(ReservationDimension.USER, QuantityUnit.IN_FLIGHT, BudgetPeriod.CUMULATIVE, 2));
    p.add(count(ReservationDimension.RUN, QuantityUnit.IN_FLIGHT, BudgetPeriod.CUMULATIVE, 1));
    p.add(count(ReservationDimension.RUN, QuantityUnit.COUNT, BudgetPeriod.CUMULATIVE, 20));
    p.add(count(ReservationDimension.TOOL, QuantityUnit.IN_FLIGHT, BudgetPeriod.CUMULATIVE, 4));
    p.add(count(ReservationDimension.TOOL, QuantityUnit.COUNT, BudgetPeriod.DAY, 200));
    p.add(
        count(
            ReservationDimension.DESTINATION, QuantityUnit.IN_FLIGHT, BudgetPeriod.CUMULATIVE, 4));
    p.add(money(ReservationDimension.DESTINATION, currency, BudgetPeriod.DAY, 100_000));
    // Per-task (and per-lineage) company caps; a task contract can only narrow them.
    for (ReservationDimension lineage :
        List.of(ReservationDimension.TASK, ReservationDimension.ROOT_LINEAGE)) {
      p.add(money(lineage, currency, BudgetPeriod.CUMULATIVE, 15_000)); // 150.00
      p.add(count(lineage, QuantityUnit.EFFECTS, BudgetPeriod.CUMULATIVE, 3));
      p.add(count(lineage, QuantityUnit.IRREVERSIBLE_EFFECTS, BudgetPeriod.CUMULATIVE, 3));
      p.add(count(lineage, QuantityUnit.RECORDS, BudgetPeriod.CUMULATIVE, 3));
      p.add(count(lineage, QuantityUnit.RECIPIENTS, BudgetPeriod.CUMULATIVE, 2));
    }
    return List.copyOf(p);
  }

  private static BudgetPolicy money(
      ReservationDimension dimension, String currency, BudgetPeriod period, long limit) {
    return new BudgetPolicy(
        dimension, QuantityUnit.MONEY_MINOR_UNITS, Optional.of(currency), period, limit);
  }

  private static BudgetPolicy count(
      ReservationDimension dimension, QuantityUnit unit, BudgetPeriod period, long limit) {
    return new BudgetPolicy(dimension, unit, Optional.empty(), period, limit);
  }
}
