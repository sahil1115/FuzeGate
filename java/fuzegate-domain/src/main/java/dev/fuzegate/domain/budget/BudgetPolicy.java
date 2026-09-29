package dev.fuzegate.domain.budget;

import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.QuantityUnit;
import dev.fuzegate.contracts.model.ReservationDimension;
import dev.fuzegate.contracts.schema.Types;
import java.util.Optional;

/**
 * A company limit for every key of one dimension and unit in a tenant (the stored rows of {@code
 * fuzegate.budget_policies}). Operator configuration only: no runtime role can write it, and a
 * change needs a separately authorized, recorded change (ADR-0011).
 *
 * @param dimension dimension
 * @param unit unit
 * @param currency currency, present exactly for money
 * @param period accounting window
 * @param limit limit per key per window
 */
public record BudgetPolicy(
    ReservationDimension dimension,
    QuantityUnit unit,
    Optional<String> currency,
    BudgetPeriod period,
    long limit) {

  public BudgetPolicy {
    Checks.present(dimension, "dimension");
    Checks.present(unit, "unit");
    Checks.present(currency, "currency");
    Checks.rule(
        (unit == QuantityUnit.MONEY_MINOR_UNITS) == currency.isPresent(),
        "currency",
        "currency present exactly for money");
    Checks.present(period, "period");
    Checks.rule(
        period == BudgetPeriod.CUMULATIVE
            || (unit != QuantityUnit.IN_FLIGHT
                && dimension != ReservationDimension.TASK
                && dimension != ReservationDimension.ROOT_LINEAGE
                && dimension != ReservationDimension.RUN),
        "period",
        "task, root-lineage, run and concurrency limits are cumulative");
    Checks.range(limit, 0, Types.MAX_SAFE, "limit");
  }

  public String currencyColumn() {
    return currency.orElse("-");
  }
}
