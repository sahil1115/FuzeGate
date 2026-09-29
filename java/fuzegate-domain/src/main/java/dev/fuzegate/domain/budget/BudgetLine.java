package dev.fuzegate.domain.budget;

import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.Identifier;
import dev.fuzegate.contracts.model.Quantity;
import dev.fuzegate.contracts.model.QuantityUnit;
import dev.fuzegate.contracts.model.ReservationDimension;
import dev.fuzegate.contracts.schema.Types;
import java.util.Optional;
import java.util.OptionalLong;

/**
 * One planned reservation line: an upper bound against one budget dimension key. The company limit
 * and its window come from the tenant's budget policy in the database; {@code taskCeiling} is the
 * narrower ceiling of the current task contract, if one applies to this line.
 *
 * @param dimension budget dimension
 * @param key dimension key (tenant, principal, run, adapter, destination, task or root task id)
 * @param unit unit
 * @param currency currency, present exactly for money
 * @param amount reserved upper bound (integer, non-negative)
 * @param taskCeiling task-contract ceiling for this line, if any
 * @param recipientLine whether the amount counts a recipient that may already be in the ledger
 */
public record BudgetLine(
    ReservationDimension dimension,
    String key,
    QuantityUnit unit,
    Optional<String> currency,
    long amount,
    OptionalLong taskCeiling,
    boolean recipientLine) {

  public BudgetLine {
    Checks.present(dimension, "dimension");
    Identifier.require(key, Identifier.STANDARD, "key");
    Checks.present(unit, "unit");
    Checks.present(currency, "currency");
    Checks.rule(
        (unit == QuantityUnit.MONEY_MINOR_UNITS) == currency.isPresent(),
        "currency",
        "currency present exactly for money");
    Checks.range(amount, 0, Types.MAX_SAFE, "amount");
    Checks.present(taskCeiling, "task_ceiling");
    taskCeiling.ifPresent(c -> Checks.range(c, 0, Types.MAX_SAFE, "task_ceiling"));
    Checks.rule(!recipientLine || unit == QuantityUnit.RECIPIENTS, "recipient_line", "unit");
  }

  public LineSemantics semantics() {
    return LineSemantics.of(unit);
  }

  /** The currency column value ({@code -} for non-money units). */
  public String currencyColumn() {
    return currency.orElse("-");
  }

  /** Stable sort key; lines are locked and inserted in this order everywhere. */
  public String sortKey() {
    return dimension.wire() + "|" + key + "|" + unit.wire() + "|" + currencyColumn();
  }

  public BudgetLine withAmount(long newAmount) {
    return new BudgetLine(dimension, key, unit, currency, newAmount, taskCeiling, recipientLine);
  }

  public Quantity quantity() {
    return new Quantity(unit, amount, currency);
  }
}
