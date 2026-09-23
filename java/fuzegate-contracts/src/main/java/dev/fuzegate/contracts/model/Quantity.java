package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.SchemaValidator;
import dev.fuzegate.contracts.schema.Types;
import java.util.Optional;

/**
 * A reserved or measured quantity. Currency is present exactly when the unit is money.
 *
 * @param unit unit
 * @param amount non-negative integer amount
 * @param currency ISO 4217 code, present iff {@code unit == MONEY_MINOR_UNITS}
 */
public record Quantity(QuantityUnit unit, long amount, Optional<String> currency) {

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("Quantity", "Integer quantity; currency present exactly for money.")
          .required("unit", Types.enumOf(QuantityUnit.class, "Unit."))
          .required("amount", Types.nonNegative("Integer amount."))
          .optional("currency", Types.currency("Required iff unit is MONEY_MINOR_UNITS."))
          .build();

  public Quantity {
    Checks.present(unit, "unit");
    Checks.range(amount, 0, Types.MAX_SAFE, "amount");
    Checks.present(currency, "currency");
    boolean money = unit == QuantityUnit.MONEY_MINOR_UNITS;
    Checks.rule(money == currency.isPresent(), "currency", "currency present exactly for money");
    currency.ifPresent(
        c -> Checks.rule(SchemaValidator.knownCurrency(c), "currency", "unknown currency"));
  }

  public static Quantity of(Money money) {
    return new Quantity(
        QuantityUnit.MONEY_MINOR_UNITS, money.minorUnits(), Optional.of(money.currency()));
  }

  public static Quantity count(QuantityUnit unit, long amount) {
    return new Quantity(unit, amount, Optional.empty());
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("unit", unit.wire())
        .put("amount", amount)
        .putIfPresent("currency", currency, JsonString::new)
        .build();
  }

  public static Quantity fromFields(Fields f) {
    return new Quantity(
        f.enumValue("unit", QuantityUnit.class), f.integer("amount"), f.optString("currency"));
  }
}
