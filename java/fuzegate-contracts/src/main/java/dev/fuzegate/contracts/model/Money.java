package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.ViolationCode;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.SchemaValidator;
import dev.fuzegate.contracts.schema.Types;

/**
 * An amount of money: integer minor units plus an ISO 4217 currency. There are no floating point
 * amounts anywhere in FuzeGate; arithmetic across currencies is refused.
 *
 * @param minorUnits non-negative amount in the currency's minor units (e.g. cents)
 * @param currency ISO 4217 alphabetic code with defined minor units
 */
public record Money(long minorUnits, String currency) {

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("Money", "Integer minor units plus ISO 4217 currency; never fractional.")
          .required("minor_units", Types.nonNegative("Amount in minor units (e.g. cents)."))
          .required("currency", Types.currency("ISO 4217 alphabetic code."))
          .build();

  public Money {
    Checks.range(minorUnits, 0, Types.MAX_SAFE, "minor_units");
    if (currency == null || !SchemaValidator.knownCurrency(currency)) {
      throw new ContractViolation(ViolationCode.INVALID_VALUE, "/currency", "unknown currency");
    }
  }

  public JsonObject toJson() {
    return JsonObject.builder().put("minor_units", minorUnits).put("currency", currency).build();
  }

  public static Money fromFields(Fields f) {
    return new Money(f.integer("minor_units"), f.string("currency"));
  }

  /** Returns whether this amount is at most {@code other}; refuses to compare currencies. */
  public boolean notGreaterThan(Money other) {
    if (!currency.equals(other.currency)) {
      throw new ContractViolation(
          ViolationCode.CONSTRAINT_VIOLATION, "/currency", "currency mismatch");
    }
    return minorUnits <= other.minorUnits;
  }
}
