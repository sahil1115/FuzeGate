package dev.fuzegate.domain.approval;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.Money;
import java.math.BigDecimal;
import java.util.Currency;

/** Deterministic display of money for previews and typed confirmation ({@code 45.00 USD}). */
public final class Amounts {

  private Amounts() {}

  public static String display(Money money) {
    int digits = Math.max(0, Currency.getInstance(money.currency()).getDefaultFractionDigits());
    return BigDecimal.valueOf(money.minorUnits(), digits).toPlainString() + " " + money.currency();
  }

  /** Money as preview JSON: minor units, currency and the display string. */
  public static JsonObject json(Money money) {
    return JsonObject.builder()
        .put("minor_units", money.minorUnits())
        .put("currency", money.currency())
        .put("display", display(money))
        .build();
  }
}
