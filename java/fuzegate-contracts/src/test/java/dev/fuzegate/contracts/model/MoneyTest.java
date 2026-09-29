package dev.fuzegate.contracts.model;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.schema.Types;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Checkpoint A1 (found by mutation M15): Money enforces its own range and currency, independently
 * of the JSON schema, so trusted code that builds amounts programmatically can never create a
 * negative or out-of-range value.
 */
@Tag("AT-CANON-06")
class MoneyTest {

  @Test
  void theTypeItselfRejectsNegativeAndOutOfRangeAmounts() {
    for (long bad : new long[] {-1, Long.MIN_VALUE, Types.MAX_SAFE + 1, Long.MAX_VALUE}) {
      assertThatThrownBy(() -> new Money(bad, "USD"))
          .as(Long.toString(bad))
          .isInstanceOf(ContractViolation.class);
    }
    assertThat(new Money(0, "USD").minorUnits()).isZero();
    assertThat(new Money(Types.MAX_SAFE, "USD").minorUnits()).isEqualTo(Types.MAX_SAFE);
  }

  @Test
  void theTypeItselfRejectsUnknownOrNonCanonicalCurrencies() {
    for (String bad : new String[] {"usd", "XXZ", "US", "USDD", "", " USD"}) {
      assertThatThrownBy(() -> new Money(1, bad)).as(bad).isInstanceOf(ContractViolation.class);
    }
    assertThatThrownBy(() -> new Money(1, null)).isInstanceOf(ContractViolation.class);
  }
}
