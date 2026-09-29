package dev.fuzegate.broker.budget;

import static org.assertj.core.api.Assertions.assertThat;

import java.math.BigInteger;
import net.jqwik.api.Arbitraries;
import net.jqwik.api.Arbitrary;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.Provide;
import org.junit.jupiter.api.Tag;

/**
 * Checkpoint B1 (AT-BUD-05): the ledger's own capacity check is exact integer arithmetic. Over
 * random non-negative counters near the long range, an amount fits exactly when reserved + consumed
 * + amount does not exceed the limit in unbounded arithmetic; an overflow never wraps around into
 * "fits". (The database enforces the same bound independently, in {@code JdbcBudgetLedgerIT}.)
 */
@Tag("AT-BUD-05")
@Tag("INV-07")
class LedgerArithmeticPropertiesTest {

  @Provide
  Arbitrary<Long> counters() {
    return Arbitraries.oneOf(
        Arbitraries.of(0L, 1L, 9_007_199_254_740_991L, Long.MAX_VALUE, Long.MAX_VALUE - 1),
        Arbitraries.longs().between(0, 20_000),
        Arbitraries.longs().between(0, Long.MAX_VALUE),
        Arbitraries.longs().between(Long.MAX_VALUE / 2 - 10, Long.MAX_VALUE / 2 + 10));
  }

  @Property(tries = 10_000, seed = "20260925901")
  void anAmountFitsExactlyWhenTheUnboundedSumIsWithinTheLimit(
      @ForAll("counters") long reserved,
      @ForAll("counters") long consumed,
      @ForAll("counters") long amount,
      @ForAll("counters") long limit) {
    BigInteger sum =
        BigInteger.valueOf(reserved)
            .add(BigInteger.valueOf(consumed))
            .add(BigInteger.valueOf(amount));
    assertThat(JdbcBudgetLedger.fits(reserved, consumed, amount, limit))
        .isEqualTo(sum.compareTo(BigInteger.valueOf(limit)) <= 0);
  }
}
