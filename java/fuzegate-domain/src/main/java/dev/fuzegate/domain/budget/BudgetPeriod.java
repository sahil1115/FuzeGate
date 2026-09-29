package dev.fuzegate.domain.budget;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;

/**
 * Accounting window of a company limit. Task, root-lineage, run and concurrency limits are always
 * CUMULATIVE: nothing about a task ever renews. DAY windows are UTC calendar days, judged by the
 * database clock at reservation time; a reservation stays charged to the day it was made in.
 */
public enum BudgetPeriod {
  CUMULATIVE,
  DAY;

  private static final DateTimeFormatter DAY_KEY =
      DateTimeFormatter.ofPattern("'D'yyyyMMdd").withZone(ZoneOffset.UTC);

  /** Account period key at {@code now}: {@code ALL}, or {@code D} + the UTC date. */
  public String accountPeriod(Instant now) {
    return this == CUMULATIVE ? "ALL" : DAY_KEY.format(now);
  }
}
