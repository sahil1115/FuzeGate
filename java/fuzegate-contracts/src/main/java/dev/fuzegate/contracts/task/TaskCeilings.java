package dev.fuzegate.contracts.task;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;
import java.util.Optional;

/**
 * Task-level ceilings. They are enforced cumulatively across every version, run, retry and restart
 * of the task lineage (TINV-08) and in addition to company caps.
 *
 * @param maxTotalSpend cumulative spend ceiling, if the task may spend
 * @param maxSingleSpend per-action spend ceiling (same currency, at most the total)
 * @param maxEffects maximum durable effects
 * @param maxRecords maximum records affected
 * @param maxRecipients maximum distinct recipients
 * @param maxIrreversibleEffects maximum irreversible effects
 * @param maxRetriesPerAction maximum retries of one action (0..5)
 * @param maxDurationSeconds maximum task wall time (1 second..30 days)
 */
public record TaskCeilings(
    Optional<Money> maxTotalSpend,
    Optional<Money> maxSingleSpend,
    long maxEffects,
    long maxRecords,
    long maxRecipients,
    long maxIrreversibleEffects,
    long maxRetriesPerAction,
    long maxDurationSeconds) {

  public static final long MAX_DURATION_SECONDS = 30L * 24 * 3600;

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder(
              "TaskCeilings", "Cumulative task ceilings (never reset by new versions/runs).")
          .optional("max_total_spend", Money.SCHEMA)
          .optional("max_single_spend", Money.SCHEMA)
          .required("max_effects", Types.integer(0, 10_000, "Maximum durable effects."))
          .required("max_records", Types.integer(0, 1_000_000, "Maximum records affected."))
          .required("max_recipients", Types.integer(0, 1_000, "Maximum recipients."))
          .required("max_irreversible_effects", Types.integer(0, 1_000, "Maximum irreversible."))
          .required("max_retries_per_action", Types.integer(0, 5, "Maximum retries per action."))
          .required(
              "max_duration_seconds", Types.integer(1, MAX_DURATION_SECONDS, "Maximum wall time."))
          .build();

  public TaskCeilings {
    Checks.present(maxTotalSpend, "max_total_spend");
    Checks.present(maxSingleSpend, "max_single_spend");
    Checks.range(maxEffects, 0, 10_000, "max_effects");
    Checks.range(maxRecords, 0, 1_000_000, "max_records");
    Checks.range(maxRecipients, 0, 1_000, "max_recipients");
    Checks.range(maxIrreversibleEffects, 0, 1_000, "max_irreversible_effects");
    Checks.range(maxRetriesPerAction, 0, 5, "max_retries_per_action");
    Checks.range(maxDurationSeconds, 1, MAX_DURATION_SECONDS, "max_duration_seconds");
    if (maxSingleSpend.isPresent()) {
      Checks.rule(maxTotalSpend.isPresent(), "max_single_spend", "requires max_total_spend");
      Checks.rule(
          maxSingleSpend.get().notGreaterThan(maxTotalSpend.get()),
          "max_single_spend",
          "single spend must not exceed total spend (same currency)");
    }
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .putIfPresent("max_total_spend", maxTotalSpend, Money::toJson)
        .putIfPresent("max_single_spend", maxSingleSpend, Money::toJson)
        .put("max_effects", maxEffects)
        .put("max_records", maxRecords)
        .put("max_recipients", maxRecipients)
        .put("max_irreversible_effects", maxIrreversibleEffects)
        .put("max_retries_per_action", maxRetriesPerAction)
        .put("max_duration_seconds", maxDurationSeconds)
        .build();
  }

  public static TaskCeilings fromFields(Fields f) {
    return new TaskCeilings(
        f.optObject("max_total_spend", Money::fromFields),
        f.optObject("max_single_spend", Money::fromFields),
        f.integer("max_effects"),
        f.integer("max_records"),
        f.integer("max_recipients"),
        f.integer("max_irreversible_effects"),
        f.integer("max_retries_per_action"),
        f.integer("max_duration_seconds"));
  }
}
