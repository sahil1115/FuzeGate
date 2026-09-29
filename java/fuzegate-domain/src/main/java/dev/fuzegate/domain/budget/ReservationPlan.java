package dev.fuzegate.domain.budget;

import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.DestinationId;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.ReservationDimension;
import dev.fuzegate.contracts.model.TaskId;
import java.time.Duration;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * Everything one action must reserve before it may be dispatched, derived only from trusted inputs
 * (ADR-0011): the resolved action, its current task contract, and the adapter's reviewed support
 * and cost declarations.
 *
 * @param action the trusted resolved action
 * @param rootTask root task of the lineage
 * @param lines reservation lines, sorted by {@link BudgetLine#sortKey()} (the lock order)
 * @param effectClass class of the durable effect, if the action has one
 * @param spend trusted upper bound on money moved, if any
 * @param records records the action may affect
 * @param irreversible whether the effect is irreversible (or of unknown reversibility)
 * @param recipient pseudonymous recipient digest, if the effect has a recipient
 * @param maxAttempts execution attempts allowed (task retry limit + 1)
 * @param maxTaskDuration task wall-time limit
 */
public record ReservationPlan(
    ResolvedAction action,
    TaskId rootTask,
    List<BudgetLine> lines,
    Optional<EffectClass> effectClass,
    Optional<Money> spend,
    long records,
    boolean irreversible,
    Optional<Digest> recipient,
    int maxAttempts,
    Duration maxTaskDuration) {

  public ReservationPlan {
    Checks.present(action, "action");
    Checks.present(rootTask, "root_task_id");
    lines =
        Checks.present(lines, "lines").stream()
            .sorted(Comparator.comparing(BudgetLine::sortKey))
            .toList();
    Set<String> keys = new HashSet<>();
    lines.forEach(l -> Checks.rule(keys.add(l.sortKey()), "lines", "duplicate line"));
    Checks.rule(lines.size() >= 3 && lines.size() <= 32, "lines", "3 to 32 lines");
    for (ReservationDimension required :
        List.of(
            ReservationDimension.TENANT,
            ReservationDimension.TASK,
            ReservationDimension.ROOT_LINEAGE)) {
      Checks.rule(
          lines.stream().anyMatch(l -> l.dimension() == required),
          "lines",
          "must reserve " + required.wire());
    }
    Checks.present(effectClass, "effect_class");
    Checks.present(spend, "spend");
    Checks.range(records, 0, 1_000_000, "records");
    Checks.present(recipient, "recipient");
    Checks.range(maxAttempts, 1, 6, "max_attempts");
    Checks.present(maxTaskDuration, "max_task_duration");
  }

  public Optional<DestinationId> destination() {
    return action.destination().map(d -> d.id());
  }
}
