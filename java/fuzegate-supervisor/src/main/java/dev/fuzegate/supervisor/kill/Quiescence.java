package dev.fuzegate.supervisor.kill;

import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * Quiescence and blast-radius classification (Phase 11, ADR-0016). It classifies every action of a
 * contained scope from durable facts and the provider's own answers, relative to the cut (the
 * kill's or task stop's commit time), and never infers success from a stop call returning 200:
 *
 * <ul>
 *   <li>{@code PREVENTED_QUEUED}: never fenced, so never sent (queued work the stop prevented).
 *   <li>In flight at the cut (fenced at or before it): {@code STOPPED_BEFORE_SEND} (the executor's
 *       last check stopped it), {@code IN_FLIGHT} (no outcome yet), {@code IN_FLIGHT_COMPLETED}
 *       (the effect happened and cannot be undone), {@code IN_FLIGHT_NO_EFFECT}, {@code
 *       CANCELLATION_REQUESTED} (the provider accepted a cancellation it has not confirmed), {@code
 *       CANCELLATION_CONFIRMED} (the provider's lookup shows no effect), {@code UNCANCELLABLE} (a
 *       pending job the provider will not cancel), {@code UNKNOWN}.
 *   <li>{@code DISPATCHED_AFTER_CUT}: fenced after the cut, which the ordering forbids; reported,
 *       never hidden.
 * </ul>
 */
public final class Quiescence {

  /** Durable facts about one action (see {@code fuzegate.containment_facts}). */
  public record Fact(
      String actionId,
      String taskId,
      String runId,
      String operation,
      String executorId,
      String stateNow,
      String stateAtCut,
      Instant fencedAt,
      String outcome,
      String outcomeSource,
      Instant recordedAt,
      String jobStatus,
      Boolean jobCancellable,
      String reservationState,
      Boolean grantRevoked,
      String outboxStatus) {}

  /** What the executor reported for a cancellation by job id. */
  public record JobCancellation(String cancellation, String providerStatus) {}

  /** Classification of one action. */
  public enum Work {
    PREVENTED_QUEUED,
    STOPPED_BEFORE_SEND,
    IN_FLIGHT,
    IN_FLIGHT_COMPLETED,
    IN_FLIGHT_NO_EFFECT,
    CANCELLATION_REQUESTED,
    CANCELLATION_CONFIRMED,
    UNCANCELLABLE,
    UNKNOWN,
    DISPATCHED_AFTER_CUT
  }

  /** The workload runtime as the actuator observed it. */
  public enum RuntimeState {
    CONFIRMED_STOPPED,
    STILL_RUNNING,
    UNREACHABLE,
    NOT_CONFIGURED
  }

  /** The workload's egress as the actuator read it back. */
  public enum Egress {
    CUT_CONFIRMED,
    NOT_CUT,
    UNREACHABLE,
    NOT_CONFIGURED
  }

  /** Overall verdict. */
  public enum Verdict {
    /** Runtime stopped, nothing in flight, nothing dispatchable, no residual effect. */
    QUIESCENT,
    /** As above, with UNKNOWN or uncancellable effects that stay held and reported. */
    QUIESCENT_WITH_RESIDUAL_EFFECTS,
    /** Something is still running or still in flight. */
    NOT_QUIESCENT,
    /** A dependency could not be asked: nothing is claimed for it. */
    PARTIAL,
    /** No runtime actuator is configured, so the workload's stop cannot be confirmed. */
    UNVERIFIED
  }

  private static final Set<String> PENDING_JOB = Set.of("PENDING", "OVERDUE");

  private Quiescence() {}

  /** Classifies one action against the cut. */
  public static Work classify(Fact f, Instant cut, Optional<JobCancellation> cancellation) {
    if (f.fencedAt() == null) {
      return Work.PREVENTED_QUEUED;
    }
    if (f.fencedAt().isAfter(cut)) {
      return Work.DISPATCHED_AFTER_CUT;
    }
    if ("EXECUTOR_PRE_SEND_CHECK".equals(f.outcomeSource())
        && "FAILED_NO_EFFECT".equals(f.outcome())) {
      return Work.STOPPED_BEFORE_SEND;
    }
    if (f.jobStatus() != null) {
      return job(f, cancellation);
    }
    if (f.outcome() == null) {
      return Work.IN_FLIGHT;
    }
    return settled(f);
  }

  private static Work job(Fact f, Optional<JobCancellation> cancellation) {
    if (cancellation.isPresent()) {
      JobCancellation c = cancellation.get();
      switch (c.cancellation()) {
        case "CANCELLED" -> {
          return "NO_EFFECT".equals(c.providerStatus())
              ? Work.CANCELLATION_CONFIRMED
              : Work.CANCELLATION_REQUESTED;
        }
        case "NOT_CANCELLABLE" -> {
          return "COMPLETED".equals(c.providerStatus())
              ? Work.IN_FLIGHT_COMPLETED
              : Work.UNCANCELLABLE;
        }
        case "ALREADY_SETTLED" -> {
          return switch (c.providerStatus()) {
            case "COMPLETED" -> Work.IN_FLIGHT_COMPLETED;
            case "NO_EFFECT" -> Work.IN_FLIGHT_NO_EFFECT;
            default -> Work.UNKNOWN;
          };
        }
        default -> {
          // Unreachable or no job found: nothing is known beyond the durable record.
        }
      }
    }
    if (PENDING_JOB.contains(f.jobStatus())) {
      return Boolean.FALSE.equals(f.jobCancellable()) ? Work.UNCANCELLABLE : Work.UNKNOWN;
    }
    return "SUCCEEDED".equals(f.jobStatus()) ? Work.IN_FLIGHT_COMPLETED : Work.IN_FLIGHT_NO_EFFECT;
  }

  private static Work settled(Fact f) {
    if ("HELD_UNKNOWN".equals(f.reservationState()) || "UNKNOWN".equals(f.stateNow())) {
      return Work.UNKNOWN;
    }
    if ("SETTLED".equals(f.reservationState()) || "SUCCEEDED".equals(f.stateNow())) {
      return Work.IN_FLIGHT_COMPLETED;
    }
    if ("RELEASED".equals(f.reservationState()) || "FAILED_NO_EFFECT".equals(f.stateNow())) {
      return Work.IN_FLIGHT_NO_EFFECT;
    }
    return switch (f.outcome()) {
      case "SUCCEEDED" -> Work.IN_FLIGHT_COMPLETED;
      case "FAILED_NO_EFFECT" -> Work.IN_FLIGHT_NO_EFFECT;
      default -> Work.UNKNOWN;
    };
  }

  /** A classified scope. */
  public record Report(
      List<Fact> facts,
      List<Work> work,
      RuntimeState runtime,
      Egress egress,
      Set<String> unreachable) {

    public Map<Work, Integer> counts() {
      Map<Work, Integer> counts = new EnumMap<>(Work.class);
      for (Work w : Work.values()) {
        counts.put(w, 0);
      }
      work.forEach(w -> counts.merge(w, 1, Integer::sum));
      return counts;
    }

    public Verdict verdict() {
      Map<Work, Integer> c = counts();
      if (!unreachable.isEmpty() || runtime == RuntimeState.UNREACHABLE) {
        return Verdict.PARTIAL;
      }
      if (runtime == RuntimeState.NOT_CONFIGURED) {
        return Verdict.UNVERIFIED;
      }
      if (runtime != RuntimeState.CONFIRMED_STOPPED
          || c.get(Work.IN_FLIGHT) > 0
          || c.get(Work.CANCELLATION_REQUESTED) > 0
          || c.get(Work.DISPATCHED_AFTER_CUT) > 0) {
        return Verdict.NOT_QUIESCENT;
      }
      return c.get(Work.UNKNOWN) + c.get(Work.UNCANCELLABLE) > 0
          ? Verdict.QUIESCENT_WITH_RESIDUAL_EFFECTS
          : Verdict.QUIESCENT;
    }

    /** The report as JSON: counts by category, per-action entries and residual effects. */
    public JsonObject toJson() {
      Map<Work, Integer> c = counts();
      int inFlight =
          c.get(Work.STOPPED_BEFORE_SEND)
              + c.get(Work.IN_FLIGHT)
              + c.get(Work.IN_FLIGHT_COMPLETED)
              + c.get(Work.IN_FLIGHT_NO_EFFECT)
              + c.get(Work.CANCELLATION_REQUESTED)
              + c.get(Work.CANCELLATION_CONFIRMED)
              + c.get(Work.UNCANCELLABLE)
              + c.get(Work.UNKNOWN);
      JsonObject.Builder counts =
          JsonObject.builder()
              .put("queued_prevented", c.get(Work.PREVENTED_QUEUED))
              .put("in_flight_at_cut", inFlight)
              .put("stopped_before_send", c.get(Work.STOPPED_BEFORE_SEND))
              .put("in_flight_outcome_pending", c.get(Work.IN_FLIGHT))
              .put("in_flight_completed_uncancellable", c.get(Work.IN_FLIGHT_COMPLETED))
              .put("in_flight_no_effect", c.get(Work.IN_FLIGHT_NO_EFFECT))
              .put("cancellation_requested", c.get(Work.CANCELLATION_REQUESTED))
              .put("cancellation_confirmed", c.get(Work.CANCELLATION_CONFIRMED))
              .put("uncancellable", c.get(Work.UNCANCELLABLE))
              .put("unknown", c.get(Work.UNKNOWN))
              .put("dispatched_after_cut", c.get(Work.DISPATCHED_AFTER_CUT));
      List<JsonValue> actions = new ArrayList<>();
      List<JsonValue> residual = new ArrayList<>();
      TreeSet<String> executors = new TreeSet<>();
      TreeSet<String> operations = new TreeSet<>();
      int revoked = 0;
      for (int i = 0; i < facts.size(); i++) {
        Fact f = facts.get(i);
        Work w = work.get(i);
        JsonObject.Builder a =
            JsonObject.builder()
                .put("action_id", f.actionId())
                .put("classification", w.name())
                .put("state_at_cut", f.stateAtCut())
                .put("state_now", f.stateNow())
                .put("operation", f.operation());
        put(a, "task_id", f.taskId());
        put(a, "run_id", f.runId());
        put(a, "executor_id", f.executorId());
        put(a, "fenced_at", f.fencedAt() == null ? null : f.fencedAt().toString());
        put(a, "outcome", f.outcome());
        put(a, "job_status", f.jobStatus());
        put(a, "hold", f.reservationState());
        actions.add(a.build());
        if (w == Work.UNKNOWN
            || w == Work.UNCANCELLABLE
            || w == Work.CANCELLATION_REQUESTED
            || w == Work.IN_FLIGHT) {
          residual.add(new JsonString(f.actionId()));
        }
        if (f.executorId() != null) {
          executors.add(f.executorId());
        }
        operations.add(f.operation());
        if (Boolean.TRUE.equals(f.grantRevoked())) {
          revoked++;
        }
      }
      return JsonObject.builder()
          .put("verdict", verdict().name())
          .put("runtime", runtime.name())
          .put("egress", egress.name())
          .put("work", counts.build())
          .put("actions", new JsonArray(actions))
          .put("unresolved_effects", new JsonArray(residual))
          .put(
              "destinations",
              new JsonArray(
                  operations.stream()
                      .map(o -> (JsonValue) new JsonString(destinationOf(o)))
                      .distinct()
                      .toList()))
          .put(
              "data_classes",
              new JsonArray(
                  operations.stream()
                      .flatMap(o -> dataClassesOf(o).stream())
                      .distinct()
                      .sorted()
                      .map(d -> (JsonValue) new JsonString(d))
                      .toList()))
          .put(
              "executors",
              new JsonArray(executors.stream().map(e -> (JsonValue) new JsonString(e)).toList()))
          .put("grants_revoked_in_scope", revoked)
          .put(
              "unreachable",
              new JsonArray(
                  new TreeSet<>(unreachable)
                      .stream().map(u -> (JsonValue) new JsonString(u)).toList()))
          .build();
    }
  }

  /** The registered destination class an operation reaches (the pilot's fixed registry). */
  static String destinationOf(String operation) {
    return switch (operation) {
      case "refund.create" -> "dest-synthetic-payments";
      case "support.read" -> "dest-support-desk";
      case "customer.reply" -> "dest-synthetic-customer-channel";
      default -> "unregistered";
    };
  }

  /** The data classes an operation's effect touches (the pilot's action schemas). */
  static List<String> dataClassesOf(String operation) {
    return switch (operation) {
      case "refund.create" -> List.of("CUSTOMER_PII", "PAYMENT");
      case "support.read" -> List.of("CUSTOMER_PII", "SUPPORT_CONTENT");
      case "customer.reply" -> List.of("CUSTOMER_PII", "SUPPORT_CONTENT", "UNTRUSTED_CONTENT");
      default -> List.of("UNCLASSIFIED");
    };
  }

  private static void put(JsonObject.Builder b, String name, String value) {
    if (value != null) {
      b.put(name, value);
    }
  }
}
