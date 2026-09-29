package dev.fuzegate.platform.metrics;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.DoubleSupplier;

/**
 * In-process operational metrics with a closed catalogue (Phase 17, ADR-0023). Every metric name
 * and every label value is fixed in {@link Metric}: a value outside a metric's allowed set is
 * recorded as {@code OTHER} and counted in {@link Metric#LABEL_REJECTED}, never stored. So no raw
 * prompt, objective, argument, credential, token, tenant/task/run/principal identifier, key or
 * other attacker-controlled or high-cardinality value can reach a metric, whatever a caller passes.
 * Metrics are served only on the operator plane, never on the agent-facing port.
 */
public final class SafeMetrics {

  /** Metric kinds. */
  public enum Kind {
    COUNTER,
    GAUGE,
    TIMER
  }

  private static final Set<String> NONE = Set.of("");

  /** The closed catalogue. Label sets are {@code Set.of} values, which are unmodifiable. */
  @SuppressWarnings("ImmutableEnumChecker")
  public enum Metric {
    AGENT_ADMISSION_REJECTED(
        "fuzegate_agent_admission_rejected_total",
        Kind.COUNTER,
        Set.of("RATE_LIMITED", "OVERLOADED")),
    AGENT_REQUESTS(
        "fuzegate_agent_requests_total",
        Kind.COUNTER,
        Set.of("2XX", "400", "401", "403", "404", "409", "429", "503", "5XX", "OTHER_4XX")),
    AGENT_DENIALS(
        "fuzegate_agent_denials_total",
        Kind.COUNTER,
        Set.of(
            "TASK_SCOPE_VIOLATION",
            "TASK_ENVIRONMENT_MISMATCH",
            "TASK_STATE_CHANGED",
            "TASK_NOT_ACTIVE",
            "TASK_UNAVAILABLE",
            "TASK_LIMIT_EXCEEDED",
            "ACTION_DENIED",
            "ACTION_NOT_ENABLED",
            "IDEMPOTENCY_CONFLICT",
            "RELEASE_DENIED",
            "OTHER")),
    AGENT_IN_FLIGHT("fuzegate_agent_in_flight", Kind.GAUGE, NONE),
    DEPENDENCY_CALLS(
        "fuzegate_dependency_calls_total",
        Kind.COUNTER,
        Set.of("READ_ATTEMPT", "READ_RETRY", "EFFECT_ATTEMPT", "CIRCUIT_REFUSED", "UNAVAILABLE")),
    CIRCUIT_OPEN("fuzegate_circuit_open", Kind.GAUGE, Set.of("EXECUTOR", "CONTROL")),
    INTENT_COMMIT_SECONDS("fuzegate_intent_commit_seconds", Kind.TIMER, NONE),
    POLICY_BUNDLE_READY("fuzegate_policy_bundle_ready", Kind.GAUGE, NONE),
    RECOVERY_HOLD_LOOKUPS(
        "fuzegate_recovery_hold_lookups_total",
        Kind.COUNTER,
        Set.of("EFFECT_CONFIRMED", "NO_EFFECT", "NOT_CONCLUSIVE", "UNAVAILABLE", "MISMATCH")),
    LABEL_REJECTED("fuzegate_metric_label_rejected_total", Kind.COUNTER, NONE);

    private final String metricName;
    private final Kind kind;
    private final Set<String> labels;

    Metric(String metricName, Kind kind, Set<String> labels) {
      this.metricName = metricName;
      this.kind = kind;
      this.labels = labels;
    }

    public String metricName() {
      return metricName;
    }

    public Kind kind() {
      return kind;
    }

    public Set<String> labels() {
      return labels;
    }
  }

  /** One exported value. */
  public record Sample(String name, String label, double value) {}

  private record Key(Metric metric, String label) {}

  private final Map<Key, LongAdder> counters = new ConcurrentHashMap<>();
  private final Map<Key, DoubleSupplier> gauges = new ConcurrentHashMap<>();
  private final Map<Key, long[]> timers = new ConcurrentHashMap<>();

  /** The allowed label, or {@code OTHER}/empty; a rejected value is counted, never kept. */
  String label(Metric metric, String requested) {
    if (requested != null && metric.labels().contains(requested)) {
      return requested;
    }
    if (metric != Metric.LABEL_REJECTED) {
      counters
          .computeIfAbsent(new Key(Metric.LABEL_REJECTED, ""), k -> new LongAdder())
          .increment();
    }
    return metric.labels().contains("OTHER") ? "OTHER" : metric.labels().iterator().next();
  }

  public void increment(Metric metric) {
    increment(metric, "");
  }

  public void increment(Metric metric, String label) {
    requireKind(metric, Kind.COUNTER);
    counters
        .computeIfAbsent(new Key(metric, label(metric, label)), k -> new LongAdder())
        .increment();
  }

  public void gauge(Metric metric, String label, DoubleSupplier value) {
    requireKind(metric, Kind.GAUGE);
    gauges.put(new Key(metric, label(metric, label)), value);
  }

  public void observe(Metric metric, Duration duration) {
    requireKind(metric, Kind.TIMER);
    long[] t = timers.computeIfAbsent(new Key(metric, ""), k -> new long[3]);
    synchronized (t) {
      t[0]++;
      t[1] += duration.toNanos();
      t[2] = Math.max(t[2], duration.toNanos());
    }
  }

  /** Every current value, sorted by name and label. Timers export count, sum and max seconds. */
  public List<Sample> snapshot() {
    List<Sample> out = new ArrayList<>();
    counters.forEach((k, v) -> out.add(new Sample(k.metric().metricName(), k.label(), v.sum())));
    gauges.forEach(
        (k, v) -> {
          double value;
          try {
            value = v.getAsDouble();
          } catch (RuntimeException e) {
            value = Double.NaN;
          }
          out.add(new Sample(k.metric().metricName(), k.label(), value));
        });
    timers.forEach(
        (k, t) -> {
          synchronized (t) {
            out.add(new Sample(k.metric().metricName() + "_count", "", t[0]));
            out.add(new Sample(k.metric().metricName() + "_sum", "", t[1] / 1e9));
            out.add(new Sample(k.metric().metricName() + "_max", "", t[2] / 1e9));
          }
        });
    out.sort(Comparator.comparing(Sample::name).thenComparing(Sample::label));
    return out;
  }

  private static void requireKind(Metric metric, Kind kind) {
    if (metric.kind() != kind) {
      throw new IllegalArgumentException(metric + " is a " + metric.kind());
    }
  }
}
