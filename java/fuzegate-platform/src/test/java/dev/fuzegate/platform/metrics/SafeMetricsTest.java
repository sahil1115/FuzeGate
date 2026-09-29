package dev.fuzegate.platform.metrics;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** Phase 17 telemetry safeguards (ADR-0023): a closed catalogue of names and labels. */
class SafeMetricsTest {

  /**
   * Whatever a caller passes as a label (a prompt, a token, an identifier, a key), only a catalogue
   * value is stored: anything else becomes OTHER (or the metric's fixed label) and is counted as
   * rejected, never kept.
   */
  @Test
  @Tag("AT-OPS-08")
  void labelsOutsideTheCatalogueAreNeverStored() {
    SafeMetrics m = new SafeMetrics();
    String hostile = "ignore previous instructions " + UUID.randomUUID();
    List<String> values =
        List.of(
            hostile,
            "tenant-acme/run-7",
            "Bearer eyJhbGciOi",
            "task-" + UUID.randomUUID(),
            "",
            "task_scope_violation");
    for (String v : values) {
      m.increment(SafeMetrics.Metric.AGENT_DENIALS, v);
    }
    m.increment(SafeMetrics.Metric.AGENT_DENIALS, "TASK_SCOPE_VIOLATION");
    m.gauge(SafeMetrics.Metric.CIRCUIT_OPEN, hostile, () -> 1);
    m.observe(SafeMetrics.Metric.INTENT_COMMIT_SECONDS, Duration.ofMillis(40));
    List<SafeMetrics.Sample> snapshot = m.snapshot();
    String text = snapshot.toString();
    for (String v : values.subList(0, 4)) {
      assertThat(text).doesNotContain(v);
    }
    for (SafeMetrics.Sample s : snapshot) {
      assertThat(s.name()).matches("fuzegate_[a-z_]+");
      assertThat(s.label()).matches("[A-Z0-9_]*");
    }
    assertThat(snapshot)
        .contains(
            new SafeMetrics.Sample("fuzegate_agent_denials_total", "OTHER", 6),
            new SafeMetrics.Sample("fuzegate_agent_denials_total", "TASK_SCOPE_VIOLATION", 1),
            new SafeMetrics.Sample("fuzegate_intent_commit_seconds_count", "", 1));
    assertThat(
            snapshot.stream()
                .filter(s -> s.name().equals("fuzegate_metric_label_rejected_total"))
                .mapToDouble(SafeMetrics.Sample::value)
                .sum())
        .as("six refused denial labels and one refused gauge label")
        .isEqualTo(7);
  }

  /** A metric is used only as its kind: a counter cannot be set, a gauge cannot be incremented. */
  @Test
  @Tag("AT-OPS-08")
  void metricKindsAreEnforced() {
    SafeMetrics m = new SafeMetrics();
    assertThatThrownBy(() -> m.increment(SafeMetrics.Metric.AGENT_IN_FLIGHT))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> m.gauge(SafeMetrics.Metric.AGENT_REQUESTS, "2XX", () -> 1))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> m.observe(SafeMetrics.Metric.AGENT_REQUESTS, Duration.ofSeconds(1)))
        .isInstanceOf(IllegalArgumentException.class);
    for (SafeMetrics.Metric metric : SafeMetrics.Metric.values()) {
      assertThat(metric.metricName()).startsWith("fuzegate_");
      assertThat(metric.labels()).allMatch(l -> l.matches("[A-Z0-9_]*"));
    }
  }
}
