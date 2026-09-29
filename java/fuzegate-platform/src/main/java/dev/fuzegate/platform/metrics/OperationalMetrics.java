package dev.fuzegate.platform.metrics;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.sql.DataSource;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * Durable operational metrics (Phase 17, ADR-0023), read from {@code
 * fuzegate.operational_metrics()}, which returns aggregates only. The reader checks every row
 * against its own closed catalogue as well: an unknown metric or label is dropped and counted,
 * never passed through. Any failure reads as an empty set with {@code
 * fuzegate_operational_metrics_available} 0, never as healthy zeros.
 */
public final class OperationalMetrics {

  private static final Set<String> NONE = Set.of("");
  private static final Set<String> REASONS =
      Set.of(
          "TASK_SCOPE_VIOLATION",
          "TASK_ENVIRONMENT_MISMATCH",
          "TASK_STALE",
          "TASK_STATE_CHANGED",
          "TASK_NOT_ACTIVE",
          "TASK_UNAVAILABLE",
          "TASK_LIMIT_EXCEEDED",
          "COMPANY_LIMIT_EXCEEDED",
          "RATE_LIMITED",
          "RESTORE_FENCED",
          "KILLED",
          "GRANT_REFUSED",
          "APPROVAL_REFUSED",
          "POLICY_DENIED",
          "OTHER");

  /** Metric (without prefix) to its allowed labels. */
  static final Map<String, Set<String>> CATALOGUE =
      Map.ofEntries(
          Map.entry("unknown_outcomes", NONE),
          Map.entry("reconciliation_oldest_age_seconds", NONE),
          Map.entry("reservation_leaks", NONE),
          Map.entry("recovery_pinned_reservations", NONE),
          Map.entry("intent_commit_latency_p95_seconds", NONE),
          Map.entry("policy_activation_age_seconds", NONE),
          Map.entry("approval_requests", Set.of("5m", "1h")),
          Map.entry("denials_24h", REASONS),
          Map.entry("access_denials_24h", REASONS),
          Map.entry(
              "tasks", Set.of("DRAFT", "ACTIVE", "PAUSED", "COMPLETED", "EXPIRED", "REVOKED")),
          Map.entry("task_changes_rejected_24h", NONE),
          Map.entry("task_stop_after_effects", NONE),
          Map.entry("kill_switches", Set.of("LIVE", "HALTED")),
          Map.entry("kill_propagation_seconds_max_24h", NONE),
          Map.entry("kills_without_quiescence_report", NONE),
          Map.entry("evidence_unexported_records", NONE),
          Map.entry("evidence_checkpoint_age_seconds", NONE),
          Map.entry("recovery_fence", Set.of("OPEN", "FENCED")),
          Map.entry("recovery_open_holds", NONE));

  /** Properties with no measurement in the pilot (reported as such, never as zero). */
  public static final List<String> NOT_MEASURED =
      List.of("semantic_detector_false_positives (no semantic detector is selected in the pilot)");

  private final JdbcTemplate jdbc;

  public OperationalMetrics(DataSource dataSource) {
    this.jdbc = new JdbcTemplate(dataSource);
    this.jdbc.setQueryTimeout(5);
  }

  /** The current durable values, prefixed {@code fuzegate_}. */
  public List<SafeMetrics.Sample> read() {
    List<SafeMetrics.Sample> out = new ArrayList<>();
    int dropped = 0;
    try {
      for (Map<String, Object> row :
          jdbc.queryForList("select metric, label, value from fuzegate.operational_metrics()")) {
        String metric = (String) row.get("metric");
        String label = (String) row.get("label");
        Set<String> allowed = CATALOGUE.get(metric);
        if (allowed == null || label == null || !allowed.contains(label)) {
          dropped++;
          continue;
        }
        out.add(
            new SafeMetrics.Sample(
                "fuzegate_" + metric, label, ((Number) row.get("value")).doubleValue()));
      }
      out.add(new SafeMetrics.Sample("fuzegate_operational_metrics_available", "", 1));
    } catch (RuntimeException e) {
      out.clear();
      out.add(new SafeMetrics.Sample("fuzegate_operational_metrics_available", "", 0));
    }
    out.add(new SafeMetrics.Sample("fuzegate_operational_metrics_dropped", "", dropped));
    return out;
  }
}
