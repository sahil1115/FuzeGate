package dev.fuzegate.platform.metrics;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.boot.actuate.endpoint.annotation.Endpoint;
import org.springframework.boot.actuate.endpoint.annotation.ReadOperation;

/**
 * The operator-plane metrics endpoint ({@code fuzegatemetrics}, Phase 17). It is registered but not
 * exposed over HTTP by default: the shared defaults expose only health, because health shares the
 * agent-facing port. A pilot deployment exposes it only on a separate management port reachable
 * from the operator network ({@code docs/releases/pilot-configuration.md}).
 */
@Endpoint(id = "fuzegatemetrics")
public final class FuzegateMetricsEndpoint {

  private final SafeMetrics metrics;
  private final OperationalMetrics operational;

  public FuzegateMetricsEndpoint(SafeMetrics metrics, OperationalMetrics operational) {
    this.metrics = metrics;
    this.operational = operational;
  }

  @ReadOperation
  public Map<String, Object> metrics() {
    List<Map<String, Object>> samples = new ArrayList<>();
    for (SafeMetrics.Sample s : metrics.snapshot()) {
      samples.add(Map.of("name", s.name(), "label", s.label(), "value", s.value()));
    }
    for (SafeMetrics.Sample s : operational.read()) {
      samples.add(Map.of("name", s.name(), "label", s.label(), "value", s.value()));
    }
    Map<String, Object> out = new LinkedHashMap<>();
    out.put("schema_version", "fuzegate.operational-metrics.v1");
    out.put("samples", samples);
    out.put("not_measured", OperationalMetrics.NOT_MEASURED);
    return out;
  }
}
