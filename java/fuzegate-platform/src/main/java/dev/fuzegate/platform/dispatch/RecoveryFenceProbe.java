package dev.fuzegate.platform.dispatch;

import java.util.List;
import java.util.Map;
import java.util.Objects;
import javax.sql.DataSource;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * RECOVERY_FENCE readiness (Phase 17, ADR-0023): READY only while the database reports no recovery
 * fence up. A restore that has not been reconciled, an unreadable fence or a schema without it all
 * close dispatch. Readiness is only a precondition: the database refuses intents, grant claims,
 * reservations and dispatch itself while the fence is up, whoever asks.
 */
public final class RecoveryFenceProbe implements SecurityDependencyProbe {

  private final JdbcTemplate jdbc;

  public RecoveryFenceProbe(DataSource dataSource) {
    this.jdbc = new JdbcTemplate(Objects.requireNonNull(dataSource, "dataSource"));
    this.jdbc.setQueryTimeout(2);
  }

  @Override
  public SecurityDependency dependency() {
    return SecurityDependency.RECOVERY_FENCE;
  }

  @Override
  public DependencyState currentState() {
    try {
      List<Map<String, Object>> rows =
          jdbc.queryForList("select state from fuzegate.recovery_status()");
      return rows.size() == 1 && "OPEN".equals(rows.get(0).get("state"))
          ? DependencyState.READY
          : DependencyState.UNAVAILABLE;
    } catch (RuntimeException e) {
      return DependencyState.UNAVAILABLE;
    }
  }
}
