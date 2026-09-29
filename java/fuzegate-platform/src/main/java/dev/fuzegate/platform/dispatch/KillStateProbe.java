package dev.fuzegate.platform.dispatch;

import java.util.Objects;
import javax.sql.DataSource;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * KILL_STATE readiness (Phase 11, ADR-0016): READY while this service can read the kill switches
 * and the supervisor's kill leases, UNAVAILABLE otherwise. Readiness is only a precondition: every
 * dispatch still requires the tenant to be LIVE at the bound generation under a current lease
 * (checked at the fence and again immediately before the send).
 */
public final class KillStateProbe implements SecurityDependencyProbe {

  private final JdbcTemplate jdbc;

  public KillStateProbe(DataSource dataSource) {
    this.jdbc = new JdbcTemplate(Objects.requireNonNull(dataSource, "dataSource"));
  }

  @Override
  public SecurityDependency dependency() {
    return SecurityDependency.KILL_STATE;
  }

  @Override
  public DependencyState currentState() {
    try {
      jdbc.queryForList(
          "select k.tenant_id from fuzegate.kill_switches k"
              + " left join fuzegate.kill_leases l on l.tenant_id = k.tenant_id limit 1");
      return DependencyState.READY;
    } catch (RuntimeException e) {
      return DependencyState.UNAVAILABLE;
    }
  }
}
