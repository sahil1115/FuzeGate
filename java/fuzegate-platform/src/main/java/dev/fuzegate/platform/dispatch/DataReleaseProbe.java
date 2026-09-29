package dev.fuzegate.platform.dispatch;

import java.util.Objects;
import javax.sql.DataSource;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * DATA_RELEASE readiness (Phase 12): READY while this service can read the release state it
 * enforces (run labels, tenant canaries, release tripwires and egress limits), UNAVAILABLE
 * otherwise. Readiness is only a precondition: every release still runs the full release checks on
 * its own content and state, and a tenant without egress limits releases nothing.
 */
public final class DataReleaseProbe implements SecurityDependencyProbe {

  private final JdbcTemplate jdbc;

  public DataReleaseProbe(DataSource dataSource) {
    this.jdbc = new JdbcTemplate(Objects.requireNonNull(dataSource, "dataSource"));
  }

  @Override
  public SecurityDependency dependency() {
    return SecurityDependency.DATA_RELEASE;
  }

  @Override
  public DependencyState currentState() {
    try {
      jdbc.queryForList("select run_id from fuzegate.run_labels limit 1");
      jdbc.queryForList("select canary_id from fuzegate.release_canaries limit 1");
      jdbc.queryForList("select tripwire_id from fuzegate.release_tripwires limit 1");
      jdbc.queryForList("select tenant_id from fuzegate.egress_limits limit 1");
      return DependencyState.READY;
    } catch (RuntimeException e) {
      return DependencyState.UNAVAILABLE;
    }
  }
}
