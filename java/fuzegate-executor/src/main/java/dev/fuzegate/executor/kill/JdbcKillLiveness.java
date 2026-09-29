package dev.fuzegate.executor.kill;

import dev.fuzegate.contracts.model.TenantId;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Objects;
import javax.sql.DataSource;

/**
 * Reads the tenant kill switch ({@code fuzegate.kill_switches}, V10) and the supervisor's kill
 * lease on it (V13). A missing row or any database failure is {@link KillLiveness.Unavailable}, and
 * a LIVE state without a current lease at its generation is {@link KillLiveness.Unleased}: the
 * executor denies rather than assume "not killed". A supervisor that stops renewing (it latched a
 * kill it could not write, or lost its path) therefore stops every dispatch once the lease runs
 * out.
 */
public final class JdbcKillLiveness implements KillLiveness {

  private final DataSource dataSource;

  public JdbcKillLiveness(DataSource dataSource) {
    this.dataSource = Objects.requireNonNull(dataSource, "dataSource");
  }

  @Override
  public KillState current(TenantId tenant) {
    try (Connection c = dataSource.getConnection();
        PreparedStatement select =
            c.prepareStatement(
                "select k.generation, k.state, k.reason_code,"
                    + " fuzegate.kill_lease_current(k.tenant_id, k.generation) as leased"
                    + " from fuzegate.kill_switches k where k.tenant_id = ?")) {
      select.setString(1, tenant.value());
      try (ResultSet rows = select.executeQuery()) {
        if (!rows.next()) {
          return new Unavailable("KILL_STATE_MISSING");
        }
        long generation = rows.getLong("generation");
        if (!"LIVE".equals(rows.getString("state"))) {
          return new Halted(generation, rows.getString("reason_code"));
        }
        return rows.getBoolean("leased") ? new Live(generation) : new Unleased(generation);
      }
    } catch (SQLException | RuntimeException e) {
      return new Unavailable("KILL_STATE_UNREADABLE");
    }
  }
}
