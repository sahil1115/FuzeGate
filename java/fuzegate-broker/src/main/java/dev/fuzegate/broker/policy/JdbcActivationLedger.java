package dev.fuzegate.broker.policy;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.policy.bundle.ChangeClassifier.ChangeClass;
import dev.fuzegate.policy.bundle.PolicyActivation;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * The durable activation ledger in PostgreSQL (migration V4). The database itself refuses a
 * non-increasing revision and any update or delete, and stamps staging times with its own clock.
 */
public final class JdbcActivationLedger implements PolicyActivation.Ledger {

  private final JdbcTemplate jdbc;

  public JdbcActivationLedger(JdbcTemplate jdbc) {
    this.jdbc = jdbc;
  }

  @Override
  public Optional<PolicyActivation.Activation> current(TenantId tenant, Environment environment) {
    List<Map<String, Object>> rows =
        jdbc.queryForList(
            "select revision, bundle_digest, change_class from fuzegate.policy_activations"
                + " where tenant_id = ? and environment = ? order by revision desc limit 1",
            tenant.value(),
            environment.name());
    if (rows.isEmpty()) {
      return Optional.empty();
    }
    Map<String, Object> row = rows.get(0);
    return Optional.of(
        new PolicyActivation.Activation(
            tenant,
            environment,
            ((Number) row.get("revision")).longValue(),
            new Digest((String) row.get("bundle_digest")),
            ChangeClass.valueOf((String) row.get("change_class"))));
  }

  @Override
  public Instant stage(TenantId tenant, Environment environment, long revision, Digest digest) {
    jdbc.update(
        "insert into fuzegate.policy_stagings (tenant_id, environment, revision, bundle_digest)"
            + " values (?, ?, ?, ?) on conflict do nothing",
        tenant.value(),
        environment.name(),
        revision,
        digest.value());
    Timestamp seen =
        jdbc.queryForObject(
            "select first_seen_at from fuzegate.policy_stagings where tenant_id = ? and"
                + " environment = ? and revision = ? and bundle_digest = ?",
            Timestamp.class,
            tenant.value(),
            environment.name(),
            revision,
            digest.value());
    return seen.toInstant();
  }

  @Override
  public boolean record(PolicyActivation.Activation activation) {
    try {
      jdbc.update(
          "insert into fuzegate.policy_activations (tenant_id, environment, revision,"
              + " bundle_digest, change_class) values (?, ?, ?, ?, ?)",
          activation.tenant().value(),
          activation.environment().name(),
          activation.revision(),
          activation.digest().value(),
          activation.change().name());
      return true;
    } catch (DataAccessException e) {
      // Another broker recorded this or a higher revision, or the trigger refused a rollback.
      return false;
    }
  }

  @Override
  public Instant now() {
    return jdbc.queryForObject("select now()", Timestamp.class).toInstant();
  }
}
