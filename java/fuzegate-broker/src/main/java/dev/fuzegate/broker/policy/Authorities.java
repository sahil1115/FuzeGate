package dev.fuzegate.broker.policy;

import dev.fuzegate.broker.identity.AuthenticatedRun;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.policy.decision.Authority;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * Reads principal and workload operation authority from the trusted registry (migration V4). A
 * missing principal row, a suspended principal or a missing grant means no authority. Delegation
 * does not exist in the pilot, so the chain is always empty for an authenticated run.
 */
public final class Authorities {

  private final JdbcTemplate jdbc;

  public Authorities(JdbcTemplate jdbc) {
    this.jdbc = jdbc;
  }

  public Authority load(AuthenticatedRun run) {
    List<String> status =
        jdbc.queryForList(
            "select status from fuzegate.principals where tenant_id = ? and principal_id = ?",
            String.class,
            run.tenant().value(),
            run.principal().value());
    boolean active = status.size() == 1 && "ACTIVE".equals(status.get(0));
    Set<Operation> principal =
        operations(
            jdbc.queryForList(
                "select operation from fuzegate.principal_operation_grants"
                    + " where tenant_id = ? and principal_id = ?",
                String.class,
                run.tenant().value(),
                run.principal().value()));
    Set<Operation> workload =
        operations(
            jdbc.queryForList(
                "select operation from fuzegate.workload_operation_grants"
                    + " where tenant_id = ? and workload_id = ?",
                String.class,
                run.tenant().value(),
                run.workload().value()));
    return new Authority(active, principal, workload, 0);
  }

  private static Set<Operation> operations(List<String> wires) {
    Set<Operation> operations = EnumSet.noneOf(Operation.class);
    for (Operation operation : Operation.values()) {
      if (wires.contains(operation.wire())) {
        operations.add(operation);
      }
    }
    return operations;
  }
}
