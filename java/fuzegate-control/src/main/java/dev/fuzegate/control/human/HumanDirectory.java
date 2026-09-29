package dev.fuzegate.control.human;

import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.control.store.Sql;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.Map;
import java.util.Optional;

/**
 * Trusted mapping from a verified IdP identity to a tenant principal, and control-plane roles. The
 * tenant is never taken from a token claim or a request: it is what the administrator mapped this
 * issuer and subject to (cross-tenant approval is impossible by construction, AT-APPR-04).
 */
public final class HumanDirectory {

  /** Control-plane roles (tenant-scoped). */
  public enum Role {
    /** May approve or deny exact actions of one operation. */
    ACTION_APPROVER,
    /** May review task activation and resumption. */
    TASK_ACTIVATOR,
    /** May review task contract changes. */
    TASK_CHANGE_REVIEWER
  }

  /**
   * An authenticated human in one tenant.
   *
   * @param tenant mapped tenant
   * @param principal mapped principal
   * @param auth the verified token
   */
  public record HumanPrincipal(TenantId tenant, PrincipalId principal, VerifiedHuman auth) {}

  private HumanDirectory() {}

  public static HumanPrincipal resolve(Connection c, VerifiedHuman human) throws SQLException {
    Optional<Map<String, Object>> row =
        Sql.row(
            c,
            "select h.tenant_id, h.principal_id from fuzegate.human_identities h"
                + " join fuzegate.principals p on p.tenant_id = h.tenant_id"
                + " and p.principal_id = h.principal_id"
                + " where h.issuer = ? and h.subject = ? and h.status = 'ACTIVE'"
                + " and p.status = 'ACTIVE'",
            human.issuer(),
            human.subject());
    if (row.isEmpty()) {
      throw HumanRejection.UNMAPPED_IDENTITY.exception();
    }
    return new HumanPrincipal(
        new TenantId((String) row.get().get("tenant_id")),
        new PrincipalId((String) row.get().get("principal_id")),
        human);
  }

  public static boolean holds(
      Connection c, TenantId tenant, PrincipalId principal, Role role, Optional<Operation> op)
      throws SQLException {
    return Sql.bool(
        c,
        "select fuzegate.holds_control_role(?, ?, ?, ?) as held",
        tenant.value(),
        principal.value(),
        role.name(),
        op.map(Operation::wire).orElse("-"));
  }

  /** Whether the principal is ACTIVE and holds operation authority for every given operation. */
  public static boolean mayPerform(
      Connection c, TenantId tenant, PrincipalId principal, Iterable<Operation> operations)
      throws SQLException {
    if (Sql.count(
            c,
            "select count(*) from fuzegate.principals where tenant_id = ? and principal_id = ?"
                + " and status = 'ACTIVE'",
            tenant.value(),
            principal.value())
        == 0) {
      return false;
    }
    for (Operation op : operations) {
      if (Sql.count(
              c,
              "select count(*) from fuzegate.principal_operation_grants where tenant_id = ?"
                  + " and principal_id = ? and operation = ?",
              tenant.value(),
              principal.value(),
              op.wire())
          == 0) {
        return false;
      }
    }
    return true;
  }
}
