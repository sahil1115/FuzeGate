package dev.fuzegate.supervisor;

import dev.fuzegate.testing.AbstractServiceSmokeIT;
import dev.fuzegate.testing.DbRole;
import java.util.Set;

class SupervisorServiceIT extends AbstractServiceSmokeIT {

  @Override
  protected Class<?> applicationClass() {
    return SupervisorApplication.class;
  }

  @Override
  protected DbRole databaseRole() {
    return DbRole.SUPERVISOR;
  }

  /**
   * Phase 11: the independent admin API (operator tokens only; 503 without an operator issuer) and
   * nothing else: no proxy, SQL, shell or generic admin route.
   */
  @Override
  protected Set<String> expectedRoutes() {
    return Set.of(
        "/error",
        "/v1/admin/kills",
        "/v1/admin/kills/{killId}",
        "/v1/admin/kills/{killId}/verification",
        "/v1/admin/recoveries",
        "/v1/admin/tenants/{tenant}/kill-state",
        "/v1/admin/tenants/{tenant}/tasks/{task}/stop-report");
  }
}
