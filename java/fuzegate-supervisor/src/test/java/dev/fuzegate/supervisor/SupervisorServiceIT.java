package dev.fuzegate.supervisor;

import dev.fuzegate.testing.AbstractServiceSmokeIT;
import dev.fuzegate.testing.DbRole;

class SupervisorServiceIT extends AbstractServiceSmokeIT {

  @Override
  protected Class<?> applicationClass() {
    return SupervisorApplication.class;
  }

  @Override
  protected DbRole databaseRole() {
    return DbRole.SUPERVISOR;
  }
}
