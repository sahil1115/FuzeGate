package dev.fuzegate.supervisor;

import dev.fuzegate.testing.AbstractServiceConfigurationTest;
import dev.fuzegate.testing.DbRole;

class SupervisorConfigurationTest extends AbstractServiceConfigurationTest {

  @Override
  protected Class<?> applicationClass() {
    return SupervisorApplication.class;
  }

  @Override
  protected DbRole databaseRole() {
    return DbRole.SUPERVISOR;
  }
}
