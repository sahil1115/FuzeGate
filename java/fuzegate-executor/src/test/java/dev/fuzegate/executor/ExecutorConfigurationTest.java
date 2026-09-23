package dev.fuzegate.executor;

import dev.fuzegate.testing.AbstractServiceConfigurationTest;
import dev.fuzegate.testing.DbRole;

class ExecutorConfigurationTest extends AbstractServiceConfigurationTest {

  @Override
  protected Class<?> applicationClass() {
    return ExecutorApplication.class;
  }

  @Override
  protected DbRole databaseRole() {
    return DbRole.EXECUTOR;
  }
}
