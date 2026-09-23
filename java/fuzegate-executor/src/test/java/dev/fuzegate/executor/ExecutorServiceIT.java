package dev.fuzegate.executor;

import dev.fuzegate.testing.AbstractServiceSmokeIT;
import dev.fuzegate.testing.DbRole;

class ExecutorServiceIT extends AbstractServiceSmokeIT {

  @Override
  protected Class<?> applicationClass() {
    return ExecutorApplication.class;
  }

  @Override
  protected DbRole databaseRole() {
    return DbRole.EXECUTOR;
  }
}
