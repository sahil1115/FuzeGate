package dev.fuzegate.broker;

import dev.fuzegate.testing.AbstractServiceSmokeIT;
import dev.fuzegate.testing.DbRole;

class BrokerServiceIT extends AbstractServiceSmokeIT {

  @Override
  protected Class<?> applicationClass() {
    return BrokerApplication.class;
  }

  @Override
  protected DbRole databaseRole() {
    return DbRole.BROKER;
  }
}
