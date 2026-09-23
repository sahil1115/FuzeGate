package dev.fuzegate.broker;

import dev.fuzegate.testing.AbstractServiceConfigurationTest;
import dev.fuzegate.testing.DbRole;

class BrokerConfigurationTest extends AbstractServiceConfigurationTest {

  @Override
  protected Class<?> applicationClass() {
    return BrokerApplication.class;
  }

  @Override
  protected DbRole databaseRole() {
    return DbRole.BROKER;
  }
}
