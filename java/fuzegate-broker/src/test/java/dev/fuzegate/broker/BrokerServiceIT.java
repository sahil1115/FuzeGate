package dev.fuzegate.broker;

import dev.fuzegate.testing.AbstractServiceSmokeIT;
import dev.fuzegate.testing.DbRole;
import java.util.Set;

class BrokerServiceIT extends AbstractServiceSmokeIT {

  @Override
  protected Class<?> applicationClass() {
    return BrokerApplication.class;
  }

  @Override
  protected DbRole databaseRole() {
    return DbRole.BROKER;
  }

  @Override
  protected Set<String> expectedRoutes() {
    return Set.of(
        "/error",
        "/v1/actions",
        "/v1/actions/{actionId}",
        "/v1/access-records/{recordId}",
        "/v1/tasks");
  }
}
