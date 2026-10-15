package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.json.JsonBoolean;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.control.console.ConsoleReads;
import dev.fuzegate.control.human.HumanDirectory;
import dev.fuzegate.control.store.Transactions;
import dev.fuzegate.supervisor.kill.KillCoordinator;
import dev.fuzegate.testing.DbRole;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import javax.sql.DataSource;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * AT-CTS-13: the console tenant-containment summary is ONE observation. With a TEST-ONLY barrier
 * the summary's database statement has already executed (its snapshot taken) when the supervisor's
 * coordinator commits a tenant kill. That answer still reports the observed LIVE state, with an
 * observation time before the kill; the next read reports HALTED, with a later observation time.
 * This is the console's real read ({@link ConsoleReads}) over the control role's real connection.
 */
@Tag("AT-CTS")
class ConsoleTenantContainmentObservationIT {

  private ReplyHarness r;

  @AfterEach
  void close() throws Exception {
    if (r != null) {
      r.close();
    }
  }

  /** Holds the containment statement right AFTER it executed, until released. */
  static final class AfterExecution {
    final CountDownLatch executed = new CountDownLatch(1);
    final CountDownLatch release = new CountDownLatch(1);

    DataSource wrap(DataSource d) {
      return (DataSource)
          Proxy.newProxyInstance(
              DataSource.class.getClassLoader(),
              new Class<?>[] {DataSource.class},
              (proxy, m, args) -> {
                Object out = call(d, m, args);
                return out instanceof Connection c ? connection(c) : out;
              });
    }

    private Connection connection(Connection c) {
      return (Connection)
          Proxy.newProxyInstance(
              Connection.class.getClassLoader(),
              new Class<?>[] {Connection.class},
              (proxy, m, args) -> {
                Object out = call(c, m, args);
                if (m.getName().equals("prepareStatement")
                    && args != null
                    && args[0] instanceof String sql
                    && sql.contains("console_tenant_containment")) {
                  return statement((PreparedStatement) out);
                }
                return out;
              });
    }

    private PreparedStatement statement(PreparedStatement s) {
      return (PreparedStatement)
          Proxy.newProxyInstance(
              PreparedStatement.class.getClassLoader(),
              new Class<?>[] {PreparedStatement.class},
              (proxy, m, args) -> {
                Object out = call(s, m, args);
                if (m.getName().equals("executeQuery")) {
                  executed.countDown();
                  if (!release.await(60, TimeUnit.SECONDS)) {
                    throw new IllegalStateException("barrier never released");
                  }
                }
                return out;
              });
    }

    private static Object call(Object target, Method m, Object[] args) throws Throwable {
      try {
        return m.invoke(target, args);
      } catch (InvocationTargetException e) {
        throw e.getCause();
      }
    }
  }

  private static String text(JsonObject o, String name) {
    return ((JsonString) o.get(name).orElseThrow()).value();
  }

  @Test
  @Tag("AT-CTS-13")
  @Tag("AT-KILL-01")
  void aKillCommittedAfterTheObservationIsNotReflectedUntilTheNextRead() throws Exception {
    r =
        new ReplyHarness(
            "cts_observation", Map.of("fuzegate.control.console.origin", "http://127.0.0.1:4173"));
    HumanDirectory.HumanPrincipal alice =
        new HumanDirectory.HumanPrincipal(
            new TenantId(B2World.TENANT), new PrincipalId(DispatchHarness.ALICE), null);
    AfterExecution barrier = new AfterExecution();
    ConsoleReads held =
        new ConsoleReads(new Transactions(barrier.wrap(r.t.h.world.dataSource(DbRole.CONTROL))));
    CompletableFuture<JsonObject> first =
        CompletableFuture.supplyAsync(() -> held.tenantContainment(alice));
    assertThat(barrier.executed.await(60, TimeUnit.SECONDS)).as("the observation ran").isTrue();
    Map<String, Object> killed =
        r.rig.killAndVerify(
            new KillCoordinator.KillRequest(B2World.TENANT, Optional.empty(), "CTS_HALT", false));
    Instant engagedAt =
        ((KillCoordinator.Engagement) killed.get("engagement")).engagedAt().orElseThrow();
    barrier.release.countDown();
    JsonObject before = first.get(60, TimeUnit.SECONDS);
    assertThat(text(before, "kill_state"))
        .as("the observation predates the kill")
        .isEqualTo("LIVE");
    assertThat(Instant.parse(text(before, "observed_at"))).isBefore(engagedAt);

    JsonObject after =
        new ConsoleReads(new Transactions(r.t.h.world.dataSource(DbRole.CONTROL)))
            .tenantContainment(alice);
    assertThat(text(after, "kill_state")).isEqualTo("HALTED");
    assertThat(Instant.parse(text(after, "observed_at"))).isAfter(engagedAt);
    assertThat(((JsonBoolean) after.get("containment_permits_actions").orElseThrow()).value())
        .isFalse();
  }
}
