package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.supervisor.kill.KillCoordinator;
import dev.fuzegate.supervisor.kill.OperatorKillIds;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * D-G3-03b in one supervisor process (AT-K3-16): the same derived kill id requested again,
 * concurrently, keeps ONE local kill: its Progress (and so its unfinished work, retry state and
 * single worker) is never replaced, its pending latch is not duplicated and its platform steps are
 * not sent again; after the kill is written, a further request leaves the latch written. This case
 * needs the new engage API, so it has no red run against the pre-repair code.
 */
@Tag("INV-10")
@Tag("GNG-07")
class KillIdentityCoordinatorIT {

  private DispatchHarness h;
  private ContainmentRig rig;

  @AfterEach
  void close() throws Exception {
    try {
      if (h != null) {
        h.world.p.db.administer("alter role fuzegate_supervisor login");
      }
    } finally {
      if (rig != null) {
        rig.close();
      }
      if (h != null) {
        h.close();
      }
    }
  }

  private String step(String killId, String name) {
    JsonObject steps =
        (JsonObject) rig.coordinator.report(killId, false).orElseThrow().get("steps").orElseThrow();
    return steps.get(name).map(v -> ((JsonString) v).value()).orElse("");
  }

  private long calls(String op) {
    return rig.actuator.calls.stream().filter(c -> c.startsWith(op + " ")).count();
  }

  @Test
  @Tag("AT-K3-16")
  void theSameDerivedIdKeepsOneLocalKillItsWorkAndAWrittenLatch() throws Exception {
    h = new DispatchHarness("k3_coordinator", true);
    rig = new ContainmentRig(h);
    h.leasing(true);
    String id =
        OperatorKillIds.derive(
            "https://operators.k3.test",
            "jti-k3-16-0000000000000",
            "POST:/v1/admin/kills",
            "sha256:" + "a".repeat(64),
            B2World.TENANT,
            Optional.empty());
    KillCoordinator.KillRequest request =
        new KillCoordinator.KillRequest(B2World.TENANT, Optional.empty(), "OPERATOR_HALT", false);
    KillCoordinator.Engagement first;
    try {
      h.world.p.db.administer("alter role fuzegate_supervisor nologin");
      h.world.p.db.administer(
          "select pg_terminate_backend(pid) from pg_stat_activity"
              + " where usename = 'fuzegate_supervisor'");
      first = rig.coordinator.engageOperatorKill("op-k3", request, id);
      assertThat(first.killId()).isEqualTo(id);
      assertThat(first.deduplicated()).isFalse();
      assertThat(first.database()).isEqualTo("PENDING");
      List<CompletableFuture<KillCoordinator.Engagement>> again = new ArrayList<>();
      for (int i = 0; i < 3; i++) {
        again.add(
            CompletableFuture.supplyAsync(
                () -> rig.coordinator.engageOperatorKill("op-k3", request, id)));
      }
      for (CompletableFuture<KillCoordinator.Engagement> f : again) {
        KillCoordinator.Engagement e = f.get(30, TimeUnit.SECONDS);
        assertThat(e.killId()).isEqualTo(id);
        assertThat(e.deduplicated()).as("the same local kill").isTrue();
      }
      assertThat(step(id, "replays")).as("one Progress, never replaced").isEqualTo("3");
      assertThat(rig.latch.pending()).extracting(l -> l.killId()).containsExactly(id);
      assertThat(rig.latch.withheldTenants()).containsExactly(B2World.TENANT);
      long deadline = System.nanoTime() + Duration.ofSeconds(20).toNanos();
      while (rig.actuator.running && System.nanoTime() < deadline) {
        Thread.sleep(100);
      }
      assertThat(calls("cut")).as("platform steps not sent again").isEqualTo(1L);
      assertThat(calls("stop")).isEqualTo(1L);
    } finally {
      h.world.p.db.administer("alter role fuzegate_supervisor login");
    }
    rig.coordinator.flushPending();
    rig.awaitVerified(id);
    assertThat(
            h.world.query(
                "select state, generation from fuzegate.kill_switches where tenant_id = ?",
                B2World.TENANT))
        .containsExactly(Map.of("state", "HALTED", "generation", 1L));
    assertThat(
            h.world.single(
                "select count(*) from fuzegate.containment_events where kill_id = ? and kind in"
                    + " ('KILL_ENGAGED', 'KILL_ALREADY_HALTED')",
                id))
        .isEqualTo(1L);

    KillCoordinator.Engagement later = rig.coordinator.engageOperatorKill("op-k3", request, id);
    assertThat(later.deduplicated()).isTrue();
    assertThat(later.database()).isEqualTo("WRITTEN");
    assertThat(rig.latch.get(id).orElseThrow().written()).as("stays written").isTrue();
    assertThat(rig.latch.pending()).isEmpty();
    assertThat(rig.latch.withheldTenants()).isEmpty();
    assertThat(calls("cut")).isEqualTo(1L);
    assertThat(step(id, "replays")).isEqualTo("4");
  }
}
