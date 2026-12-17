package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.supervisor.kill.KillStore;
import dev.fuzegate.supervisor.kill.RevocationBackfill;
import dev.fuzegate.testing.DbRole;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Plan PHASE 5 (FG-006): a kill that was written but never revoked (its supervisor stopped) is
 * found and revoked once by the back-fill, as the supervisor database role.
 */
@Tag("AT-PLAN-05")
class RevocationBackfillIT {

  private DispatchHarness h;

  @AfterEach
  void close() throws Exception {
    if (h != null) {
      h.close();
    }
  }

  private static String killId() {
    return "kill-" + UUID.randomUUID().toString().replace("-", "");
  }

  @Test
  void aWrittenKillWithoutRevocationIsRevokedOnce() throws Exception {
    h = new DispatchHarness("plan_p5_backfill", true);
    KillStore store = new KillStore(h.world.dataSource(DbRole.SUPERVISOR));
    String kill = killId();

    // The kill is written; the supervisor "stops" before revoking.
    store.engageTenant(kill, B2World.TENANT, "op-plan-p5", "OPERATOR_HALT", Instant.now());
    assertThat(store.events(kill))
        .extracting(KillStore.Event::kind)
        .doesNotContain("AUTHORITY_REVOKED");

    // Too young for the production threshold; found with a zero threshold.
    assertThat(store.unrevokedKills(RevocationBackfill.MIN_AGE, 10)).doesNotContain(kill);
    assertThat(store.unrevokedKills(Duration.ZERO, 10)).contains(kill);

    RevocationBackfill backfill = new RevocationBackfill(store);
    assertThat(backfill.sweep(Duration.ZERO, 10)).isEqualTo(1);
    assertThat(store.events(kill))
        .extracting(KillStore.Event::kind)
        .containsOnlyOnce("AUTHORITY_REVOKED");

    // Nothing left; a second sweep revokes nothing and appends nothing.
    assertThat(store.unrevokedKills(Duration.ZERO, 10)).doesNotContain(kill);
    assertThat(backfill.sweep(Duration.ZERO, 10)).isZero();
    assertThat(store.events(kill))
        .extracting(KillStore.Event::kind)
        .containsOnlyOnce("AUTHORITY_REVOKED");
  }
}
