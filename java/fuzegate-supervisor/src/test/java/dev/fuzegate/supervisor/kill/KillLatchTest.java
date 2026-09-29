package dev.fuzegate.supervisor.kill;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Optional;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Phase 11 deny latch: a kill is latched before the database is asked, withholds the tenant's lease
 * until it is written, and survives a supervisor restart when a latch directory is set; an
 * unreadable latch file refuses startup rather than silently lifting a latch.
 */
@Tag("AT-KILL-02")
class KillLatchTest {

  private static KillLatch.Latch latch(String id, String tenant, Optional<String> run) {
    return new KillLatch.Latch(
        id, tenant, run, "OPERATOR_HALT", "op-1", Instant.parse("2026-09-27T12:00:00Z"), false);
  }

  @Test
  void anUnwrittenLatchWithholdsTheTenantUntilWritten() {
    KillLatch latch = new KillLatch(Optional.empty());
    latch.latch(latch("kill-1", "tenant-acme", Optional.empty()));
    latch.latch(latch("kill-2", "tenant-globex", Optional.of("run-g-1")));
    // A run kill that is not written yet withholds its whole tenant: fail closed, broadly.
    assertThat(latch.withheldTenants()).containsExactly("tenant-acme", "tenant-globex");
    latch.written("kill-1");
    assertThat(latch.withheldTenants()).containsExactly("tenant-globex");
    assertThat(latch.pending()).extracting(KillLatch.Latch::killId).containsExactly("kill-2");
    assertThat(latch.durable()).isFalse();
  }

  @Test
  void latchesSurviveARestartWhenDurable(@TempDir Path dir) {
    KillLatch first = new KillLatch(Optional.of(dir));
    first.latch(latch("kill-1", "tenant-acme", Optional.empty()));
    first.latch(latch("kill-2", "tenant-acme", Optional.of("run-a-1")));
    first.written("kill-2");
    KillLatch restarted = new KillLatch(Optional.of(dir));
    assertThat(restarted.withheldTenants()).containsExactly("tenant-acme");
    assertThat(restarted.pending()).extracting(KillLatch.Latch::killId).containsExactly("kill-1");
    assertThat(restarted.get("kill-2").orElseThrow().run()).contains("run-a-1");
  }

  @Test
  void anUnreadableLatchFileRefusesStartup(@TempDir Path dir) throws Exception {
    Files.writeString(dir.resolve("kill-latches.txt"), "kill-1 tenant-acme - OPERATOR_HALT x P\n");
    assertThatThrownBy(() -> new KillLatch(Optional.of(dir)))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("FG-CFG-SUPERVISOR-LATCH");
  }

  @Test
  void latchFieldsAreBoundedIdentifiers() {
    KillLatch latch = new KillLatch(Optional.empty());
    assertThatThrownBy(() -> latch.latch(latch("kill 1\nx", "tenant-acme", Optional.empty())))
        .isInstanceOf(IllegalArgumentException.class);
  }
}
