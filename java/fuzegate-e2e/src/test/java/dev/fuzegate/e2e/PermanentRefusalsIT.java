package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.executor.dispatch.DispatchRefusal;
import java.util.EnumSet;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Phase 10 (Checkpoint C2 observation R4): the executor's permanent refusals and the database's
 * {@code dispatch_refusal_is_permanent} are the same set, so a refusal the executor parks is
 * exactly one recovery abandons promptly (hold released), and a transient one is retried.
 */
@Tag("AT-INTENT-03")
@Tag("AT-BUD-03")
class PermanentRefusalsIT {

  private DispatchHarness h;

  @AfterEach
  void close() throws Exception {
    if (h != null) {
      h.close();
    }
  }

  @Test
  void javaAndSqlAgreeOnEveryRefusal() throws Exception {
    h = new DispatchHarness("p10_permanent", true);
    Set<DispatchRefusal> sqlPermanent = EnumSet.noneOf(DispatchRefusal.class);
    for (DispatchRefusal refusal : DispatchRefusal.values()) {
      Object permanent =
          h.world
              .query("select fuzegate.dispatch_refusal_is_permanent(?) as p", refusal.name())
              .get(0)
              .get("p");
      if (Boolean.TRUE.equals(permanent)) {
        sqlPermanent.add(refusal);
      }
      assertThat(refusal.permanent()).as(refusal.name()).isEqualTo(Boolean.TRUE.equals(permanent));
    }
    assertThat(sqlPermanent).isEqualTo(DispatchRefusal.permanentRefusals());
    assertThat(sqlPermanent)
        .as("transient conditions stay retryable")
        .doesNotContain(DispatchRefusal.STORE_UNAVAILABLE, DispatchRefusal.DISPATCH_DISABLED);
  }
}
