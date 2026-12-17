package dev.fuzegate.supervisor.kill;

import java.sql.SQLException;
import java.time.Duration;
import java.util.Objects;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Revokes the unexecuted authority of kills that were written but never revoked (plan PHASE 5): the
 * supervisor that engaged them stopped before its deferred steps. The revocation function is
 * idempotent and replays a recorded result, so running it beside a live coordinator is safe.
 * Provider job cancellation and credential rotation are NOT repeated here.
 */
public final class RevocationBackfill {

  private static final Logger LOG = LoggerFactory.getLogger(RevocationBackfill.class);

  /** Actor recorded on a back-filled revocation event. */
  public static final String ACTOR = "supervisor-backfill";

  /** A live coordinator finishes its own revocation well inside this age. */
  public static final Duration MIN_AGE = Duration.ofMinutes(2);

  private final KillStore store;

  public RevocationBackfill(KillStore store) {
    this.store = Objects.requireNonNull(store, "store");
  }

  /** Revokes up to {@code limit} such kills; how many were revoked. */
  public int sweep(Duration minAge, int limit) throws SQLException {
    int revoked = 0;
    for (String killId : store.unrevokedKills(minAge, limit)) {
      try {
        store.revoke(killId, ACTOR);
        revoked++;
        LOG.warn("revocation back-filled for kill {}", killId);
      } catch (SQLException | RuntimeException e) {
        LOG.warn(
            "revocation back-fill failed for kill {}: {}", killId, e.getClass().getSimpleName());
      }
    }
    return revoked;
  }
}
