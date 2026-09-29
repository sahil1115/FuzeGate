package dev.fuzegate.supervisor.kill;

import java.sql.SQLException;
import java.util.List;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Release tripwires into the independent containment path (Phase 12, source plan sections 9 and
 * 13). A canary found in outgoing content is recorded as a tripwire by the broker or the executor,
 * which can deny but cannot kill. The supervisor contains the tripped run through the same path as
 * an operator's run kill (actor {@code tripwire:<id>}): the run is revoked (terminal), outstanding
 * authority invalidated, the workload's egress cut and the workload stopped where the actuator can,
 * with the containment report recorded. A tripwire is marked handled only once the kill is written;
 * a latched-only kill is retried on the next scan. The pre-send check already refuses the run from
 * the moment the tripwire is recorded.
 */
public final class TripwireMonitor implements Runnable {

  private static final Logger LOG = LoggerFactory.getLogger(TripwireMonitor.class);

  private final KillStore store;
  private final KillCoordinator coordinator;

  public TripwireMonitor(KillStore store, KillCoordinator coordinator) {
    this.store = store;
    this.coordinator = coordinator;
  }

  @Override
  public void run() {
    List<KillStore.Tripwire> pending;
    try {
      pending = store.pendingTripwires(16);
    } catch (SQLException | RuntimeException e) {
      return;
    }
    for (KillStore.Tripwire tripwire : pending) {
      try {
        contain(tripwire);
      } catch (SQLException | RuntimeException e) {
        LOG.warn("tripwire {} not contained yet", tripwire.tripwireId());
      }
    }
  }

  /** Contains one tripwire's run; true once its kill was written and the tripwire marked. */
  public boolean contain(KillStore.Tripwire tripwire) throws SQLException {
    KillCoordinator.Engagement engagement =
        coordinator.engage(
            "tripwire:" + tripwire.tripwireId(),
            new KillCoordinator.KillRequest(
                tripwire.tenant(), Optional.of(tripwire.run()), "RELEASE_TRIPWIRE", false));
    if (!"WRITTEN".equals(engagement.database())) {
      return false;
    }
    String outcome =
        engagement.outcome().matches("[A-Z][A-Z0-9_]{1,63}") ? engagement.outcome() : "CONTAINED";
    store.markTripwireHandled(tripwire.tripwireId(), engagement.killId(), outcome);
    LOG.warn(
        "release tripwire contained: tripwire={} run={} kill={} outcome={}",
        tripwire.tripwireId(),
        tripwire.run(),
        engagement.killId(),
        outcome);
    return true;
  }
}
