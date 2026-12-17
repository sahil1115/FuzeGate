package dev.fuzegate.supervisor.kill;

import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The supervisor's periodic tick, on its own thread (Phase 11, ADR-0016):
 *
 * <ol>
 *   <li>writes kills that are latched but not written yet;
 *   <li>renews the kill lease of every LIVE tenant, except tenants with an unwritten latch (when
 *       leases are enabled): a supervisor that cannot reach the database, or has a kill it cannot
 *       write, lets leases run out, and every executor then denies;
 *   <li>mirrors containment events into the evidence journal (best effort, in its own transaction;
 *       a refusing or stalled journal only delays the mirror);
 *   <li>refreshes the last-known operator registry.
 * </ol>
 */
public final class LeaseKeeper implements Runnable {

  private static final Logger LOG = LoggerFactory.getLogger(LeaseKeeper.class);

  private final KillStore store;
  private final KillLatch latch;
  private final KillCoordinator coordinator;
  private final Operators operators;
  private final String holder;
  private final boolean renew;
  private final Duration ttl;
  private final Clock clock;
  private final AtomicReference<Instant> lastRenewal = new AtomicReference<>();
  private volatile String lastFailure = "NONE";

  public LeaseKeeper(
      KillStore store,
      KillLatch latch,
      KillCoordinator coordinator,
      Operators operators,
      String holder,
      boolean renew,
      Duration ttl,
      Clock clock) {
    if (ttl.compareTo(Duration.ofSeconds(5)) < 0 || ttl.compareTo(Duration.ofMinutes(10)) > 0) {
      throw new IllegalArgumentException("FG-CFG-SUPERVISOR: lease ttl must be 5 s to 10 min");
    }
    this.store = store;
    this.latch = latch;
    this.coordinator = coordinator;
    this.operators = operators;
    this.holder = holder;
    this.renew = renew;
    this.ttl = ttl;
    this.clock = clock;
  }

  @Override
  public void run() {
    try {
      coordinator.flushPending();
      if (renew) {
        store.renewLeases(holder, (int) ttl.toSeconds(), latch.withheldTenants());
        lastRenewal.set(clock.instant());
      }
      lastFailure = "NONE";
    } catch (SQLException | RuntimeException e) {
      lastFailure =
          e instanceof SQLException s && s.getSQLState() != null
              ? s.getSQLState()
              : e.getClass().getSimpleName();
      LOG.warn("kill lease tick failed: {}", lastFailure);
    }
    try {
      store.mirror(64);
    } catch (SQLException | RuntimeException e) {
      // The evidence journal refuses or stalls: the containment journal keeps the record.
    }
    try {
      new RevocationBackfill(store).sweep(RevocationBackfill.MIN_AGE, 8);
    } catch (SQLException | RuntimeException e) {
      LOG.warn("revocation back-fill tick failed: {}", e.getClass().getSimpleName());
    }
    operators.refresh();
  }

  public Optional<Instant> lastRenewal() {
    return Optional.ofNullable(lastRenewal.get());
  }

  public String lastFailure() {
    return lastFailure;
  }
}
