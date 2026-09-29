package dev.fuzegate.supervisor.api;

import dev.fuzegate.identity.ReplayGuard;
import dev.fuzegate.identity.TokenVerifier;
import dev.fuzegate.supervisor.kill.KillCoordinator;
import dev.fuzegate.supervisor.kill.KillLatch;
import dev.fuzegate.supervisor.kill.KillStore;
import dev.fuzegate.supervisor.kill.Operators;
import dev.fuzegate.supervisor.kill.TaskStopMonitor;
import java.time.Clock;
import java.util.Optional;

/**
 * What the admin API works with.
 *
 * @param verifier operator token verification (empty: the admin API answers 503)
 * @param replayGuard single use of operator tokens
 * @param operators the operator registry
 * @param coordinator the containment sequence
 * @param store the supervisor's database path
 * @param latch the deny latch
 * @param taskStops task-stop reports
 * @param clock the supervisor's clock
 */
public record SupervisorApi(
    Optional<TokenVerifier> verifier,
    ReplayGuard replayGuard,
    Operators operators,
    KillCoordinator coordinator,
    KillStore store,
    KillLatch latch,
    TaskStopMonitor taskStops,
    Clock clock) {}
