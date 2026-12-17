package dev.fuzegate.executor.dispatch;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.dispatch.DispatchOrder;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.identity.IdentityRejectedException;
import dev.fuzegate.identity.ReplayGuard;
import dev.fuzegate.identity.ServiceTokens;
import dev.fuzegate.identity.TokenVerifier;
import java.time.Clock;
import java.util.Objects;
import java.util.Optional;
import java.util.function.BooleanSupplier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Who may ask the executor to dispatch, and in what form (Phase 8). In order: the platform dispatch
 * guard must permit sensitive dispatch; the caller must present a broker service token for the
 * executor audience, bound to the SHA-256 of these exact bytes, unexpired and never seen before;
 * and the bytes must parse strictly as a {@link DispatchOrder}. Workload tokens, other audiences,
 * altered bodies and replayed tokens are refused before any record is read. The order carries no
 * URL, header, credential, SQL or command, so there is nothing of that kind to accept.
 */
public final class DispatchGateway {

  private static final Logger LOG = LoggerFactory.getLogger(DispatchGateway.class);

  /** Wiring of a configured dispatch path. */
  record Enabled(
      TokenVerifier verifier,
      ReplayGuard replayGuard,
      RefundDispatcher dispatcher,
      Optional<ReplyDispatcher> replies) {}

  private final Optional<Enabled> enabled;
  private final BooleanSupplier permit;
  private final Clock clock;

  DispatchGateway(Optional<Enabled> enabled, BooleanSupplier permit, Clock clock) {
    this.enabled = Objects.requireNonNull(enabled, "enabled");
    this.permit = Objects.requireNonNull(permit, "permit");
    this.clock = Objects.requireNonNull(clock, "clock");
  }

  /** A configured gateway (component tests pass their own permit). */
  public static DispatchGateway of(
      TokenVerifier verifier,
      ReplayGuard replayGuard,
      RefundDispatcher dispatcher,
      BooleanSupplier permit,
      Clock clock) {
    return of(verifier, replayGuard, dispatcher, Optional.empty(), permit, clock);
  }

  /** A configured gateway with the reply path (Phase 12) when one is configured. */
  public static DispatchGateway of(
      TokenVerifier verifier,
      ReplayGuard replayGuard,
      RefundDispatcher dispatcher,
      Optional<ReplyDispatcher> replies,
      BooleanSupplier permit,
      Clock clock) {
    return new DispatchGateway(
        Optional.of(new Enabled(verifier, replayGuard, dispatcher, replies)), permit, clock);
  }

  /**
   * The outbox worker tick (plan PHASE 1): dispatches up to {@code limit} due committed orders of
   * each configured path, with the same checks as a requested dispatch. Nothing runs while the path
   * is not configured or the sensitive dispatch guard is closed. Returns how many entries were
   * attempted.
   */
  public int dispatchDue(int limit) {
    if (enabled.isEmpty() || !permit.getAsBoolean()) {
      return 0;
    }
    int attempted = 0;
    try {
      attempted += enabled.get().dispatcher().dispatchDue(limit).size();
    } catch (RuntimeException e) {
      LOG.warn("refund outbox tick failed: {}", e.getClass().getSimpleName());
    }
    if (enabled.get().replies().isPresent()) {
      try {
        attempted += enabled.get().replies().get().dispatchDue(limit).size();
      } catch (RuntimeException e) {
        LOG.warn("reply outbox tick failed: {}", e.getClass().getSimpleName());
      }
    }
    return attempted;
  }

  static DispatchGateway disabled() {
    return new DispatchGateway(Optional.empty(), () -> false, Clock.systemUTC());
  }

  boolean configured() {
    return enabled.isPresent();
  }

  /**
   * Handles one request.
   *
   * @param bearer the presented bearer token, or null
   * @param body the exact request bytes
   */
  public DispatchResult handle(String bearer, byte[] body) {
    if (enabled.isEmpty()) {
      return DispatchResult.Refused.of(DispatchRefusal.DISPATCH_DISABLED, "NOT_CONFIGURED");
    }
    if (!permit.getAsBoolean()) {
      return DispatchResult.Refused.of(DispatchRefusal.DISPATCH_DISABLED);
    }
    if (body.length > DispatchOrder.LIMITS.maxBytes()) {
      return DispatchResult.Refused.of(DispatchRefusal.MALFORMED_ORDER, "TOO_LARGE");
    }
    try {
      ServiceTokens.verify(
          enabled.get().verifier(), enabled.get().replayGuard(), bearer, body, clock.instant());
    } catch (IdentityRejectedException e) {
      LOG.warn("executor dispatch rejected a service identity: {}", e.rejection());
      return DispatchResult.Refused.of(DispatchRefusal.UNAUTHENTICATED);
    }
    DispatchOrder order;
    try {
      order = DispatchOrder.parse(body);
    } catch (ContractViolation e) {
      return DispatchResult.Refused.of(DispatchRefusal.MALFORMED_ORDER, e.code().name());
    }
    // Each operation has its own dispatcher (its own executor identity, adapter and destination).
    if (order.action().operation() == Operation.CUSTOMER_REPLY) {
      return enabled
          .get()
          .replies()
          .map(r -> r.dispatch(order))
          .orElseGet(
              () ->
                  DispatchResult.Refused.of(
                      DispatchRefusal.UNSUPPORTED_OPERATION, "REPLY_PATH_NOT_CONFIGURED"));
    }
    return enabled.get().dispatcher().dispatch(order);
  }
}
