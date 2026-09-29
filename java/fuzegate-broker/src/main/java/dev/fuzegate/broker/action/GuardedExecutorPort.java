package dev.fuzegate.broker.action;

import dev.fuzegate.contracts.dispatch.DispatchOrder;
import dev.fuzegate.domain.execution.RefundServices;
import dev.fuzegate.domain.execution.ReplyServices;
import dev.fuzegate.platform.capacity.CircuitBreaker;
import dev.fuzegate.platform.capacity.SafeRetry;
import dev.fuzegate.platform.metrics.SafeMetrics;
import java.util.function.Supplier;

/**
 * The executor port with Phase 17's dependency hardening (ADR-0023). A circuit breaker refuses
 * calls while the executor keeps failing ({@code EXECUTOR_CIRCUIT_OPEN}: unavailable, fail closed).
 * Resolutions and lookups ask the provider nothing that changes it, so a transport failure of one
 * is retried a bounded number of times with the same request. A dispatch is asked exactly once:
 * whether an unanswered dispatch reached the provider is for the durable outbox, the fence and the
 * reconciler to establish (UNKNOWN), never for an in-line resend.
 */
public final class GuardedExecutorPort implements ExecutorPort {

  /** A refusal because the circuit is open (nothing was sent). */
  public static final String CIRCUIT_OPEN = "EXECUTOR_CIRCUIT_OPEN";

  private final ExecutorPort delegate;
  private final CircuitBreaker circuit;
  private final SafeRetry retry;
  private final SafeMetrics metrics;

  public GuardedExecutorPort(
      ExecutorPort delegate, CircuitBreaker circuit, SafeRetry retry, SafeMetrics metrics) {
    this.delegate = delegate;
    this.circuit = circuit;
    this.retry = retry;
    this.metrics = metrics;
    metrics.gauge(
        SafeMetrics.Metric.CIRCUIT_OPEN,
        "EXECUTOR",
        () -> circuit.state() == CircuitBreaker.State.CLOSED ? 0 : 1);
  }

  /** Only a transport-level failure is transient; a refusal or an answer is final. */
  static boolean transientFailure(Object answer) {
    return answer instanceof Unavailable u
        && ("EXECUTOR_UNAVAILABLE".equals(u.reason()) || "MALFORMED_RESPONSE".equals(u.reason()));
  }

  private <T> T guarded(SafeRetry.Kind kind, Supplier<T> call, Supplier<T> refused) {
    return retry.call(
        kind,
        () -> {
          if (!circuit.tryAcquire()) {
            metrics.increment(SafeMetrics.Metric.DEPENDENCY_CALLS, "CIRCUIT_REFUSED");
            return refused.get();
          }
          metrics.increment(
              SafeMetrics.Metric.DEPENDENCY_CALLS,
              kind == SafeRetry.Kind.EFFECT ? "EFFECT_ATTEMPT" : "READ_ATTEMPT");
          T answer = call.get();
          if (transientFailure(answer)) {
            circuit.onFailure();
            metrics.increment(SafeMetrics.Metric.DEPENDENCY_CALLS, "UNAVAILABLE");
          } else {
            circuit.onSuccess();
          }
          return answer;
        },
        answer ->
            transientFailure(answer)
                && !(answer instanceof Unavailable u && CIRCUIT_OPEN.equals(u.reason())));
  }

  @Override
  public Resolution resolve(RefundServices.ResolutionRequest request) {
    return guarded(
        SafeRetry.Kind.READ, () -> delegate.resolve(request), () -> new Unavailable(CIRCUIT_OPEN));
  }

  @Override
  public Lookup lookup(RefundServices.LookupRequest request) {
    return guarded(
        SafeRetry.Kind.READ, () -> delegate.lookup(request), () -> new Unavailable(CIRCUIT_OPEN));
  }

  @Override
  public ReplyResolution resolveReply(ReplyServices.ResolutionRequest request) {
    return guarded(
        SafeRetry.Kind.READ,
        () -> delegate.resolveReply(request),
        () -> new Unavailable(CIRCUIT_OPEN));
  }

  @Override
  public ReplyLookup lookupReply(ReplyServices.LookupRequest request) {
    return guarded(
        SafeRetry.Kind.READ,
        () -> delegate.lookupReply(request),
        () -> new Unavailable(CIRCUIT_OPEN));
  }

  @Override
  public Dispatch dispatch(DispatchOrder order) {
    return guarded(
        SafeRetry.Kind.EFFECT, () -> delegate.dispatch(order), () -> new Unavailable(CIRCUIT_OPEN));
  }
}
