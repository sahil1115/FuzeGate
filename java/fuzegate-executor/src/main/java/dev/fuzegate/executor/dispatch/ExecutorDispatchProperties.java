package dev.fuzegate.executor.dispatch;

import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Executor dispatch-path configuration ({@code fuzegate.executor.dispatch.*}), all trusted
 * configuration. Either the required values are all set, or none: with none, the dispatch route
 * refuses every request; with some but not all, startup fails ({@code FG-CFG-EXECUTOR-DISPATCH}).
 * Even when configured, the route refuses while the platform dispatch guard is closed.
 *
 * @param executorId this executor's identity, which envelopes and grants must name
 * @param grantTrustFile pinned grant verification keys (public keys only)
 * @param paymentsBaseUrl the payments provider's base address (never from agents)
 * @param paymentsPrivateRanges private ranges registered for the payments provider (ADR-0010)
 * @param paymentsTrustAnchorsFile optional PEM trust anchors for an https payments provider
 * @param replyExecutorId the reply path's own executor identity (Phase 12); absent: the reply path
 *     is not configured and reply orders are refused. The reply sink is the same synthetic
 *     provider, registered as its own destination with its own adapter.
 */
@ConfigurationProperties("fuzegate.executor.dispatch")
public record ExecutorDispatchProperties(
    String executorId,
    String grantTrustFile,
    String paymentsBaseUrl,
    List<String> paymentsPrivateRanges,
    String paymentsTrustAnchorsFile,
    String replyExecutorId) {

  public ExecutorDispatchProperties {
    paymentsPrivateRanges = paymentsPrivateRanges == null ? List.of() : paymentsPrivateRanges;
  }

  boolean noneSet() {
    return executorId == null
        && grantTrustFile == null
        && paymentsBaseUrl == null
        && paymentsPrivateRanges.isEmpty()
        && paymentsTrustAnchorsFile == null;
  }

  boolean allSet() {
    return executorId != null && grantTrustFile != null && paymentsBaseUrl != null;
  }
}
