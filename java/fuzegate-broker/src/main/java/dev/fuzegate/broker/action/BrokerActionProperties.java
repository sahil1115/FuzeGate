package dev.fuzegate.broker.action;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * The broker's refund transaction configuration ({@code fuzegate.broker.actions.*}), all trusted
 * configuration, set together or not at all (startup fails otherwise, {@code
 * FG-CFG-BROKER-ACTIONS}). Even when set, refund.create stays refused while the platform's
 * sensitive dispatch guard is closed (every running service until Phase 11).
 *
 * @param executorId the executor that envelopes and grants name
 * @param grantTrustFile pinned grant verification keys (public keys only)
 * @param controlBaseUrl the control plane's internal address (approval requests)
 * @param replyExecutorId the reply path's executor identity (Phase 12); absent: customer.reply is a
 *     recognised contract that is not enabled
 */
@ConfigurationProperties("fuzegate.broker.actions")
public record BrokerActionProperties(
    String executorId, String grantTrustFile, String controlBaseUrl, String replyExecutorId) {

  public boolean noneSet() {
    return executorId == null
        && grantTrustFile == null
        && controlBaseUrl == null
        && replyExecutorId == null;
  }

  public boolean allSet() {
    return executorId != null && grantTrustFile != null && controlBaseUrl != null;
  }
}
