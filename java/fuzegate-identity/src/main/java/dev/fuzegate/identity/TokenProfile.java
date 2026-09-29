package dev.fuzegate.identity;

import java.time.Duration;
import java.util.Objects;

/**
 * What one class of token must look like. Each trust relationship has its own profile, with its own
 * issuer, audience and JOSE type, so a token for one boundary is never accepted at another
 * (ADR-0002 item 3).
 *
 * @param issuer exact expected {@code iss}
 * @param audience exact expected single {@code aud}
 * @param type exact expected JOSE header {@code typ}
 * @param maxLifetime maximum {@code exp - iat}
 * @param clockSkew tolerance applied to {@code exp}, {@code nbf} and {@code iat}
 */
public record TokenProfile(
    String issuer, String audience, String type, Duration maxLifetime, Duration clockSkew) {

  /** Agent workload calling the broker. */
  public static final String WORKLOAD_AUDIENCE = "fuzegate-broker";

  /** Broker calling the executor. */
  public static final String EXECUTOR_AUDIENCE = "fuzegate-executor";

  /** Human operator calling the supervisor's independent kill path (Phase 11). */
  public static final String OPERATOR_AUDIENCE = "fuzegate-supervisor";

  /** Trusted workflow calling the control plane (Phase 7). */
  public static final String CONTROL_AUDIENCE = "fuzegate-control";

  public static final String WORKLOAD_TYPE = "fuzegate-workload+jwt";
  public static final String WORKFLOW_TYPE = "fuzegate-workflow+jwt";
  public static final String SERVICE_TYPE = "fuzegate-service+jwt";

  /** Operator tokens for the supervisor (Phase 11). */
  public static final String OPERATOR_TYPE = "fuzegate-operator+jwt";

  /**
   * The supervisor calling the executor's containment routes (Phase 11). A broker service token has
   * another type (and another issuer), so neither is accepted on the other's routes.
   */
  public static final String SUPERVISOR_TYPE = "fuzegate-supervisor+jwt";

  /**
   * Detector signals for the release path (Phase 12): an optional classifier's authenticated
   * verdict about one exact content digest. Its own audience and type, so no other token is ever
   * accepted as a signal, and a signal is never accepted as anything else.
   */
  public static final String RELEASE_AUDIENCE = "fuzegate-release";

  public static final String DETECTOR_SIGNAL_TYPE = "fuzegate-detector-signal+jwt";

  /** Detector signals judge one content digest and expire quickly. */
  public static final Duration DETECTOR_SIGNAL_MAX_LIFETIME = Duration.ofMinutes(2);

  /** Operator tokens are short-lived and bound to one request body. */
  public static final Duration OPERATOR_MAX_LIFETIME = Duration.ofMinutes(5);

  /**
   * Workload tokens are short-lived; a stolen one is useful only briefly and only at the broker.
   */
  public static final Duration WORKLOAD_MAX_LIFETIME = Duration.ofMinutes(15);

  public static final Duration SERVICE_MAX_LIFETIME = Duration.ofMinutes(2);
  public static final Duration WORKFLOW_MAX_LIFETIME = Duration.ofMinutes(2);
  public static final Duration DEFAULT_CLOCK_SKEW = Duration.ofSeconds(30);

  public TokenProfile {
    Objects.requireNonNull(issuer, "issuer");
    Objects.requireNonNull(audience, "audience");
    Objects.requireNonNull(type, "type");
    Objects.requireNonNull(maxLifetime, "maxLifetime");
    Objects.requireNonNull(clockSkew, "clockSkew");
    if (issuer.isBlank() || audience.isBlank() || type.isBlank()) {
      throw new IllegalArgumentException("issuer, audience and type are required");
    }
    if (maxLifetime.isNegative() || maxLifetime.isZero() || clockSkew.isNegative()) {
      throw new IllegalArgumentException("invalid lifetime or skew");
    }
    if (clockSkew.compareTo(Duration.ofMinutes(2)) > 0) {
      throw new IllegalArgumentException("clock skew above two minutes is not allowed");
    }
  }

  /** Profile for agent workload tokens presented to the broker. */
  public static TokenProfile workload(String issuer) {
    return new TokenProfile(
        issuer, WORKLOAD_AUDIENCE, WORKLOAD_TYPE, WORKLOAD_MAX_LIFETIME, DEFAULT_CLOCK_SKEW);
  }

  /** Profile for broker-to-executor service tokens. */
  public static TokenProfile executorService(String issuer) {
    return new TokenProfile(
        issuer, EXECUTOR_AUDIENCE, SERVICE_TYPE, SERVICE_MAX_LIFETIME, DEFAULT_CLOCK_SKEW);
  }

  /**
   * Profile for broker-to-control service tokens (Phase 10: opening approval requests). A service
   * token for the executor is never accepted here, nor this one there: the audiences differ.
   */
  public static TokenProfile controlService(String issuer) {
    return new TokenProfile(
        issuer, CONTROL_AUDIENCE, SERVICE_TYPE, SERVICE_MAX_LIFETIME, DEFAULT_CLOCK_SKEW);
  }

  /**
   * Profile for human operator tokens presented to the supervisor (Phase 11). Its audience is the
   * supervisor's alone: no workload, service or control token is accepted there.
   */
  public static TokenProfile operator(String issuer) {
    return new TokenProfile(
        issuer, OPERATOR_AUDIENCE, OPERATOR_TYPE, OPERATOR_MAX_LIFETIME, DEFAULT_CLOCK_SKEW);
  }

  /** Profile for supervisor-to-executor containment tokens (Phase 11). */
  public static TokenProfile supervisorService(String issuer) {
    return new TokenProfile(
        issuer, EXECUTOR_AUDIENCE, SUPERVISOR_TYPE, SERVICE_MAX_LIFETIME, DEFAULT_CLOCK_SKEW);
  }

  /** Profile for detector signals presented to the release path (Phase 12). */
  public static TokenProfile detectorSignal(String issuer) {
    return new TokenProfile(
        issuer,
        RELEASE_AUDIENCE,
        DETECTOR_SIGNAL_TYPE,
        DETECTOR_SIGNAL_MAX_LIFETIME,
        DEFAULT_CLOCK_SKEW);
  }

  /** Profile for trusted-workflow tokens presented to the control plane. */
  public static TokenProfile controlWorkflow(String issuer) {
    return new TokenProfile(
        issuer, CONTROL_AUDIENCE, WORKFLOW_TYPE, WORKFLOW_MAX_LIFETIME, DEFAULT_CLOCK_SKEW);
  }
}
