package dev.fuzegate.executor.containment;

import dev.fuzegate.adapters.payments.ContainmentAdapter;
import dev.fuzegate.adapters.payments.RefundAdapter;
import dev.fuzegate.adapters.transport.ApprovedDestination;
import dev.fuzegate.adapters.transport.ConstrainedTransport;
import dev.fuzegate.adapters.transport.DestinationCredential;
import dev.fuzegate.adapters.transport.HostResolver;
import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.DestinationId;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.domain.idempotency.DownstreamKey;
import dev.fuzegate.domain.resolution.RegisteredDestination;
import dev.fuzegate.executor.credential.CredentialRotation;
import dev.fuzegate.executor.credential.Credentials;
import dev.fuzegate.executor.credential.RotatingCredentialProvider;
import dev.fuzegate.identity.IdentityRejectedException;
import dev.fuzegate.identity.ReplayGuard;
import dev.fuzegate.identity.ServiceTokens;
import dev.fuzegate.identity.TokenVerifier;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Pattern;
import javax.sql.DataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The executor's containment routes for the supervisor (Phase 11, ADR-0016), behind the
 * supervisor's own service token (its own issuer, the {@code fuzegate-supervisor+jwt} type, bound
 * to the exact bytes, single use). A broker service token is never accepted here, nor this token on
 * a dispatch route.
 *
 * <ul>
 *   <li><b>Job cancellation.</b> The caller names an action; the job id, tenant and committed key
 *       come from the executor's own durable records, never from the caller. The executor asks the
 *       provider to cancel that job and then looks the refund up by its key, so the answer states
 *       what the provider holds, not only what the cancellation call returned.
 *   <li><b>Credential rotation.</b> The executor replaces the provider key it holds ({@link
 *       CredentialRotation}); the key never leaves it.
 * </ul>
 *
 * Neither is gated by the sensitive dispatch guard: containment must work while dispatch is off.
 * Answers carry no credential, job id or provider body.
 */
public final class ContainmentGateway {

  private static final Logger LOG = LoggerFactory.getLogger(ContainmentGateway.class);
  private static final Pattern ID =
      Pattern.compile("[A-Za-z0-9]([A-Za-z0-9._-]{0,126}[A-Za-z0-9])?");
  static final int MAX_BYTES = 4 * 1024;

  /** An answer: HTTP status and body. */
  public static final class Answer {
    private final int status;
    private final byte[] body;

    Answer(int status, byte[] body) {
      this.status = status;
      this.body = body.clone();
    }

    public int status() {
      return status;
    }

    public byte[] body() {
      return body.clone();
    }
  }

  /** Wiring of a configured gateway. */
  public record Enabled(
      TokenVerifier verifier,
      ReplayGuard replayGuard,
      ContainmentAdapter containment,
      RefundAdapter refunds,
      CredentialRotation rotation,
      RotatingCredentialProvider credentials,
      DestinationId destination,
      DataSource dataSource) {}

  private final Optional<Enabled> enabled;
  private final Clock clock;

  public ContainmentGateway(Optional<Enabled> enabled, Clock clock) {
    this.enabled = Objects.requireNonNull(enabled, "enabled");
    this.clock = Objects.requireNonNull(clock, "clock");
  }

  /**
   * A gateway for the approved payments destination: the executor's own credential for job
   * cancellation and lookups, and fixed-key adapters for rotation.
   */
  public static ContainmentGateway forDestination(
      TokenVerifier verifier,
      ReplayGuard replayGuard,
      ApprovedDestination approved,
      RotatingCredentialProvider credentials,
      HostResolver resolver,
      DataSource dataSource,
      Clock clock) {
    Function<DestinationCredential, ConstrainedTransport> transports =
        credential ->
            new ConstrainedTransport(
                approved,
                credential,
                resolver,
                ConstrainedTransport.CONNECT_TIMEOUT,
                ConstrainedTransport.RESPONSE_TIMEOUT);
    ConstrainedTransport shared =
        transports.apply(Credentials.forTransport(credentials, approved.id()));
    // Lookups only: with no committed records, this adapter can never send a refund.
    RefundAdapter lookups =
        new RefundAdapter(
            shared,
            new RegisteredDestination(
                approved.id(), DestinationClass.PAYMENT_PROVIDER, Environment.SANDBOX),
            scope -> Optional.empty());
    return new ContainmentGateway(
        Optional.of(
            new Enabled(
                verifier,
                replayGuard,
                new ContainmentAdapter(shared),
                lookups,
                new CredentialRotation(
                    credentials,
                    credential -> new ContainmentAdapter(transports.apply(credential))),
                credentials,
                approved.id(),
                dataSource)),
        clock);
  }

  public static ContainmentGateway disabled() {
    return new ContainmentGateway(Optional.empty(), Clock.systemUTC());
  }

  /** Cancels the recorded provider job of one action and reports what the provider holds. */
  public Answer cancelJob(String bearer, byte[] body) {
    Optional<Answer> refused = authenticate(bearer, body);
    if (refused.isPresent()) {
      return refused.get();
    }
    Map<String, String> request;
    try {
      request = fields(body, Set.of("tenant_id", "action_id"));
    } catch (ContractViolation | IllegalArgumentException e) {
      return error(400, "MALFORMED_REQUEST");
    }
    Enabled e = enabled.orElseThrow();
    Optional<String[]> job;
    try {
      job = recordedJob(e.dataSource(), request.get("tenant_id"), request.get("action_id"));
    } catch (SQLException | RuntimeException ex) {
      return error(503, "STORE_UNAVAILABLE");
    }
    if (job.isEmpty()) {
      return answer(request.get("action_id"), "NO_RECORDED_JOB", "NOT_ASKED");
    }
    TenantId tenant = new TenantId(request.get("tenant_id"));
    ContainmentAdapter.Cancellation cancellation = e.containment().cancelJob(tenant, job.get()[0]);
    String status =
        switch (e.refunds().findByKey(tenant, new DownstreamKey(job.get()[1]))) {
          case RefundAdapter.ReceiptFound _ -> "COMPLETED";
          case RefundAdapter.ReceiptPending _ -> "PENDING";
          case RefundAdapter.ReceiptFailed _ -> "NO_EFFECT";
          case RefundAdapter.ReceiptAbsent _ -> "ABSENT";
          case RefundAdapter.ReceiptUnavailable _ -> "UNREACHABLE";
        };
    LOG.info(
        "containment job cancellation: action={} cancellation={} provider_status={}",
        request.get("action_id"),
        cancellation,
        status);
    return answer(request.get("action_id"), cancellation.name(), status);
  }

  /** Rotates the provider key the executor holds for its payments destination. */
  public Answer rotateCredential(String bearer, byte[] body) {
    Optional<Answer> refused = authenticate(bearer, body);
    if (refused.isPresent()) {
      return refused.get();
    }
    Map<String, String> request;
    try {
      request = fields(body, Set.of("destination_id"));
    } catch (ContractViolation | IllegalArgumentException e) {
      return error(400, "MALFORMED_REQUEST");
    }
    Enabled e = enabled.orElseThrow();
    if (!e.destination().value().equals(request.get("destination_id"))) {
      return error(422, "UNKNOWN_DESTINATION");
    }
    CredentialRotation.Result result = e.rotation().rotate(e.destination());
    LOG.info("containment credential rotation: result={}", result);
    return new Answer(
        200,
        CanonicalJson.bytes(
            JsonObject.builder()
                .put("destination_id", e.destination().value())
                .put("result", result.name())
                .put("credential_version", e.credentials().version())
                .build()));
  }

  private Optional<Answer> authenticate(String bearer, byte[] body) {
    if (enabled.isEmpty()) {
      return Optional.of(error(503, "NOT_CONFIGURED"));
    }
    if (body.length > MAX_BYTES) {
      return Optional.of(error(413, "DOCUMENT_TOO_LARGE"));
    }
    try {
      ServiceTokens.verify(
          enabled.get().verifier(),
          enabled.get().replayGuard(),
          bearer,
          body,
          clock.instant(),
          ServiceTokens.SUPERVISOR_SUBJECT);
      return Optional.empty();
    } catch (IdentityRejectedException ex) {
      LOG.warn("executor containment rejected a supervisor identity: {}", ex.rejection());
      return Optional.of(error(401, "UNAUTHENTICATED"));
    }
  }

  /** The recorded job id and committed downstream key of an action, from durable records. */
  private static Optional<String[]> recordedJob(DataSource dataSource, String tenant, String action)
      throws SQLException {
    try (Connection c = dataSource.getConnection();
        PreparedStatement s =
            c.prepareStatement(
                "select j.job_id, i.provider_idempotency_key from fuzegate.provider_jobs j"
                    + " join fuzegate.execution_intents i on i.intent_id = j.intent_id"
                    + " where j.tenant_id = ? and j.action_id = ?")) {
      s.setString(1, tenant);
      s.setString(2, action);
      try (ResultSet rows = s.executeQuery()) {
        return rows.next()
            ? Optional.of(new String[] {rows.getString(1), rows.getString(2)})
            : Optional.empty();
      }
    }
  }

  /** A strict body: exactly these string members, each a bounded identifier. */
  static Map<String, String> fields(byte[] body, Set<String> names) {
    JsonObject object = StrictJsonParser.parseObject(body, ParseLimits.UNTRUSTED_INPUT);
    if (!object.members().keySet().equals(names)) {
      throw new IllegalArgumentException("members");
    }
    Map<String, String> values = new java.util.TreeMap<>();
    for (String name : names) {
      JsonValue value = object.get(name).orElseThrow();
      if (!(value instanceof JsonString text) || !ID.matcher(text.value()).matches()) {
        throw new IllegalArgumentException(name);
      }
      values.put(name, text.value());
    }
    return values;
  }

  private static Answer answer(String action, String cancellation, String providerStatus) {
    return new Answer(
        200,
        CanonicalJson.bytes(
            JsonObject.builder()
                .put("action_id", action)
                .put("cancellation", cancellation)
                .put("provider_status", providerStatus)
                .build()));
  }

  private static Answer error(int status, String code) {
    return new Answer(status, CanonicalJson.bytes(JsonObject.builder().put("code", code).build()));
  }
}
