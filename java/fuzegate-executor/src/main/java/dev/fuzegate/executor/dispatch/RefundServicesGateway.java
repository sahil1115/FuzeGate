package dev.fuzegate.executor.dispatch;

import dev.fuzegate.adapters.payments.RefundAdapter;
import dev.fuzegate.adapters.payments.RefundTargetResolver;
import dev.fuzegate.adapters.transport.ApprovedDestination;
import dev.fuzegate.adapters.transport.ConstrainedTransport;
import dev.fuzegate.adapters.transport.HostResolver;
import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.action.ErrorResponse;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.domain.execution.RefundServices;
import dev.fuzegate.domain.resolution.RegisteredDestination;
import dev.fuzegate.domain.resolution.Resolution;
import dev.fuzegate.domain.resolution.ResolutionRejection;
import dev.fuzegate.domain.resolution.ResolvedRefund;
import dev.fuzegate.domain.resolution.ResolvedRefunds;
import dev.fuzegate.executor.credential.CredentialProvider;
import dev.fuzegate.executor.credential.Credentials;
import dev.fuzegate.identity.IdentityRejectedException;
import dev.fuzegate.identity.ReplayGuard;
import dev.fuzegate.identity.ServiceTokens;
import dev.fuzegate.identity.TokenVerifier;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import javax.sql.DataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The executor's two read-only refund services for the broker (Phase 10), behind the same broker
 * service token as dispatch (executor audience, bound to the exact bytes, single use):
 *
 * <ul>
 *   <li><b>Resolution.</b> The executor resolves a refund against the provider under the contract
 *       version it loads itself from the database (never a contract the caller supplies), with the
 *       reviewed resolver: the task pre-check runs first, so an order outside the task never
 *       reaches the provider.
 *   <li><b>Reconciliation lookup.</b> What the provider holds for a committed downstream key:
 *       completed, pending job, failed job, or nothing.
 * </ul>
 *
 * Neither sends anything that changes the provider, so neither is gated by the sensitive dispatch
 * guard (as support.read is not). Answers carry no credential or provider body.
 */
public final class RefundServicesGateway {

  private static final Logger LOG = LoggerFactory.getLogger(RefundServicesGateway.class);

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
  record Enabled(
      TokenVerifier verifier,
      ReplayGuard replayGuard,
      RefundAdapter adapter,
      RefundTargetResolver resolver,
      DataSource dataSource) {}

  private final Optional<Enabled> enabled;
  private final Clock clock;

  RefundServicesGateway(Optional<Enabled> enabled, Clock clock) {
    this.enabled = Objects.requireNonNull(enabled, "enabled");
    this.clock = Objects.requireNonNull(clock, "clock");
  }

  /**
   * A gateway whose adapter reaches the approved payments destination with the executor's own
   * credential and reads committed idempotency records from the executor's database role.
   */
  public static RefundServicesGateway forDestination(
      TokenVerifier verifier,
      ReplayGuard replayGuard,
      ApprovedDestination approved,
      CredentialProvider credentials,
      HostResolver resolver,
      DataSource dataSource,
      Clock clock) {
    RefundAdapter adapter =
        new RefundAdapter(
            new ConstrainedTransport(
                approved,
                Credentials.forTransport(credentials, approved.id()),
                resolver,
                RefundDispatcher.CONNECT_TIMEOUT,
                RefundDispatcher.RESPONSE_TIMEOUT),
            new RegisteredDestination(
                approved.id(), DestinationClass.PAYMENT_PROVIDER, Environment.SANDBOX),
            new JdbcCommittedRecords(dataSource));
    return of(verifier, replayGuard, adapter, dataSource, clock);
  }

  /** A configured gateway (component tests use it directly). */
  public static RefundServicesGateway of(
      TokenVerifier verifier,
      ReplayGuard replayGuard,
      RefundAdapter adapter,
      DataSource dataSource,
      Clock clock) {
    return new RefundServicesGateway(
        Optional.of(
            new Enabled(
                verifier, replayGuard, adapter, new RefundTargetResolver(adapter), dataSource)),
        clock);
  }

  static RefundServicesGateway disabled() {
    return new RefundServicesGateway(Optional.empty(), Clock.systemUTC());
  }

  /** Resolves one refund (see the class comment). */
  public Answer resolve(String bearer, byte[] body) {
    Optional<Answer> refused = authenticate(bearer, body);
    if (refused.isPresent()) {
      return refused.get();
    }
    RefundServices.ResolutionRequest request;
    try {
      request = RefundServices.ResolutionRequest.parse(body);
    } catch (ContractViolation | IllegalArgumentException e) {
      return error(400, "MALFORMED_REQUEST");
    }
    Optional<TaskContract> contract;
    try {
      contract = storedContract(request);
    } catch (SQLException | RuntimeException e) {
      return error(503, "STORE_UNAVAILABLE");
    }
    if (contract.isEmpty()) {
      return error(422, ResolutionRejection.TASK_SCOPE_VIOLATION.name());
    }
    Resolution<ResolvedRefund> resolution =
        enabled
            .orElseThrow()
            .resolver()
            .resolve(contract.get(), request.environment(), request.arguments(), List.of());
    return switch (resolution) {
      case Resolution.Resolved<ResolvedRefund> resolved ->
          new Answer(200, ResolvedRefunds.bytes(resolved.value()));
      case Resolution.Rejected<ResolvedRefund> rejected ->
          rejected.reason() == ResolutionRejection.RESOLUTION_UNAVAILABLE
              ? error(503, rejected.reason().name())
              : error(422, rejected.reason().name());
    };
  }

  /** Looks up what the provider holds for a committed downstream key. */
  public Answer lookup(String bearer, byte[] body) {
    Optional<Answer> refused = authenticate(bearer, body);
    if (refused.isPresent()) {
      return refused.get();
    }
    RefundServices.LookupRequest request;
    try {
      request = RefundServices.LookupRequest.parse(body);
    } catch (ContractViolation | IllegalArgumentException e) {
      return error(400, "MALFORMED_REQUEST");
    }
    RefundAdapter.Receipt receipt =
        enabled.orElseThrow().adapter().findByKey(request.tenant(), request.key());
    RefundServices.LookupAnswer answer =
        switch (receipt) {
          case RefundAdapter.ReceiptFound found ->
              new RefundServices.Completed(
                  found.refundId(), found.order(), found.amount(), found.payment());
          case RefundAdapter.ReceiptPending pending ->
              new RefundServices.Pending(
                  pending.refundId(), pending.jobId(), pending.cancellable(), pending.deadline());
          case RefundAdapter.ReceiptFailed failed -> new RefundServices.Failed(failed.refundId());
          case RefundAdapter.ReceiptAbsent _ -> new RefundServices.Absent();
          case RefundAdapter.ReceiptUnavailable _ -> null;
        };
    if (answer == null) {
      return error(503, "PROVIDER_UNAVAILABLE");
    }
    return new Answer(200, RefundServices.bytes(answer));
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
          enabled.get().verifier(), enabled.get().replayGuard(), bearer, body, clock.instant());
      return Optional.empty();
    } catch (IdentityRejectedException e) {
      LOG.warn("executor refund services rejected a service identity: {}", e.rejection());
      return Optional.of(error(401, "UNAUTHENTICATED"));
    }
  }

  static final int MAX_BYTES = 16 * 1024;

  /** The stored contract version, integrity-checked, only for the named tenant and task. */
  private Optional<TaskContract> storedContract(RefundServices.ResolutionRequest request)
      throws SQLException {
    try (Connection c = enabled.orElseThrow().dataSource().getConnection();
        PreparedStatement s =
            c.prepareStatement(
                "select canonical_body, contract_digest from fuzegate.task_contract_versions"
                    + " where tenant_id = ? and task_id = ? and contract_version = ?")) {
      s.setString(1, request.tenant().value());
      s.setString(2, request.task().value());
      s.setInt(3, Math.toIntExact(request.contractVersion()));
      try (ResultSet rows = s.executeQuery()) {
        if (!rows.next()) {
          return Optional.empty();
        }
        TaskContract contract =
            Contracts.parseTrusted(rows.getBytes(1), TaskContract.SCHEMA, TaskContract::fromFields);
        if (!contract.contractDigest().equals(new Digest(rows.getString(2)))
            || !contract.tenant().equals(request.tenant())
            || !contract.taskId().equals(request.task())
            || contract.contractVersion() != request.contractVersion()) {
          throw new IllegalStateException("stored contract failed integrity checks");
        }
        return Optional.of(contract);
      }
    }
  }

  private static Answer error(int status, String code) {
    return new Answer(
        status,
        CanonicalJson.bytes(new ErrorResponse(code, Optional.empty(), Optional.empty()).toJson()));
  }
}
