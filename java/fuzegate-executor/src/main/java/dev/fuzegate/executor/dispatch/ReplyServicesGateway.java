package dev.fuzegate.executor.dispatch;

import dev.fuzegate.adapters.reply.ReplyResolver;
import dev.fuzegate.adapters.reply.ReplySinkAdapter;
import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.action.ErrorResponse;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.domain.execution.ReplyServices;
import dev.fuzegate.domain.resolution.ResolutionRejection;
import dev.fuzegate.identity.IdentityRejectedException;
import dev.fuzegate.identity.ReplayGuard;
import dev.fuzegate.identity.ServiceTokens;
import dev.fuzegate.identity.TokenVerifier;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.util.Objects;
import java.util.Optional;
import javax.sql.DataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The executor's two read-only reply services for the broker (Phase 12), behind the same broker
 * service token as dispatch:
 *
 * <ul>
 *   <li><b>Resolution.</b> A {@code customer.reply} resolved under the contract version the
 *       executor loads itself: the ticket's own customer as recipient, the in-scope orders and a
 *       descriptor of each typed reference (never its value, never an address).
 *   <li><b>Reconciliation lookup.</b> Whether the sink holds a reply for a committed key.
 * </ul>
 *
 * Neither changes anything at the sink, so neither is gated by the dispatch guard.
 */
public final class ReplyServicesGateway {

  private static final Logger LOG = LoggerFactory.getLogger(ReplyServicesGateway.class);

  static final int MAX_BYTES = 16 * 1024;

  /** Wiring of a configured gateway. */
  record Enabled(
      TokenVerifier verifier,
      ReplayGuard replayGuard,
      ReplyDispatcher dispatcher,
      DataSource data) {}

  private final Optional<Enabled> enabled;
  private final Clock clock;

  ReplyServicesGateway(Optional<Enabled> enabled, Clock clock) {
    this.enabled = Objects.requireNonNull(enabled, "enabled");
    this.clock = Objects.requireNonNull(clock, "clock");
  }

  /** A gateway over a reply dispatcher's resolver and sink adapter (component tests use it). */
  public static ReplyServicesGateway of(
      TokenVerifier verifier,
      ReplayGuard replayGuard,
      ReplyDispatcher dispatcher,
      DataSource dataSource,
      Clock clock) {
    return new ReplyServicesGateway(
        Optional.of(new Enabled(verifier, replayGuard, dispatcher, dataSource)), clock);
  }

  static ReplyServicesGateway disabled() {
    return new ReplyServicesGateway(Optional.empty(), Clock.systemUTC());
  }

  /** Resolves one reply. */
  public RefundServicesGateway.Answer resolve(String bearer, byte[] body) {
    Optional<RefundServicesGateway.Answer> refused = authenticate(bearer, body);
    if (refused.isPresent()) {
      return refused.get();
    }
    ReplyServices.ResolutionRequest request;
    try {
      request = ReplyServices.ResolutionRequest.parse(body);
    } catch (ContractViolation | IllegalArgumentException e) {
      return error(400, "MALFORMED_REQUEST");
    }
    Optional<TaskContract> contract;
    try {
      contract = storedContract(enabled.orElseThrow().data(), request);
    } catch (SQLException | RuntimeException e) {
      return error(503, "STORE_UNAVAILABLE");
    }
    if (contract.isEmpty()) {
      return error(422, ResolutionRejection.TASK_SCOPE_VIOLATION.name());
    }
    ReplyResolver.Outcome outcome =
        enabled
            .orElseThrow()
            .dispatcher()
            .resolver()
            .resolve(
                contract.get(),
                request.environment(),
                request.run(),
                request.arguments(),
                clock.instant());
    return switch (outcome) {
      case ReplyResolver.Resolved r -> new RefundServicesGateway.Answer(200, r.reply().bytes());
      case ReplyResolver.ScopeRejected r ->
          r.reason() == ResolutionRejection.RESOLUTION_UNAVAILABLE
              ? error(503, r.reason().name())
              : error(422, r.reason().name());
      case ReplyResolver.ReleaseRejected r -> error(422, r.reason().name());
    };
  }

  /** Looks up what the sink holds for a committed downstream key. */
  public RefundServicesGateway.Answer lookup(String bearer, byte[] body) {
    Optional<RefundServicesGateway.Answer> refused = authenticate(bearer, body);
    if (refused.isPresent()) {
      return refused.get();
    }
    ReplyServices.LookupRequest request;
    try {
      request = ReplyServices.LookupRequest.parse(body);
    } catch (ContractViolation | IllegalArgumentException e) {
      return error(400, "MALFORMED_REQUEST");
    }
    ReplySinkAdapter.Receipt receipt =
        enabled.orElseThrow().dispatcher().adapter().findByKey(request.tenant(), request.key());
    return switch (receipt) {
      case ReplySinkAdapter.ReceiptFound f ->
          new RefundServicesGateway.Answer(
              200,
              ReplyServices.answerBytes(
                  new ReplyServices.Delivered(f.reply(), f.ticket(), f.bytes())));
      case ReplySinkAdapter.ReceiptAbsent _ ->
          new RefundServicesGateway.Answer(
              200, ReplyServices.answerBytes(new ReplyServices.Absent()));
      case ReplySinkAdapter.ReceiptUnavailable _ -> error(503, "PROVIDER_UNAVAILABLE");
    };
  }

  private Optional<RefundServicesGateway.Answer> authenticate(String bearer, byte[] body) {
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
      LOG.warn("executor reply services rejected a service identity: {}", e.rejection());
      return Optional.of(error(401, "UNAUTHENTICATED"));
    }
  }

  /** The stored contract version, integrity-checked, only for the named tenant and task. */
  static Optional<TaskContract> storedContract(
      DataSource dataSource, ReplyServices.ResolutionRequest request) throws SQLException {
    try (Connection c = dataSource.getConnection();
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

  private static RefundServicesGateway.Answer error(int status, String code) {
    return new RefundServicesGateway.Answer(
        status,
        CanonicalJson.bytes(new ErrorResponse(code, Optional.empty(), Optional.empty()).toJson()));
  }
}
