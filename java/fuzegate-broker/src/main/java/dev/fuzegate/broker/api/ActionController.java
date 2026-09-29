package dev.fuzegate.broker.api;

import dev.fuzegate.broker.action.RefundTransaction;
import dev.fuzegate.broker.action.ReplyTransaction;
import dev.fuzegate.broker.identity.AuthenticatedRun;
import dev.fuzegate.broker.read.AccessRecords;
import dev.fuzegate.broker.read.SupportReadService;
import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.action.ActionProposal;
import dev.fuzegate.contracts.action.ActionStatusView;
import dev.fuzegate.contracts.action.ErrorResponse;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.RequestId;
import dev.fuzegate.identity.IdentityRejectedException;
import dev.fuzegate.platform.capacity.Bulkhead;
import dev.fuzegate.platform.metrics.SafeMetrics;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.io.InputStream;
import java.sql.SQLException;
import java.time.Clock;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * The agent-facing API. Order per request: authenticate (verified token + registry; revoked tokens,
 * workloads and ended runs are refused here), admit (per-workload rate limit, then the Phase 17
 * agent capacity partition: bounded in flight and waiting, 503 beyond), bound and strictly parse
 * the proposal, then support.read proceeds to task resolution and the policy decision point.
 * refund.create proceeds to the Phase 10 transaction only when it is configured and the platform's
 * sensitive dispatch guard permits it (never in a running service before Phase 11); otherwise it,
 * like customer.reply, is a recognised contract that is not enabled. {@code GET /v1/actions/{id}}
 * returns the caller's own action status and never a grant. {@code GET /v1/tasks} (Phase 15) lists
 * the tasks trusted infrastructure assigned to the caller's run; it takes no parameter, so a caller
 * cannot name another task. Errors carry stable, sanitized codes only.
 */
@RestController
class ActionController {

  static final String ACTIONS = "/v1/actions";
  static final String ACCESS_RECORD = "/v1/access-records/{recordId}";
  static final String ACTION = "/v1/actions/{actionId}";
  static final String TASKS = "/v1/tasks";

  private static final Logger LOG = LoggerFactory.getLogger(ActionController.class);

  private final BrokerApi api;
  private final Clock clock;

  ActionController(BrokerApi api, Clock clock) {
    this.api = api;
    this.clock = clock;
  }

  @PostMapping(ACTIONS)
  ResponseEntity<byte[]> propose(HttpServletRequest request) throws IOException {
    Optional<BrokerApi.Enabled> enabled = api.enabled();
    if (enabled.isEmpty()) {
      return error(HttpStatus.SERVICE_UNAVAILABLE, "SERVICE_NOT_CONFIGURED", Optional.empty());
    }
    AuthenticatedRun run;
    try {
      run = enabled.get().authenticator().authenticate(bearer(request), clock.instant());
    } catch (IdentityRejectedException e) {
      LOG.warn("broker rejected a workload identity: {}", e.rejection());
      return observed(
          enabled.get(), error(HttpStatus.UNAUTHORIZED, "UNAUTHENTICATED", Optional.empty()));
    } catch (DataAccessException e) {
      return error(HttpStatus.SERVICE_UNAVAILABLE, "SERVICE_UNAVAILABLE", Optional.empty());
    }
    // Cheap checks first: a per-workload rate limit before the body is read, parsed or evaluated.
    if (!enabled.get().admission().admit(run.tenant().value() + "/" + run.workload().value())) {
      enabled
          .get()
          .metrics()
          .increment(SafeMetrics.Metric.AGENT_ADMISSION_REJECTED, "RATE_LIMITED");
      return observed(
          enabled.get(), error(HttpStatus.TOO_MANY_REQUESTS, "RATE_LIMITED", Optional.empty()));
    }
    // Then the agent capacity partition (Phase 17): bounded work in flight, bounded waiting; beyond
    // that the request is refused before anything is read or recorded (fail closed, retry later).
    Optional<Bulkhead.Permit> permit = enabled.get().capacity().tryEnter();
    if (permit.isEmpty()) {
      return overloaded(enabled.get());
    }
    try (Bulkhead.Permit _ = permit.get()) {
      return observed(enabled.get(), admitted(enabled.get(), run, request));
    }
  }

  private ResponseEntity<byte[]> admitted(
      BrokerApi.Enabled admittedApi, AuthenticatedRun run, HttpServletRequest request)
      throws IOException {
    Optional<BrokerApi.Enabled> enabled = Optional.of(admittedApi);
    byte[] body;
    try (InputStream in = request.getInputStream()) {
      body = in.readNBytes(ParseLimits.UNTRUSTED_INPUT.maxBytes() + 1);
    }
    ActionProposal proposal;
    try {
      proposal = ActionProposal.parse(body);
    } catch (ContractViolation e) {
      return ResponseEntity.status(HttpStatus.BAD_REQUEST)
          .contentType(MediaType.APPLICATION_JSON)
          .body(CanonicalJson.bytes(ErrorResponse.of(e).toJson()));
    }

    try {
      Optional<RefundTransaction> refunds =
          enabled
              .get()
              .actions()
              .map(BrokerApi.Actions::transaction)
              .filter(RefundTransaction::permitted);
      if (proposal.operation() == Operation.REFUND_CREATE && refunds.isPresent()) {
        return refund(enabled.get(), refunds.get()::propose, run, proposal);
      }
      // Phase 12: customer.reply through its own transaction, only when configured and permitted.
      Optional<ReplyTransaction> replies =
          enabled
              .get()
              .actions()
              .flatMap(BrokerApi.Actions::replies)
              .filter(ReplyTransaction::permitted);
      if (proposal.operation() == Operation.CUSTOMER_REPLY && replies.isPresent()) {
        return refund(enabled.get(), replies.get()::propose, run, proposal);
      }
      if (proposal.operation() != Operation.SUPPORT_READ) {
        enabled
            .get()
            .records()
            .append(
                new AccessRecords.Entry(
                    run,
                    proposal.operation(),
                    proposal.requestId(),
                    proposal.requestDigest(),
                    Optional.empty(),
                    Optional.empty(),
                    Optional.empty(),
                    Optional.empty(),
                    AccessRecords.Outcome.DENIED,
                    "ACTION_NOT_ENABLED",
                    Optional.empty()),
                clock.instant());
        return error(HttpStatus.FORBIDDEN, "ACTION_NOT_ENABLED", Optional.of(proposal.requestId()));
      }
      SupportReadService.Answer answer = enabled.get().reads().read(run, proposal);
      if (answer.status() == 200) {
        return ResponseEntity.ok()
            .contentType(MediaType.APPLICATION_JSON)
            .body(CanonicalJson.bytes(answer.body().orElseThrow()));
      }
      return error(
          HttpStatus.valueOf(answer.status()),
          answer.code().orElseThrow(),
          Optional.of(proposal.requestId()));
    } catch (DataAccessException e) {
      return error(
          HttpStatus.SERVICE_UNAVAILABLE, "SERVICE_UNAVAILABLE", Optional.of(proposal.requestId()));
    }
  }

  /** A transaction's proposal step (refund.create or customer.reply). */
  @FunctionalInterface
  interface Proposer {
    RefundTransaction.Outcome propose(AuthenticatedRun run, ActionProposal proposal)
        throws SQLException;
  }

  private static ResponseEntity<byte[]> refund(
      BrokerApi.Enabled enabled,
      Proposer transaction,
      AuthenticatedRun run,
      ActionProposal proposal) {
    RefundTransaction.Outcome outcome;
    Optional<ActionStatusView> status;
    try {
      outcome = transaction.propose(run, proposal);
      status =
          outcome.action().isPresent()
              ? enabled.statuses().status(run, outcome.action().get())
              : Optional.empty();
    } catch (SQLException | RuntimeException e) {
      LOG.warn("action transaction failed: {}", e.getClass().getSimpleName());
      return error(
          HttpStatus.SERVICE_UNAVAILABLE, "SERVICE_UNAVAILABLE", Optional.of(proposal.requestId()));
    }
    if (status.isPresent() && outcome.status() < 400) {
      return ResponseEntity.status(outcome.status())
          .contentType(MediaType.APPLICATION_JSON)
          .body(CanonicalJson.bytes(status.get().toJson()));
    }
    if (outcome.status() < 400) {
      // The idempotency scope is the principal and workload, not the run: another run replaying a
      // key names an action this run cannot see. Never answer a success status with an error body.
      return error(HttpStatus.CONFLICT, "IDEMPOTENCY_CONFLICT", Optional.of(proposal.requestId()));
    }
    return error(
        HttpStatus.valueOf(outcome.status()),
        outcome.error().orElse("ACTION_DENIED"),
        Optional.of(proposal.requestId()));
  }

  @GetMapping(ACTION)
  ResponseEntity<byte[]> action(@PathVariable String actionId, HttpServletRequest request) {
    Optional<BrokerApi.Enabled> enabled = api.enabled();
    if (enabled.isEmpty()) {
      return error(HttpStatus.SERVICE_UNAVAILABLE, "SERVICE_NOT_CONFIGURED", Optional.empty());
    }
    AuthenticatedRun run;
    try {
      run = enabled.get().authenticator().authenticate(bearer(request), clock.instant());
    } catch (IdentityRejectedException e) {
      LOG.warn("broker rejected a workload identity: {}", e.rejection());
      return observed(
          enabled.get(), error(HttpStatus.UNAUTHORIZED, "UNAUTHENTICATED", Optional.empty()));
    } catch (DataAccessException e) {
      return error(HttpStatus.SERVICE_UNAVAILABLE, "SERVICE_UNAVAILABLE", Optional.empty());
    }
    if (!actionId.matches("act-[0-9a-f-]{36}")) {
      return error(HttpStatus.NOT_FOUND, "NOT_FOUND", Optional.empty());
    }
    Optional<Bulkhead.Permit> permit = enabled.get().capacity().tryEnter();
    if (permit.isEmpty()) {
      return overloaded(enabled.get());
    }
    try (Bulkhead.Permit _ = permit.get()) {
      return observed(enabled.get(), status(enabled.get(), run, actionId));
    }
  }

  private static ResponseEntity<byte[]> status(
      BrokerApi.Enabled enabled, AuthenticatedRun run, String actionId) {
    Optional<ActionStatusView> status;
    try {
      status = enabled.statuses().status(run, new ActionId(actionId));
    } catch (SQLException | RuntimeException e) {
      return error(HttpStatus.SERVICE_UNAVAILABLE, "SERVICE_UNAVAILABLE", Optional.empty());
    }
    return status
        .map(
            view ->
                ResponseEntity.ok()
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(CanonicalJson.bytes(view.toJson())))
        .orElseGet(() -> error(HttpStatus.NOT_FOUND, "NOT_FOUND", Optional.empty()));
  }

  @GetMapping(TASKS)
  ResponseEntity<byte[]> tasks(HttpServletRequest request) {
    Optional<BrokerApi.Enabled> enabled = api.enabled();
    if (enabled.isEmpty()) {
      return error(HttpStatus.SERVICE_UNAVAILABLE, "SERVICE_NOT_CONFIGURED", Optional.empty());
    }
    AuthenticatedRun run;
    try {
      run = enabled.get().authenticator().authenticate(bearer(request), clock.instant());
    } catch (IdentityRejectedException e) {
      LOG.warn("broker rejected a workload identity: {}", e.rejection());
      return observed(
          enabled.get(), error(HttpStatus.UNAUTHORIZED, "UNAUTHENTICATED", Optional.empty()));
    } catch (DataAccessException e) {
      return error(HttpStatus.SERVICE_UNAVAILABLE, "SERVICE_UNAVAILABLE", Optional.empty());
    }
    Optional<Bulkhead.Permit> permit = enabled.get().capacity().tryEnter();
    if (permit.isEmpty()) {
      return overloaded(enabled.get());
    }
    try (Bulkhead.Permit _ = permit.get()) {
      return observed(
          enabled.get(),
          ResponseEntity.ok()
              .contentType(MediaType.APPLICATION_JSON)
              .body(CanonicalJson.bytes(enabled.get().tasks().assigned(run).toJson())));
    } catch (RuntimeException e) {
      // Includes a stored contract that fails its integrity checks: fail closed, say nothing.
      LOG.warn("assigned-task status failed: {}", e.getClass().getSimpleName());
      return error(HttpStatus.SERVICE_UNAVAILABLE, "SERVICE_UNAVAILABLE", Optional.empty());
    }
  }

  @GetMapping(ACCESS_RECORD)
  ResponseEntity<byte[]> accessRecord(@PathVariable String recordId, HttpServletRequest request) {
    Optional<BrokerApi.Enabled> enabled = api.enabled();
    if (enabled.isEmpty()) {
      return error(HttpStatus.SERVICE_UNAVAILABLE, "SERVICE_NOT_CONFIGURED", Optional.empty());
    }
    AuthenticatedRun run;
    try {
      run = enabled.get().authenticator().authenticate(bearer(request), clock.instant());
    } catch (IdentityRejectedException e) {
      LOG.warn("broker rejected a workload identity: {}", e.rejection());
      return observed(
          enabled.get(), error(HttpStatus.UNAUTHORIZED, "UNAUTHENTICATED", Optional.empty()));
    } catch (DataAccessException e) {
      return error(HttpStatus.SERVICE_UNAVAILABLE, "SERVICE_UNAVAILABLE", Optional.empty());
    }
    if (!recordId.matches("ar-[0-9a-f-]{36}")) {
      return error(HttpStatus.NOT_FOUND, "NOT_FOUND", Optional.empty());
    }
    Optional<JsonObject> record;
    try {
      record = enabled.get().records().find(run, recordId);
    } catch (DataAccessException e) {
      return error(HttpStatus.SERVICE_UNAVAILABLE, "SERVICE_UNAVAILABLE", Optional.empty());
    }
    return record
        .map(
            json ->
                ResponseEntity.ok()
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(CanonicalJson.bytes(json)))
        .orElseGet(() -> error(HttpStatus.NOT_FOUND, "NOT_FOUND", Optional.empty()));
  }

  /** Refused by the agent capacity partition: 503, retry later; nothing was read or recorded. */
  private static ResponseEntity<byte[]> overloaded(BrokerApi.Enabled enabled) {
    enabled.metrics().increment(SafeMetrics.Metric.AGENT_ADMISSION_REJECTED, "OVERLOADED");
    enabled.metrics().increment(SafeMetrics.Metric.AGENT_REQUESTS, "503");
    return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
        .header("Retry-After", "1")
        .contentType(MediaType.APPLICATION_JSON)
        .body(
            CanonicalJson.bytes(
                new ErrorResponse("SERVICE_UNAVAILABLE", Optional.empty(), Optional.empty())
                    .toJson()));
  }

  private static final java.util.regex.Pattern CODE =
      java.util.regex.Pattern.compile("\"error_code\":\"([A-Z][A-Z0-9_]{1,63})\"");

  /**
   * Counts the answer by status class and, for a refusal, by its catalogue code. Only fixed values
   * reach the metrics: anything outside the catalogue is recorded as OTHER.
   */
  private static ResponseEntity<byte[]> observed(
      BrokerApi.Enabled enabled, ResponseEntity<byte[]> response) {
    int status = response.getStatusCode().value();
    String bucket =
        status < 300
            ? "2XX"
            : switch (status) {
              case 400, 401, 403, 404, 409, 429, 503 -> Integer.toString(status);
              default -> status >= 500 ? "5XX" : "OTHER_4XX";
            };
    enabled.metrics().increment(SafeMetrics.Metric.AGENT_REQUESTS, bucket);
    if ((status == 403 || status == 409) && response.getBody() != null) {
      java.util.regex.Matcher m =
          CODE.matcher(new String(response.getBody(), java.nio.charset.StandardCharsets.UTF_8));
      enabled
          .metrics()
          .increment(SafeMetrics.Metric.AGENT_DENIALS, m.find() ? m.group(1) : "OTHER");
    }
    return response;
  }

  private static String bearer(HttpServletRequest request) {
    String authorization = request.getHeader("Authorization");
    if (authorization == null || !authorization.startsWith("Bearer ")) {
      return null;
    }
    return authorization.substring("Bearer ".length());
  }

  private static ResponseEntity<byte[]> error(
      HttpStatus status, String code, Optional<RequestId> requestId) {
    return ResponseEntity.status(status)
        .contentType(MediaType.APPLICATION_JSON)
        .body(CanonicalJson.bytes(new ErrorResponse(code, Optional.empty(), requestId).toJson()));
  }
}
