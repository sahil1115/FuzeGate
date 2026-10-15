package dev.fuzegate.control.api;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.control.approval.ApprovalService;
import dev.fuzegate.control.approval.ControlRejectedException;
import dev.fuzegate.domain.approval.ApprovalOpenings;
import dev.fuzegate.domain.approval.ReplyApprovalOpenings;
import dev.fuzegate.identity.IdentityRejectedException;
import dev.fuzegate.identity.ServiceTokens;
import dev.fuzegate.identity.TokenProfile;
import dev.fuzegate.identity.VerifiedToken;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.io.InputStream;
import java.time.Clock;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * The broker's route into the control plane (Phase 10): opening an exact-action approval request
 * with {@link ApprovalService#open}. Only a broker service token for the control audience, bound to
 * these exact bytes and used once, is accepted; human and workload tokens are not. The control
 * service computes the requirement, the trusted preview and its digest itself. The answer is the
 * request id only; nothing here issues, returns or reveals a grant.
 */
@RestController
class InternalApprovalController {

  static final String PATH = "/internal/v1/approval-requests";

  /** Phase 12: the same route for a {@code customer.reply}, with its reply resolution. */
  static final String REPLY_PATH = "/internal/v1/reply-approval-requests";

  private static final Logger LOG = LoggerFactory.getLogger(InternalApprovalController.class);

  private final ControlApi api;
  private final Clock clock;

  InternalApprovalController(ControlApi api, Clock clock) {
    this.api = api;
    this.clock = clock;
  }

  @PostMapping(PATH)
  ResponseEntity<byte[]> open(HttpServletRequest request) throws IOException {
    Optional<ControlApi.Brokers> brokers = api.enabled().flatMap(ControlApi.Enabled::brokers);
    if (brokers.isEmpty()) {
      return error(HttpStatus.SERVICE_UNAVAILABLE, "SERVICE_NOT_CONFIGURED");
    }
    byte[] body;
    try (InputStream in = request.getInputStream()) {
      body = in.readNBytes(ApprovalOpenings.LIMITS.maxBytes() + 1);
    }
    if (body.length > ApprovalOpenings.LIMITS.maxBytes()) {
      return error(HttpStatus.CONTENT_TOO_LARGE, "DOCUMENT_TOO_LARGE");
    }
    String authorization = request.getHeader("Authorization");
    String bearer =
        authorization != null && authorization.startsWith("Bearer ")
            ? authorization.substring("Bearer ".length())
            : null;
    VerifiedToken verified;
    try {
      verified =
          ServiceTokens.verifyBound(
              brokers.get().verifier(),
              bearer,
              body,
              clock.instant(),
              ServiceTokens.BROKER_SUBJECT);
    } catch (IdentityRejectedException e) {
      LOG.warn("control rejected a service identity: {}", e.rejection());
      return error(HttpStatus.UNAUTHORIZED, "UNAUTHENTICATED");
    }
    // D-G3-01: single use is recorded and committed in the database before any business work.
    Optional<ResponseEntity<byte[]>> refused =
        TokenRefusals.consume(
            api.enabled().orElseThrow().tokens(),
            verified,
            TokenProfile.SERVICE_TYPE,
            "broker service");
    if (refused.isPresent()) {
      return refused.get();
    }
    ApprovalOpenings opening;
    try {
      opening = ApprovalOpenings.parse(body);
    } catch (ContractViolation | IllegalArgumentException e) {
      return error(HttpStatus.BAD_REQUEST, "MALFORMED_REQUEST");
    }
    try {
      ApprovalService.Opened opened =
          api.enabled()
              .orElseThrow()
              .approvals()
              .open(
                  new ApprovalService.OpenRequest(
                      opening.envelope(),
                      opening.action(),
                      opening.refund(),
                      opening.decision(),
                      opening.rationale()));
      return ResponseEntity.ok()
          .contentType(MediaType.APPLICATION_JSON)
          .body(
              CanonicalJson.bytes(
                  JsonObject.builder()
                      .put("approval_id", opened.approvalId())
                      .put("deduplicated", opened.deduplicated())
                      .build()));
    } catch (ControlRejectedException e) {
      return error(HttpStatus.valueOf(e.rejection().status()), e.rejection().name());
    } catch (DataAccessException | IllegalStateException e) {
      return error(HttpStatus.SERVICE_UNAVAILABLE, "SERVICE_UNAVAILABLE");
    }
  }

  @PostMapping(REPLY_PATH)
  ResponseEntity<byte[]> openReply(HttpServletRequest request) throws IOException {
    Optional<ControlApi.Brokers> brokers = api.enabled().flatMap(ControlApi.Enabled::brokers);
    if (brokers.isEmpty()) {
      return error(HttpStatus.SERVICE_UNAVAILABLE, "SERVICE_NOT_CONFIGURED");
    }
    byte[] body;
    try (InputStream in = request.getInputStream()) {
      body = in.readNBytes(ReplyApprovalOpenings.LIMITS.maxBytes() + 1);
    }
    if (body.length > ReplyApprovalOpenings.LIMITS.maxBytes()) {
      return error(HttpStatus.CONTENT_TOO_LARGE, "DOCUMENT_TOO_LARGE");
    }
    String authorization = request.getHeader("Authorization");
    String bearer =
        authorization != null && authorization.startsWith("Bearer ")
            ? authorization.substring("Bearer ".length())
            : null;
    VerifiedToken verified;
    try {
      verified =
          ServiceTokens.verifyBound(
              brokers.get().verifier(),
              bearer,
              body,
              clock.instant(),
              ServiceTokens.BROKER_SUBJECT);
    } catch (IdentityRejectedException e) {
      LOG.warn("control rejected a service identity: {}", e.rejection());
      return error(HttpStatus.UNAUTHORIZED, "UNAUTHENTICATED");
    }
    // D-G3-01: single use is recorded and committed in the database before any business work.
    Optional<ResponseEntity<byte[]>> refused =
        TokenRefusals.consume(
            api.enabled().orElseThrow().tokens(),
            verified,
            TokenProfile.SERVICE_TYPE,
            "broker service");
    if (refused.isPresent()) {
      return refused.get();
    }
    ReplyApprovalOpenings opening;
    try {
      opening = ReplyApprovalOpenings.parse(body);
    } catch (ContractViolation | IllegalArgumentException e) {
      return error(HttpStatus.BAD_REQUEST, "MALFORMED_REQUEST");
    }
    try {
      ApprovalService.Opened opened =
          api.enabled()
              .orElseThrow()
              .approvals()
              .openReply(
                  new ApprovalService.ReplyOpenRequest(
                      opening.envelope(),
                      opening.action(),
                      opening.reply(),
                      opening.decision(),
                      opening.rationale()));
      return ResponseEntity.ok()
          .contentType(MediaType.APPLICATION_JSON)
          .body(
              CanonicalJson.bytes(
                  JsonObject.builder()
                      .put("approval_id", opened.approvalId())
                      .put("deduplicated", opened.deduplicated())
                      .build()));
    } catch (ControlRejectedException e) {
      return error(HttpStatus.valueOf(e.rejection().status()), e.rejection().name());
    } catch (DataAccessException | IllegalStateException e) {
      return error(HttpStatus.SERVICE_UNAVAILABLE, "SERVICE_UNAVAILABLE");
    }
  }

  private static ResponseEntity<byte[]> error(HttpStatus status, String code) {
    return ResponseEntity.status(status)
        .contentType(MediaType.APPLICATION_JSON)
        .body(CanonicalJson.bytes(JsonObject.builder().put("error", code).build()));
  }
}
