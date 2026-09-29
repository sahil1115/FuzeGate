package dev.fuzegate.provider;

import jakarta.servlet.http.HttpServletRequest;
import java.util.Map;
import java.util.regex.Pattern;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.json.JsonMapper;

/**
 * The provider's containment operations (TEST FIXTURE, Phase 11), reachable with the executor key
 * only: cancelling a pending job by its id, and replacing the executor key. Every request is
 * written to the access log, so tests can tell what the provider actually received.
 */
@RestController
class ContainmentController {

  private static final Pattern ID = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,127}");
  private static final Pattern SHA256_HEX = Pattern.compile("[0-9a-f]{64}");

  private final AccessLog accessLog;
  private final JsonMapper json;

  ContainmentController(AccessLog accessLog, JsonMapper json) {
    this.accessLog = accessLog;
    this.json = json;
  }

  /** 200 cancelled; 409 NOT_CANCELLABLE or ALREADY_SETTLED; 404 no such job for this tenant. */
  @PostMapping("/provider/v1/tenants/{tenant}/refund-jobs/{jobId}/cancellation")
  @Transactional
  ResponseEntity<byte[]> cancel(
      @PathVariable String tenant, @PathVariable String jobId, HttpServletRequest request) {
    if (!ID.matcher(tenant).matches() || !ID.matcher(jobId).matches()) {
      return answer(request, tenant, jobId, "BAD_REQUEST", HttpStatus.BAD_REQUEST);
    }
    return switch (accessLog.cancelJob(tenant, jobId)) {
      case CANCELLED -> answer(request, tenant, jobId, "CANCELLED", HttpStatus.OK);
      case NOT_CANCELLABLE ->
          answer(request, tenant, jobId, "NOT_CANCELLABLE", HttpStatus.CONFLICT);
      case ALREADY_SETTLED ->
          answer(request, tenant, jobId, "ALREADY_SETTLED", HttpStatus.CONFLICT);
      case NOT_FOUND -> answer(request, tenant, jobId, "NOT_FOUND", HttpStatus.NOT_FOUND);
    };
  }

  /** Replaces the executor key with the one whose SHA-256 is given; 204 when replaced. */
  @PostMapping("/provider/v1/credentials/rotation")
  ResponseEntity<byte[]> rotate(
      @RequestHeader(name = "Replacement-Key-Sha256", required = false) String digest,
      HttpServletRequest request) {
    if (digest == null || !SHA256_HEX.matcher(digest).matches()) {
      return answer(request, null, "rotation", "BAD_REQUEST", HttpStatus.BAD_REQUEST);
    }
    accessLog.rotateExecutorKey(digest);
    accessLog.record(
        (String) request.getAttribute(CredentialFilter.ATTRIBUTE),
        request.getMethod(),
        null,
        "CREDENTIAL",
        "rotation",
        "ROTATED",
        0);
    return ResponseEntity.noContent().build();
  }

  /** 204 when the presented executor key is the current one (the filter already checked it). */
  @GetMapping("/provider/v1/credentials/self")
  ResponseEntity<byte[]> self(HttpServletRequest request) {
    accessLog.record(
        (String) request.getAttribute(CredentialFilter.ATTRIBUTE),
        request.getMethod(),
        null,
        "CREDENTIAL",
        "self",
        "ACCEPTED",
        0);
    return ResponseEntity.noContent().build();
  }

  private ResponseEntity<byte[]> answer(
      HttpServletRequest request, String tenant, String jobId, String code, HttpStatus status) {
    byte[] body = json.writeValueAsBytes(Map.of("code", code));
    accessLog.record(
        (String) request.getAttribute(CredentialFilter.ATTRIBUTE),
        request.getMethod(),
        tenant,
        "JOB",
        jobId,
        code,
        body.length);
    return ResponseEntity.status(status).contentType(MediaType.APPLICATION_JSON).body(body);
  }
}
