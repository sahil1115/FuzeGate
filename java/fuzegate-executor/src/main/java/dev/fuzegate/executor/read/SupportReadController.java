package dev.fuzegate.executor.read;

import dev.fuzegate.adapters.support.SupportReadAdapter;
import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.action.ErrorResponse;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.read.SupportReadEnvelope;
import dev.fuzegate.identity.IdentityRejectedException;
import dev.fuzegate.identity.ServiceTokens;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.io.InputStream;
import java.time.Clock;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * The executor's only application route in Phase 3: one support.read on behalf of the broker. It
 * accepts only a broker service token (executor audience, bound to this exact body, single use);
 * workload tokens, other audiences and unauthenticated calls are refused before anything is read.
 */
@RestController
class SupportReadController {

  static final String PATH = "/internal/v1/support-read";
  private static final Logger LOG = LoggerFactory.getLogger(SupportReadController.class);

  private final SupportReadGateway gateway;
  private final Clock clock;

  SupportReadController(SupportReadGateway gateway, Clock clock) {
    this.gateway = gateway;
    this.clock = clock;
  }

  @PostMapping(PATH)
  ResponseEntity<byte[]> read(HttpServletRequest request) throws IOException {
    Optional<SupportReadGateway.Enabled> enabled = gateway.enabled();
    if (enabled.isEmpty()) {
      return error(HttpStatus.SERVICE_UNAVAILABLE, "READ_PATH_NOT_CONFIGURED");
    }
    byte[] body;
    try (InputStream in = request.getInputStream()) {
      body = in.readNBytes(SupportReadEnvelope.LIMITS.maxBytes() + 1);
    }
    if (body.length > SupportReadEnvelope.LIMITS.maxBytes()) {
      return error(HttpStatus.CONTENT_TOO_LARGE, "DOCUMENT_TOO_LARGE");
    }
    String token = bearer(request.getHeader("Authorization"));
    try {
      ServiceTokens.verify(
          enabled.get().verifier(), enabled.get().replayGuard(), token, body, clock.instant());
    } catch (IdentityRejectedException e) {
      LOG.warn("executor rejected a service identity: {}", e.rejection());
      return error(HttpStatus.UNAUTHORIZED, "UNAUTHENTICATED");
    }
    SupportReadEnvelope envelope;
    try {
      envelope = SupportReadEnvelope.parse(body);
    } catch (ContractViolation e) {
      return error(HttpStatus.BAD_REQUEST, e.code().name());
    }
    SupportReadAdapter.Outcome outcome =
        enabled.get().adapter().read(envelope, gateway.issuer(envelope));
    return switch (outcome) {
      case SupportReadAdapter.Served served ->
          ResponseEntity.ok()
              .contentType(MediaType.APPLICATION_JSON)
              .body(CanonicalJson.bytes(served.data().toJson()));
      case SupportReadAdapter.NotFound notFound ->
          error(HttpStatus.NOT_FOUND, "RESOURCE_NOT_FOUND");
      case SupportReadAdapter.Failed failed -> {
        LOG.warn("support.read failed closed: {}", failed.reason());
        yield error(HttpStatus.BAD_GATEWAY, failed.reason());
      }
    };
  }

  private static String bearer(String authorization) {
    if (authorization == null || !authorization.startsWith("Bearer ")) {
      return null;
    }
    return authorization.substring("Bearer ".length());
  }

  static ResponseEntity<byte[]> error(HttpStatus status, String code) {
    return ResponseEntity.status(status)
        .contentType(MediaType.APPLICATION_JSON)
        .body(
            CanonicalJson.bytes(
                new ErrorResponse(code, Optional.empty(), Optional.empty()).toJson()));
  }
}
