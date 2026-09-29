package dev.fuzegate.executor.containment;

import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.io.InputStream;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * The executor's containment routes for the supervisor (Phase 11); see {@link ContainmentGateway}.
 */
@RestController
class ContainmentController {

  static final String JOB_CANCELLATION = "/internal/v1/containment/job-cancellation";
  static final String CREDENTIAL_ROTATION = "/internal/v1/containment/credential-rotation";

  private final ContainmentGateway gateway;

  ContainmentController(ContainmentGateway gateway) {
    this.gateway = gateway;
  }

  @PostMapping(JOB_CANCELLATION)
  ResponseEntity<byte[]> cancel(HttpServletRequest request) throws IOException {
    return respond(gateway.cancelJob(bearer(request), body(request)));
  }

  @PostMapping(CREDENTIAL_ROTATION)
  ResponseEntity<byte[]> rotate(HttpServletRequest request) throws IOException {
    return respond(gateway.rotateCredential(bearer(request), body(request)));
  }

  private static byte[] body(HttpServletRequest request) throws IOException {
    try (InputStream in = request.getInputStream()) {
      return in.readNBytes(ContainmentGateway.MAX_BYTES + 1);
    }
  }

  private static ResponseEntity<byte[]> respond(ContainmentGateway.Answer answer) {
    return ResponseEntity.status(HttpStatus.valueOf(answer.status()))
        .contentType(MediaType.APPLICATION_JSON)
        .body(answer.body());
  }

  private static String bearer(HttpServletRequest request) {
    String authorization = request.getHeader("Authorization");
    if (authorization == null || !authorization.startsWith("Bearer ")) {
      return null;
    }
    return authorization.substring("Bearer ".length());
  }
}
