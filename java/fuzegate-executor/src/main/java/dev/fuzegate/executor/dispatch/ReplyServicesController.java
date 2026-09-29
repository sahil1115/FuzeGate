package dev.fuzegate.executor.dispatch;

import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.io.InputStream;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * The executor's read-only reply routes for the broker (Phase 12): trusted resolution and
 * reconciliation lookup by the committed key. See {@link ReplyServicesGateway}.
 */
@RestController
class ReplyServicesController {

  static final String RESOLUTION = "/internal/v1/reply-resolution";
  static final String LOOKUP = "/internal/v1/reply-lookup";

  private final ReplyServicesGateway gateway;

  ReplyServicesController(ReplyServicesGateway gateway) {
    this.gateway = gateway;
  }

  @PostMapping(RESOLUTION)
  ResponseEntity<byte[]> resolve(HttpServletRequest request) throws IOException {
    return respond(gateway.resolve(bearer(request), body(request)));
  }

  @PostMapping(LOOKUP)
  ResponseEntity<byte[]> lookup(HttpServletRequest request) throws IOException {
    return respond(gateway.lookup(bearer(request), body(request)));
  }

  private static byte[] body(HttpServletRequest request) throws IOException {
    try (InputStream in = request.getInputStream()) {
      return in.readNBytes(ReplyServicesGateway.MAX_BYTES + 1);
    }
  }

  private static ResponseEntity<byte[]> respond(RefundServicesGateway.Answer answer) {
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
