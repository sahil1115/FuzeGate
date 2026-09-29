package dev.fuzegate.executor.dispatch;

import dev.fuzegate.contracts.dispatch.DispatchOrder;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.io.InputStream;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * The executor's dispatch route for the broker (Phase 8). It refuses every request while the
 * platform dispatch guard is closed, which it is until Phases 10 and 11 pass; public sensitive
 * dispatch stays disabled. Answers carry a stable code or a bounded, sanitized receipt only.
 */
@RestController
class DispatchController {

  static final String PATH = "/internal/v1/dispatch";

  private final DispatchGateway gateway;

  DispatchController(DispatchGateway gateway) {
    this.gateway = gateway;
  }

  @PostMapping(PATH)
  ResponseEntity<byte[]> dispatch(HttpServletRequest request) throws IOException {
    byte[] body;
    try (InputStream in = request.getInputStream()) {
      body = in.readNBytes(DispatchOrder.LIMITS.maxBytes() + 1);
    }
    return respond(gateway.handle(bearer(request.getHeader("Authorization")), body));
  }

  static ResponseEntity<byte[]> respond(DispatchResult result) {
    return ResponseEntity.status(HttpStatus.valueOf(DispatchResponses.status(result)))
        .contentType(MediaType.APPLICATION_JSON)
        .body(DispatchResponses.body(result));
  }

  private static String bearer(String authorization) {
    if (authorization == null || !authorization.startsWith("Bearer ")) {
      return null;
    }
    return authorization.substring("Bearer ".length());
  }
}
