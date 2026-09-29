package dev.fuzegate.provider;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Authenticates every provider API request with a bearer API key, compared by SHA-256 hash in
 * constant time. The executor key may read support data and create refunds; the audit key may only
 * read the logs. Every rejected request is still written to the access log. The executor key is the
 * latest rotation the executor made (Phase 11), else the configured one: after a rotation the old
 * key is refused at once.
 */
public final class CredentialFilter extends OncePerRequestFilter {

  static final String ATTRIBUTE = "provider.credential";
  static final String EXECUTOR = "executor";
  static final String AUDIT = "audit";

  private static final String API_PREFIX = "/provider/";
  private static final String AUDIT_PREFIX = "/provider/v1/audit/";
  private static final int MAX_AUTHORIZATION_CHARS = 512;

  private final byte[] executorHash;
  private final byte[] auditHash;
  private final AccessLog accessLog;

  CredentialFilter(ProviderProperties properties, AccessLog accessLog) {
    this.executorHash = HexFormat.of().parseHex(properties.executorKeySha256());
    this.auditHash = HexFormat.of().parseHex(properties.auditKeySha256());
    this.accessLog = accessLog;
  }

  @Override
  protected boolean shouldNotFilter(HttpServletRequest request) {
    return !request.getRequestURI().startsWith(API_PREFIX);
  }

  @Override
  protected void doFilterInternal(
      HttpServletRequest request, HttpServletResponse response, FilterChain chain)
      throws ServletException, IOException {
    String credential = identify(request.getHeader("Authorization"));
    boolean auditPath = request.getRequestURI().startsWith(AUDIT_PREFIX);
    if (credential == null) {
      accessLog.record("none", request.getMethod(), null, "API", null, "UNAUTHENTICATED", 0);
      response.sendError(HttpServletResponse.SC_UNAUTHORIZED);
      return;
    }
    if (auditPath != AUDIT.equals(credential)) {
      accessLog.record(credential, request.getMethod(), null, "API", null, "FORBIDDEN", 0);
      response.sendError(HttpServletResponse.SC_FORBIDDEN);
      return;
    }
    request.setAttribute(ATTRIBUTE, credential);
    chain.doFilter(request, response);
  }

  private String identify(String authorization) {
    if (authorization == null
        || authorization.length() > MAX_AUTHORIZATION_CHARS
        || !authorization.startsWith("Bearer ")) {
      return null;
    }
    byte[] presented = sha256(authorization.substring("Bearer ".length()));
    byte[] executor =
        accessLog.rotatedExecutorKey().map(HexFormat.of()::parseHex).orElse(executorHash);
    if (MessageDigest.isEqual(presented, executor)) {
      return EXECUTOR;
    }
    if (MessageDigest.isEqual(presented, auditHash)) {
      return AUDIT;
    }
    return null;
  }

  static byte[] sha256(String value) {
    try {
      return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 unavailable", e);
    }
  }
}
