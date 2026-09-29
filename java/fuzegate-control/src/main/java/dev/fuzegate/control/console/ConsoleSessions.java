package dev.fuzegate.control.console;

import dev.fuzegate.control.human.VerifiedHuman;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Server-side console sessions (Phase 13, ADR-0019). A session is created only from a verified OIDC
 * token of a mapped human and never outlives what that token itself would allow: it ends at the
 * token's expiry, at the configured absolute lifetime, after the idle timeout, or when the IdP's
 * {@code auth_time} becomes older than the control plane's maximum authentication age. The browser
 * holds only an opaque random session id in an HttpOnly cookie and a separate random CSRF token in
 * memory; neither carries identity or authority, and the map is keyed by the SHA-256 of the id.
 *
 * <p>Sessions live in this process only: a restart logs every console user out (fail closed). A
 * shared session store for several control replicas is Phase 17 work.
 */
public final class ConsoleSessions {

  /**
   * Session limits.
   *
   * @param idle longest time between two requests
   * @param absolute longest session lifetime (also bounded by the token and auth age)
   * @param maxAuthAge the control plane's maximum authentication age (IdP {@code auth_time})
   * @param maxSessions most concurrent sessions in this process
   */
  public record Settings(Duration idle, Duration absolute, Duration maxAuthAge, int maxSessions) {
    public Settings {
      if (idle.isNegative()
          || idle.isZero()
          || idle.compareTo(Duration.ofMinutes(30)) > 0
          || absolute.isNegative()
          || absolute.isZero()
          || absolute.compareTo(Duration.ofHours(8)) > 0
          || maxAuthAge.isNegative()
          || maxAuthAge.isZero()
          || maxSessions < 1
          || maxSessions > 100_000) {
        throw new IllegalArgumentException("FG-CFG-CONSOLE-SESSION: invalid session limits");
      }
    }
  }

  /** One live session. */
  public static final class Session {
    private final VerifiedHuman human;
    private final byte[] csrf;
    private final String csrfToken;
    private final Instant expiresAt;
    private volatile Instant lastSeen;

    Session(VerifiedHuman human, String csrfToken, Instant expiresAt, Instant now) {
      this.human = human;
      this.csrfToken = csrfToken;
      this.csrf = csrfToken.getBytes(StandardCharsets.US_ASCII);
      this.expiresAt = expiresAt;
      this.lastSeen = now;
    }

    /** The verified identity this session was created from (tenant is re-resolved per request). */
    public VerifiedHuman human() {
      return human;
    }

    /** The CSRF token the console must echo on every state-changing request. */
    public String csrfToken() {
      return csrfToken;
    }

    public Instant expiresAt() {
      return expiresAt;
    }

    /** Whether a presented CSRF token matches, compared in constant time. */
    public boolean csrfMatches(String presented) {
      return presented != null
          && MessageDigest.isEqual(csrf, presented.getBytes(StandardCharsets.US_ASCII));
    }
  }

  /**
   * A new session.
   *
   * @param cookieValue the opaque id for the HttpOnly cookie (never logged)
   * @param session the session
   */
  public record Created(String cookieValue, Session session) {}

  /** The process-wide session limit is reached; nothing is evicted to make room. */
  public static final class CapacityException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    CapacityException() {
      super("console session capacity reached");
    }
  }

  private static final Base64.Encoder TOKEN = Base64.getUrlEncoder().withoutPadding();

  private final Settings settings;
  private final SecureRandom random = new SecureRandom();
  private final Map<String, Session> sessions = new ConcurrentHashMap<>();

  public ConsoleSessions(Settings settings) {
    this.settings = settings;
  }

  public Settings settings() {
    return settings;
  }

  /**
   * Creates a session for a verified human, or empty when the token is already too old to use.
   *
   * @throws CapacityException when the session limit is reached
   */
  public Optional<Created> create(VerifiedHuman human, Instant now) {
    if (!fresh(human, now) || !human.expiresAt().isAfter(now)) {
      return Optional.empty();
    }
    if (sessions.size() >= settings.maxSessions()) {
      purge(now);
      if (sessions.size() >= settings.maxSessions()) {
        throw new CapacityException();
      }
    }
    String id = token();
    Instant expiry = now.plus(settings.absolute());
    if (human.expiresAt().isBefore(expiry)) {
      expiry = human.expiresAt();
    }
    Instant authBound = human.authTime().plus(settings.maxAuthAge());
    if (authBound.isBefore(expiry)) {
      expiry = authBound;
    }
    Session session = new Session(human, token(), expiry, now);
    sessions.put(key(id), session);
    return Optional.of(new Created(id, session));
  }

  /** The live session for a cookie value; an expired, idle or stale one is removed. */
  public Optional<Session> find(String cookieValue, Instant now) {
    if (cookieValue == null || cookieValue.isEmpty() || cookieValue.length() > 128) {
      return Optional.empty();
    }
    String key = key(cookieValue);
    Session session = sessions.get(key);
    if (session == null) {
      return Optional.empty();
    }
    if (!now.isBefore(session.expiresAt)
        || now.isAfter(session.lastSeen.plus(settings.idle()))
        || !fresh(session.human, now)) {
      sessions.remove(key, session);
      return Optional.empty();
    }
    session.lastSeen = now;
    return Optional.of(session);
  }

  /** Ends a session (logout, or its identity no longer maps). */
  public void destroy(String cookieValue) {
    if (cookieValue != null && !cookieValue.isEmpty() && cookieValue.length() <= 128) {
      sessions.remove(key(cookieValue));
    }
  }

  /** Live sessions (for tests and capacity checks). */
  public int size() {
    return sessions.size();
  }

  private boolean fresh(VerifiedHuman human, Instant now) {
    return !human.authTime().plus(settings.maxAuthAge()).isBefore(now);
  }

  private void purge(Instant now) {
    sessions
        .entrySet()
        .removeIf(
            e ->
                !now.isBefore(e.getValue().expiresAt)
                    || now.isAfter(e.getValue().lastSeen.plus(settings.idle()))
                    || !fresh(e.getValue().human, now));
  }

  private String token() {
    byte[] bytes = new byte[32];
    random.nextBytes(bytes);
    return TOKEN.encodeToString(bytes);
  }

  private static String key(String cookieValue) {
    try {
      return HexFormat.of()
          .formatHex(
              MessageDigest.getInstance("SHA-256")
                  .digest(cookieValue.getBytes(StandardCharsets.US_ASCII)));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 unavailable", e);
    }
  }
}
