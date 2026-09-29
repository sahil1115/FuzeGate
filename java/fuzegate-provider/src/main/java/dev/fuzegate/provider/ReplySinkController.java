package dev.fuzegate.provider;

import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;
import javax.sql.DataSource;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.json.JsonMapper;

/**
 * The synthetic customer-reply sink (TEST FIXTURE, Phase 12). It delivers nothing anywhere: a
 * "delivered" reply is a row in {@code provider.replies}, which tests read as the independent
 * record of exactly which bytes left FuzeGate. The provider itself enforces:
 *
 * <ul>
 *   <li>the recipient is the ticket's own customer and the channel that customer's registered one
 *       (the request only states which customer it expects; a mismatch is refused, 409);
 *   <li>{@code If-Match} must carry the ticket's version and {@code recipient_version} the
 *       customer's contact version (412 otherwise; 428 without If-Match);
 *   <li>a plain UTF-8 text body of 1 to 8192 bytes (415/413 otherwise);
 *   <li>{@code Idempotency-Key}: the same key and body replays; the same key with another body is
 *       refused (422); {@code Request-Deadline} past: refused before any effect (409).
 * </ul>
 */
@RestController
class ReplySinkController {

  private static final Pattern ID = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,127}");
  static final int MAX_BODY = 8192;

  private final JdbcTemplate jdbc;
  private final AccessLog accessLog;
  private final JsonMapper json;

  ReplySinkController(DataSource dataSource, AccessLog accessLog, JsonMapper json) {
    this.jdbc = new JdbcTemplate(dataSource);
    this.accessLog = accessLog;
    this.json = json;
  }

  @PostMapping("/provider/v1/tenants/{tenant}/tickets/{ticket}/replies")
  @Transactional
  ResponseEntity<byte[]> reply(
      @PathVariable String tenant,
      @PathVariable String ticket,
      @RequestParam(name = "recipient", required = false) String recipient,
      @RequestParam(name = "recipient_version", required = false) String recipientVersion,
      @RequestHeader(name = "Idempotency-Key", required = false) String idempotencyKey,
      @RequestHeader(name = "If-Match", required = false) String ifMatch,
      @RequestHeader(name = "Request-Deadline", required = false) String deadline,
      @RequestHeader(name = "Content-Type", required = false) String contentType,
      HttpServletRequest request)
      throws IOException {
    Optional<Instant> latestStart = deadline(deadline);
    if (!valid(tenant, ticket, recipient, recipientVersion, idempotencyKey)
        || (deadline != null && latestStart.isEmpty())) {
      return code(request, tenant, ticket, "BAD_REQUEST", HttpStatus.BAD_REQUEST);
    }
    if (contentType == null
        || !contentType.replace(" ", "").equalsIgnoreCase("text/plain;charset=utf-8")) {
      return code(
          request, tenant, ticket, "UNSUPPORTED_CONTENT", HttpStatus.UNSUPPORTED_MEDIA_TYPE);
    }
    byte[] raw;
    try (InputStream in = request.getInputStream()) {
      raw = in.readNBytes(MAX_BODY + 1);
    }
    if (raw.length == 0 || raw.length > MAX_BODY) {
      return code(request, tenant, ticket, "BODY_SIZE", HttpStatus.CONTENT_TOO_LARGE);
    }
    String text;
    try {
      text =
          StandardCharsets.UTF_8
              .newDecoder()
              .onMalformedInput(CodingErrorAction.REPORT)
              .onUnmappableCharacter(CodingErrorAction.REPORT)
              .decode(java.nio.ByteBuffer.wrap(raw))
              .toString();
    } catch (CharacterCodingException e) {
      return code(request, tenant, ticket, "BODY_ENCODING", HttpStatus.BAD_REQUEST);
    }
    jdbc.queryForList(
        "select pg_advisory_xact_lock(hashtext(?))", "reply-key:" + tenant + ":" + idempotencyKey);
    String fingerprint = ticket + "|" + recipient + "|" + sha256(raw);
    List<Map<String, Object>> existing =
        jdbc.queryForList(
            "select reply_id, ticket_id, bytes, fingerprint from provider.replies"
                + " where tenant_id = ? and idempotency_key = ?",
            tenant,
            idempotencyKey);
    if (!existing.isEmpty()) {
      if (!fingerprint.equals(existing.get(0).get("fingerprint"))) {
        return code(
            request, tenant, ticket, "IDEMPOTENCY_KEY_REUSED", HttpStatus.UNPROCESSABLE_CONTENT);
      }
      return answer(request, tenant, ticket, existing.get(0), "REPLAYED", HttpStatus.OK);
    }
    if (latestStart.isPresent() && Instant.now().isAfter(latestStart.get())) {
      return code(request, tenant, ticket, "DEADLINE_EXCEEDED", HttpStatus.CONFLICT);
    }
    if (ifMatch == null) {
      return code(
          request, tenant, ticket, "PRECONDITION_REQUIRED", HttpStatus.PRECONDITION_REQUIRED);
    }
    List<Map<String, Object>> rows =
        jdbc.queryForList(
            "select t.customer_id, t.version, c.channel, c.contact_version,"
                + " coalesce(c.contact_address, lower(c.customer_id) || '@customers.example.test')"
                + " as address from provider.tickets t join provider.customers c"
                + " on c.tenant_id = t.tenant_id and c.customer_id = t.customer_id"
                + " where t.tenant_id = ? and t.ticket_id = ? for update of t",
            tenant,
            ticket);
    if (rows.isEmpty()) {
      return code(request, tenant, ticket, "NOT_FOUND", HttpStatus.NOT_FOUND);
    }
    Map<String, Object> row = rows.get(0);
    if (!ifMatch.equals("\"t" + ((Number) row.get("version")).longValue() + "\"")) {
      return code(request, tenant, ticket, "VERSION_MISMATCH", HttpStatus.PRECONDITION_FAILED);
    }
    if (!recipient.equals(row.get("customer_id"))) {
      return code(request, tenant, ticket, "RECIPIENT_MISMATCH", HttpStatus.CONFLICT);
    }
    if (!recipientVersion.equals("c" + ((Number) row.get("contact_version")).longValue())) {
      return code(
          request, tenant, ticket, "RECIPIENT_VERSION_MISMATCH", HttpStatus.PRECONDITION_FAILED);
    }
    String replyId = "rp-" + UUID.randomUUID();
    jdbc.update(
        "insert into provider.replies (reply_id, tenant_id, ticket_id, customer_id, channel,"
            + " address, body, bytes, fingerprint, idempotency_key)"
            + " values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        replyId,
        tenant,
        ticket,
        row.get("customer_id"),
        row.get("channel"),
        row.get("address"),
        text,
        raw.length,
        fingerprint,
        idempotencyKey);
    Map<String, Object> created = new LinkedHashMap<>();
    created.put("reply_id", replyId);
    created.put("ticket_id", ticket);
    created.put("bytes", raw.length);
    return answer(request, tenant, ticket, created, "CREATED", HttpStatus.CREATED);
  }

  /** Authoritative lookup of a reply by its idempotency key, for reconciliation. */
  @GetMapping("/provider/v1/tenants/{tenant}/replies/by-key/{key}")
  ResponseEntity<byte[]> byKey(
      @PathVariable String tenant, @PathVariable String key, HttpServletRequest request) {
    if (!valid(tenant, key)) {
      return code(request, tenant, key, "BAD_REQUEST", HttpStatus.BAD_REQUEST);
    }
    List<Map<String, Object>> rows =
        jdbc.queryForList(
            "select reply_id, ticket_id, bytes from provider.replies"
                + " where tenant_id = ? and idempotency_key = ?",
            tenant,
            key);
    if (rows.isEmpty()) {
      return code(request, tenant, key, "NOT_FOUND", HttpStatus.NOT_FOUND);
    }
    return answer(request, tenant, key, rows.get(0), "SERVED", HttpStatus.OK);
  }

  private ResponseEntity<byte[]> answer(
      HttpServletRequest request,
      String tenant,
      String id,
      Map<String, Object> row,
      String outcome,
      HttpStatus status) {
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("reply_id", row.get("reply_id"));
    body.put("ticket_id", row.get("ticket_id"));
    body.put("bytes", ((Number) row.get("bytes")).longValue());
    byte[] bytes = json.writeValueAsBytes(body);
    accessLog.record(
        credential(request), request.getMethod(), tenant, "REPLY", id, outcome, bytes.length);
    return ResponseEntity.status(status).contentType(MediaType.APPLICATION_JSON).body(bytes);
  }

  private ResponseEntity<byte[]> code(
      HttpServletRequest request, String tenant, String id, String code, HttpStatus status) {
    byte[] bytes = json.writeValueAsBytes(Map.of("code", code));
    accessLog.record(
        credential(request), request.getMethod(), tenant, "REPLY", id, code, bytes.length);
    return ResponseEntity.status(status).contentType(MediaType.APPLICATION_JSON).body(bytes);
  }

  private static Optional<Instant> deadline(String header) {
    if (header == null || header.length() > 40) {
      return Optional.empty();
    }
    try {
      return Optional.of(Instant.parse(header));
    } catch (DateTimeParseException e) {
      return Optional.empty();
    }
  }

  private static boolean valid(String... ids) {
    for (String id : ids) {
      if (id == null || !ID.matcher(id).matches()) {
        return false;
      }
    }
    return true;
  }

  private static String credential(HttpServletRequest request) {
    return (String) request.getAttribute(CredentialFilter.ATTRIBUTE);
  }

  private static String sha256(byte[] bytes) {
    try {
      return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }
}
