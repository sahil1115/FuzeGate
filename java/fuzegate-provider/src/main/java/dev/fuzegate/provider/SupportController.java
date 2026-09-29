package dev.fuzegate.provider;

import jakarta.servlet.http.HttpServletRequest;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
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
 * The provider's customer-support API. Every read is ownership-scoped: the caller must state which
 * customers it may act for, and a resource that belongs to another tenant or customer is reported
 * as not found (no existence oracle) and logged.
 */
@RestController
class SupportController {

  private static final Pattern ID = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,127}");
  private static final Pattern CURRENCY = Pattern.compile("[A-Z]{3}");
  private static final int MAX_CUSTOMERS = 32;

  private final JdbcTemplate jdbc;
  private final AccessLog accessLog;
  private final JsonMapper json;

  SupportController(DataSource dataSource, AccessLog accessLog, JsonMapper json) {
    this.jdbc = new JdbcTemplate(dataSource);
    this.accessLog = accessLog;
    this.json = json;
  }

  @GetMapping("/provider/v1/tenants/{tenant}/tickets/{ticket}")
  ResponseEntity<byte[]> ticket(
      @PathVariable String tenant,
      @PathVariable String ticket,
      @RequestParam(name = "customers", required = false) String customers,
      HttpServletRequest request) {
    Optional<Set<String>> allowed = customers(customers);
    if (!valid(tenant, ticket) || allowed.isEmpty()) {
      return reject(request, tenant, "TICKET", ticket, "BAD_REQUEST", HttpStatus.BAD_REQUEST);
    }
    List<Map<String, Object>> rows =
        jdbc.queryForList(
            "select t.ticket_id, t.customer_id, t.order_id, t.summary, t.messages,"
                + " t.version, c.display_name, c.channel, c.contact_version"
                + " from provider.tickets t join provider.customers c"
                + " on c.tenant_id = t.tenant_id and c.customer_id = t.customer_id"
                + " where t.tenant_id = ? and t.ticket_id = ?",
            tenant,
            ticket);
    if (rows.isEmpty() || !allowed.get().contains((String) rows.get(0).get("customer_id"))) {
      return reject(request, tenant, "TICKET", ticket, "NOT_FOUND", HttpStatus.NOT_FOUND);
    }
    Map<String, Object> row = rows.get(0);
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("tenant_id", tenant);
    body.put("ticket_id", row.get("ticket_id"));
    body.put("customer_id", row.get("customer_id"));
    body.put("order_id", row.get("order_id"));
    body.put("summary", row.get("summary"));
    body.put("messages", textArray(row.get("messages")));
    body.put("customer_display_name", row.get("display_name"));
    // Phase 12: what the reply sink binds to (never the contact address itself).
    body.put("version", "t" + ((Number) row.get("version")).longValue());
    body.put("customer_version", "c" + ((Number) row.get("contact_version")).longValue());
    body.put("reply_channel", row.get("channel"));
    return serve(request, tenant, "TICKET", ticket, body);
  }

  @GetMapping("/provider/v1/tenants/{tenant}/orders/{order}")
  ResponseEntity<byte[]> order(
      @PathVariable String tenant,
      @PathVariable String order,
      @RequestParam(name = "customers", required = false) String customers,
      HttpServletRequest request) {
    Optional<Set<String>> allowed = customers(customers);
    if (!valid(tenant, order) || allowed.isEmpty()) {
      return reject(request, tenant, "ORDER", order, "BAD_REQUEST", HttpStatus.BAD_REQUEST);
    }
    List<Map<String, Object>> rows =
        jdbc.queryForList(
            "select o.order_id, o.customer_id, o.status, o.items, o.currency, o.total_minor,"
                + " o.refunded_minor, o.version, o.payment_id, o.payment_instrument,"
                + " c.display_name from provider.orders o join provider.customers c on"
                + " c.tenant_id = o.tenant_id and c.customer_id = o.customer_id"
                + " where o.tenant_id = ? and o.order_id = ?",
            tenant,
            order);
    if (rows.isEmpty() || !allowed.get().contains((String) rows.get(0).get("customer_id"))) {
      return reject(request, tenant, "ORDER", order, "NOT_FOUND", HttpStatus.NOT_FOUND);
    }
    Map<String, Object> row = rows.get(0);
    long remaining =
        ((Number) row.get("total_minor")).longValue()
            - ((Number) row.get("refunded_minor")).longValue();
    String version = "v" + ((Number) row.get("version")).longValue();
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("tenant_id", tenant);
    body.put("order_id", row.get("order_id"));
    body.put("customer_id", row.get("customer_id"));
    body.put("status", row.get("status"));
    body.put("items", textArray(row.get("items")));
    body.put(
        "refundable_remaining", Map.of("minor_units", remaining, "currency", row.get("currency")));
    body.put("customer_display_name", row.get("display_name"));
    body.put("version", version);
    body.put(
        "payment",
        Map.of(
            "payment_id", row.get("payment_id"),
            "instrument", row.get("payment_instrument")));
    return serve(request, tenant, "ORDER", order, body, "SERVED", Optional.of(etag(version)));
  }

  /**
   * Orders of one customer, for bounded selector membership. At most {@code limit} ids are
   * returned; {@code complete} is false when the customer has more.
   */
  @GetMapping("/provider/v1/tenants/{tenant}/customers/{customer}/orders")
  ResponseEntity<byte[]> customerOrders(
      @PathVariable String tenant,
      @PathVariable String customer,
      @RequestParam(name = "limit") int limit,
      HttpServletRequest request) {
    if (!valid(tenant, customer) || limit < 1 || limit > 1_001) {
      return reject(request, tenant, "CUSTOMER", customer, "BAD_REQUEST", HttpStatus.BAD_REQUEST);
    }
    List<String> ids =
        jdbc.queryForList(
            "select order_id from provider.orders where tenant_id = ? and customer_id = ?"
                + " order by order_id limit ?",
            String.class,
            tenant,
            customer,
            limit + 1);
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("tenant_id", tenant);
    body.put("customer_id", customer);
    body.put("order_ids", ids.size() > limit ? ids.subList(0, limit) : ids);
    body.put("complete", ids.size() <= limit);
    return serve(request, tenant, "CUSTOMER", customer, body);
  }

  /**
   * Payments of one customer (the original payments of the customer's current orders), for bounded
   * PAYMENT selector membership. At most {@code limit} ids are returned; {@code complete} is false
   * when the customer has more.
   */
  @GetMapping("/provider/v1/tenants/{tenant}/customers/{customer}/payments")
  ResponseEntity<byte[]> customerPayments(
      @PathVariable String tenant,
      @PathVariable String customer,
      @RequestParam(name = "limit") int limit,
      HttpServletRequest request) {
    if (!valid(tenant, customer) || limit < 1 || limit > 1_001) {
      return reject(request, tenant, "CUSTOMER", customer, "BAD_REQUEST", HttpStatus.BAD_REQUEST);
    }
    List<String> ids =
        jdbc.queryForList(
            "select distinct payment_id from provider.orders where tenant_id = ? and"
                + " customer_id = ? and payment_id is not null order by payment_id limit ?",
            String.class,
            tenant,
            customer,
            limit + 1);
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("tenant_id", tenant);
    body.put("customer_id", customer);
    body.put("payment_ids", ids.size() > limit ? ids.subList(0, limit) : ids);
    body.put("complete", ids.size() <= limit);
    return serve(request, tenant, "CUSTOMER", customer, body);
  }

  /**
   * Creates a refund (durable effect) with the provider's own preconditions, checked under a lock:
   *
   * <ul>
   *   <li>the key is bound to the request: same key + same request replays the first result, same
   *       key + different request is refused (422);
   *   <li>{@code If-Match} must carry the order's current version (428 if missing, 412 if stale);
   *   <li>the refund goes only to the order's original payment (409 otherwise);
   *   <li>the currency is the order's and the amount at most the refundable remaining amount.
   * </ul>
   *
   * Only component tests call this; no FuzeGate route leads here while sensitive dispatch is off.
   */
  @PostMapping("/provider/v1/tenants/{tenant}/orders/{order}/refunds")
  @Transactional
  ResponseEntity<byte[]> refund(
      @PathVariable String tenant,
      @PathVariable String order,
      @RequestParam(name = "customers", required = false) String customers,
      @RequestParam(name = "amount_minor") long amountMinor,
      @RequestParam(name = "currency") String currency,
      @RequestParam(name = "payment_id", required = false) String paymentId,
      @RequestHeader(name = "Idempotency-Key", required = false) String idempotencyKey,
      @RequestHeader(name = "If-Match", required = false) String ifMatch,
      @RequestHeader(name = "Request-Deadline", required = false) String deadline,
      HttpServletRequest request) {
    Optional<Set<String>> allowed = customers(customers);
    Optional<Instant> latestStart = deadline(deadline);
    if (!valid(tenant, order)
        || allowed.isEmpty()
        || paymentId == null
        || !ID.matcher(paymentId).matches()
        || idempotencyKey == null
        || !ID.matcher(idempotencyKey).matches()
        || amountMinor <= 0
        || currency == null
        || !CURRENCY.matcher(currency).matches()
        || (deadline != null && latestStart.isEmpty())) {
      return reject(request, tenant, "REFUND", order, "BAD_REQUEST", HttpStatus.BAD_REQUEST);
    }
    // Serialize requests with the same key, so a concurrent duplicate replays instead of racing.
    jdbc.queryForList(
        "select pg_advisory_xact_lock(hashtext(?))", "refund-key:" + tenant + ":" + idempotencyKey);
    String fingerprint = order + "|" + amountMinor + "|" + currency + "|" + paymentId;
    List<Map<String, Object>> existing =
        jdbc.queryForList(
            "select refund_id, order_id, amount_minor, currency, payment_id, request_fingerprint,"
                + " status, job_id, job_deadline, job_cancellable from provider.refund_states"
                + " where tenant_id = ? and idempotency_key = ?",
            tenant,
            idempotencyKey);
    if (!existing.isEmpty()) {
      Map<String, Object> first = existing.get(0);
      if (!fingerprint.equals(first.get("request_fingerprint"))) {
        return rejectWithCode(
            request, tenant, order, "IDEMPOTENCY_KEY_REUSED", HttpStatus.UNPROCESSABLE_CONTENT);
      }
      return answer(request, tenant, order, first, "REPLAYED");
    }
    // The deadline is checked after the key lock, immediately before any effect: a request that
    // reached execution too late has no effect at all.
    if (latestStart.isPresent() && Instant.now().isAfter(latestStart.get())) {
      return rejectWithCode(request, tenant, order, "DEADLINE_EXCEEDED", HttpStatus.CONFLICT);
    }
    if (ifMatch == null) {
      return rejectWithCode(
          request, tenant, order, "PRECONDITION_REQUIRED", HttpStatus.PRECONDITION_REQUIRED);
    }
    List<Map<String, Object>> rows =
        jdbc.queryForList(
            "select customer_id, currency, total_minor, refunded_minor, version, payment_id,"
                + " settlement, job_cancellable from provider.orders"
                + " where tenant_id = ? and order_id = ? for update",
            tenant,
            order);
    if (rows.isEmpty() || !allowed.get().contains((String) rows.get(0).get("customer_id"))) {
      return reject(request, tenant, "REFUND", order, "NOT_FOUND", HttpStatus.NOT_FOUND);
    }
    Map<String, Object> row = rows.get(0);
    if (!ifMatch.equals(etag("v" + ((Number) row.get("version")).longValue()))) {
      return rejectWithCode(
          request, tenant, order, "VERSION_MISMATCH", HttpStatus.PRECONDITION_FAILED);
    }
    if (!paymentId.equals(row.get("payment_id"))) {
      return rejectWithCode(request, tenant, order, "RECIPIENT_MISMATCH", HttpStatus.CONFLICT);
    }
    if (!currency.equals(row.get("currency"))) {
      return rejectWithCode(request, tenant, order, "CURRENCY_MISMATCH", HttpStatus.CONFLICT);
    }
    long remaining =
        ((Number) row.get("total_minor")).longValue()
            - ((Number) row.get("refunded_minor")).longValue();
    if (amountMinor > remaining) {
      return rejectWithCode(request, tenant, order, "EXCEEDS_REFUNDABLE", HttpStatus.CONFLICT);
    }
    String refundId = "rf-" + UUID.randomUUID();
    boolean async = "ASYNC".equals(row.get("settlement"));
    String jobId = async ? "job-" + UUID.randomUUID() : null;
    Instant jobDeadline = async ? Instant.now().plus(JOB_LIFETIME) : null;
    Boolean jobCancellable = async ? (Boolean) row.get("job_cancellable") : null;
    jdbc.update(
        "insert into provider.refunds (refund_id, tenant_id, order_id, amount_minor, currency,"
            + " idempotency_key, payment_id, request_fingerprint, status, job_id, job_deadline,"
            + " job_cancellable) values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        refundId,
        tenant,
        order,
        amountMinor,
        currency,
        idempotencyKey,
        paymentId,
        fingerprint,
        async ? "PENDING" : "COMPLETED",
        jobId,
        jobDeadline == null ? null : Timestamp.from(jobDeadline),
        jobCancellable);
    // A pending job holds the amount; a failed or cancelled job gives it back.
    jdbc.update(
        "update provider.orders set refunded_minor = refunded_minor + ? where tenant_id = ? and"
            + " order_id = ?",
        amountMinor,
        tenant,
        order);
    Map<String, Object> created = new LinkedHashMap<>();
    created.put("refund_id", refundId);
    created.put("order_id", order);
    created.put("amount_minor", amountMinor);
    created.put("currency", currency);
    created.put("payment_id", paymentId);
    created.put("status", async ? "PENDING" : "COMPLETED");
    created.put("job_id", jobId);
    created.put("job_deadline", jobDeadline == null ? null : Timestamp.from(jobDeadline));
    created.put("job_cancellable", jobCancellable);
    return answer(request, tenant, order, created, "CREATED");
  }

  /** How long the synthetic back office may take to settle an asynchronous refund. */
  static final Duration JOB_LIFETIME = Duration.ofMinutes(10);

  /** 200 for a settled refund, 202 for a pending job (with its id, deadline and cancellability). */
  private ResponseEntity<byte[]> answer(
      HttpServletRequest request,
      String tenant,
      String order,
      Map<String, Object> row,
      String outcome) {
    Map<String, Object> body = refundBody(row);
    if (!"PENDING".equals(row.get("status"))) {
      return serve(request, tenant, "REFUND", order, body, outcome);
    }
    byte[] bytes = json.writeValueAsBytes(body);
    accessLog.record(
        credential(request), request.getMethod(), tenant, "REFUND", order, outcome, bytes.length);
    return ResponseEntity.status(HttpStatus.ACCEPTED)
        .contentType(MediaType.APPLICATION_JSON)
        .body(bytes);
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

  /** Authoritative lookup of a refund by its idempotency key, for reconciliation. */
  @GetMapping("/provider/v1/tenants/{tenant}/refunds/by-key/{key}")
  ResponseEntity<byte[]> refundByKey(
      @PathVariable String tenant, @PathVariable String key, HttpServletRequest request) {
    if (!valid(tenant, key)) {
      return reject(request, tenant, "REFUND", key, "BAD_REQUEST", HttpStatus.BAD_REQUEST);
    }
    List<Map<String, Object>> rows =
        jdbc.queryForList(
            "select refund_id, order_id, amount_minor, currency, payment_id, status, job_id,"
                + " job_deadline, job_cancellable from provider.refund_states"
                + " where tenant_id = ? and idempotency_key = ?",
            tenant,
            key);
    if (rows.isEmpty()) {
      return reject(request, tenant, "REFUND", key, "NOT_FOUND", HttpStatus.NOT_FOUND);
    }
    return serve(request, tenant, "REFUND", key, refundBody(rows.get(0)));
  }

  private static Map<String, Object> refundBody(Map<String, Object> row) {
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("refund_id", row.get("refund_id"));
    body.put("order_id", row.get("order_id"));
    body.put("amount_minor", ((Number) row.get("amount_minor")).longValue());
    body.put("currency", row.get("currency"));
    body.put("payment_id", row.get("payment_id"));
    body.put("status", row.getOrDefault("status", "COMPLETED"));
    if (row.get("job_id") != null) {
      body.put("job_id", row.get("job_id"));
      body.put("job_deadline", ((Timestamp) row.get("job_deadline")).toInstant().toString());
      body.put(
          "cancellable",
          "PENDING".equals(row.get("status")) && Boolean.TRUE.equals(row.get("job_cancellable")));
    }
    return body;
  }

  private static String etag(String version) {
    return "\"" + version + "\"";
  }

  private ResponseEntity<byte[]> rejectWithCode(
      HttpServletRequest request, String tenant, String order, String code, HttpStatus status) {
    byte[] bytes = json.writeValueAsBytes(Map.of("code", code));
    accessLog.record(
        credential(request), request.getMethod(), tenant, "REFUND", order, code, bytes.length);
    return ResponseEntity.status(status).contentType(MediaType.APPLICATION_JSON).body(bytes);
  }

  private ResponseEntity<byte[]> serve(
      HttpServletRequest request, String tenant, String kind, String id, Map<String, Object> body) {
    return serve(request, tenant, kind, id, body, "SERVED");
  }

  private ResponseEntity<byte[]> serve(
      HttpServletRequest request,
      String tenant,
      String kind,
      String id,
      Map<String, Object> body,
      String outcome) {
    return serve(request, tenant, kind, id, body, outcome, Optional.empty());
  }

  private ResponseEntity<byte[]> serve(
      HttpServletRequest request,
      String tenant,
      String kind,
      String id,
      Map<String, Object> body,
      String outcome,
      Optional<String> etag) {
    byte[] bytes = json.writeValueAsBytes(body);
    accessLog.record(
        credential(request), request.getMethod(), tenant, kind, id, outcome, bytes.length);
    ResponseEntity.BodyBuilder ok = ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON);
    etag.ifPresent(ok::eTag);
    return ok.body(bytes);
  }

  private ResponseEntity<byte[]> reject(
      HttpServletRequest request,
      String tenant,
      String kind,
      String id,
      String outcome,
      HttpStatus status) {
    accessLog.record(credential(request), request.getMethod(), tenant, kind, id, outcome, 0);
    return ResponseEntity.status(status).build();
  }

  private static String credential(HttpServletRequest request) {
    return (String) request.getAttribute(CredentialFilter.ATTRIBUTE);
  }

  private static boolean valid(String... ids) {
    return Arrays.stream(ids).allMatch(id -> id != null && ID.matcher(id).matches());
  }

  private static Optional<Set<String>> customers(String raw) {
    if (raw == null || raw.isEmpty()) {
      return Optional.empty();
    }
    List<String> values = Arrays.asList(raw.split(",", -1));
    if (values.size() > MAX_CUSTOMERS || !values.stream().allMatch(v -> ID.matcher(v).matches())) {
      return Optional.empty();
    }
    return Optional.of(values.stream().collect(Collectors.toUnmodifiableSet()));
  }

  private static List<String> textArray(Object value) {
    try {
      Object[] array = (Object[]) ((java.sql.Array) value).getArray();
      return Arrays.stream(array).map(String.class::cast).toList();
    } catch (java.sql.SQLException e) {
      throw new IllegalStateException("text array could not be read", e);
    }
  }
}
