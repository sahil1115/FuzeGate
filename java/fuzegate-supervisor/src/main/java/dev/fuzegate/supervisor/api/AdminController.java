package dev.fuzegate.supervisor.api;

import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonBoolean;
import dev.fuzegate.contracts.json.JsonInteger;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
import dev.fuzegate.identity.IdentityRejectedException;
import dev.fuzegate.identity.OperatorTokens;
import dev.fuzegate.identity.ServiceTokens;
import dev.fuzegate.identity.VerifiedToken;
import dev.fuzegate.supervisor.kill.KillCoordinator;
import dev.fuzegate.supervisor.kill.KillStore;
import dev.fuzegate.supervisor.kill.OperatorKillIds;
import dev.fuzegate.supervisor.kill.Operators;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.io.InputStream;
import java.sql.SQLException;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * The supervisor's independent admin API (Phase 11, ADR-0016), on the supervisor's own listener,
 * which only the operator network can reach (never the workload). Every request needs an operator
 * token bound to its exact method, path and body ({@link OperatorTokens}); what the operator may do
 * comes from the operator registry: {@code may_kill} to kill and read reports, {@code may_recover}
 * to recover. Kill requests name their scope twice ({@code confirm_scope}), so a scope typo cannot
 * widen or narrow a kill silently.
 */
@RestController
class AdminController {

  static final String KILLS = "/v1/admin/kills";
  static final String RECOVERIES = "/v1/admin/recoveries";

  private static final Logger LOG = LoggerFactory.getLogger(AdminController.class);
  private static final Pattern ID =
      Pattern.compile("[A-Za-z0-9]([A-Za-z0-9._-]{0,126}[A-Za-z0-9])?");
  private static final Pattern REASON = Pattern.compile("[A-Z][A-Z0-9_]{1,63}");
  private static final int MAX_BYTES = 4 * 1024;

  private final SupervisorApi api;

  AdminController(SupervisorApi api) {
    this.api = api;
  }

  @PostMapping(KILLS)
  ResponseEntity<byte[]> kill(HttpServletRequest request) throws IOException {
    byte[] body = body(request);
    Auth auth = authenticate(request, body);
    if (auth.refusal().isPresent()) {
      return auth.refusal().get();
    }
    Map<String, JsonValue> fields;
    try {
      fields =
          fields(
              body,
              Set.of("tenant_id", "reason_code", "confirm_scope"),
              Set.of("run_id", "rotate_credentials"));
    } catch (IllegalArgumentException e) {
      return error(400, "MALFORMED_REQUEST");
    }
    String tenant = id(fields.get("tenant_id"));
    // A named run must be valid: an invalid one never falls back to a tenant-wide kill.
    boolean runNamed = fields.containsKey("run_id");
    String runId = id(fields.get("run_id"));
    Optional<String> run = Optional.ofNullable(runId);
    String reason = text(fields.get("reason_code"));
    boolean rotate = fields.get("rotate_credentials") instanceof JsonBoolean b && b.value();
    String expected = run.map(r -> "RUN:" + r).orElse("TENANT:" + tenant);
    if (tenant == null
        || (runNamed && runId == null)
        || (fields.containsKey("rotate_credentials")
            && !(fields.get("rotate_credentials") instanceof JsonBoolean))
        || reason == null
        || !REASON.matcher(reason).matches()
        || !expected.equals(text(fields.get("confirm_scope")))) {
      return error(400, "SCOPE_NOT_CONFIRMED");
    }
    Optional<Operators.Authorized> operator;
    try {
      operator =
          api.operators()
              .authorize(auth.issuer(), auth.subject(), tenant, Operators.Permission.KILL);
    } catch (Operators.Unavailable e) {
      return error(503, "OPERATOR_REGISTRY_UNAVAILABLE");
    }
    if (operator.isEmpty()) {
      return error(403, "NOT_AUTHORIZED");
    }
    // D-G3-03b: the kill id is derived from the verified, authorized request, never supplied.
    String killId =
        OperatorKillIds.derive(
            auth.token().issuer(),
            auth.token().tokenId(),
            auth.token().requiredClaim(OperatorTokens.CLAIM_REQUEST),
            auth.token().requiredClaim(ServiceTokens.CLAIM_BODY),
            tenant,
            run);
    KillCoordinator.Engagement e;
    try {
      e =
          api.coordinator()
              .engageOperatorKill(
                  operator.get().operator().operatorId(),
                  new KillCoordinator.KillRequest(tenant, run, reason, rotate),
                  killId);
    } catch (IllegalStateException conflict) {
      return error(409, "KILL_ID_SCOPE_CONFLICT");
    }
    LOG.info(
        "kill {} engaged by {}: outcome={} database={}",
        e.killId(),
        operator.get().operator().operatorId(),
        e.outcome(),
        e.database());
    JsonObject.Builder answer =
        JsonObject.builder()
            .put("kill_id", e.killId())
            .put("outcome", e.outcome())
            .put("database", e.database())
            // N-1: the latch is held in memory either way; its local persistence is separate.
            .put("latch", "HELD_IN_MEMORY")
            .put("latch_persistence", e.latchPersistence())
            .put("deduplicated", e.deduplicated())
            .put("containment", e.containment())
            .put("latched_at", e.latchedAt().toString())
            .put("authorized_from", operator.get().source().name());
    e.generation().ifPresent(g -> answer.put("kill_generation", g));
    e.engagedAt().ifPresent(t -> answer.put("engaged_at", t.toString()));
    int status =
        "NO_SUCH_RUN".equals(e.outcome())
            ? 404
            : "REFUSED_SCOPE_CONFLICT".equals(e.database()) ? 409 : 202;
    return json(status, answer.build());
  }

  @GetMapping(KILLS + "/{killId}")
  ResponseEntity<byte[]> report(@PathVariable String killId, HttpServletRequest request)
      throws IOException {
    return report(killId, request, false);
  }

  @PostMapping(KILLS + "/{killId}/verification")
  ResponseEntity<byte[]> verify(@PathVariable String killId, HttpServletRequest request)
      throws IOException {
    return report(killId, request, true);
  }

  private ResponseEntity<byte[]> report(String killId, HttpServletRequest request, boolean record)
      throws IOException {
    byte[] body = body(request);
    Auth auth = authenticate(request, body);
    if (auth.refusal().isPresent()) {
      return auth.refusal().get();
    }
    if (!ID.matcher(killId).matches()) {
      return error(404, "NO_SUCH_KILL");
    }
    Optional<JsonObject> report = api.coordinator().report(killId, false);
    if (report.isEmpty()) {
      return error(404, "NO_SUCH_KILL");
    }
    String tenant = text(report.get().get("tenant_id").orElse(null));
    try {
      if (api.operators()
          .authorize(auth.issuer(), auth.subject(), tenant, Operators.Permission.KILL)
          .isEmpty()) {
        return error(403, "NOT_AUTHORIZED");
      }
    } catch (Operators.Unavailable e) {
      return error(503, "OPERATOR_REGISTRY_UNAVAILABLE");
    }
    return json(200, record ? api.coordinator().verify(killId).orElseThrow() : report.get());
  }

  @PostMapping(RECOVERIES)
  ResponseEntity<byte[]> recover(HttpServletRequest request) throws IOException {
    byte[] body = body(request);
    Auth auth = authenticate(request, body);
    if (auth.refusal().isPresent()) {
      return auth.refusal().get();
    }
    Map<String, JsonValue> fields;
    try {
      fields =
          fields(
              body,
              Set.of("tenant_id", "expected_generation", "reason_code", "confirm_scope"),
              Set.of());
    } catch (IllegalArgumentException e) {
      return error(400, "MALFORMED_REQUEST");
    }
    String tenant = id(fields.get("tenant_id"));
    String reason = text(fields.get("reason_code"));
    if (tenant == null
        || !(fields.get("expected_generation") instanceof JsonInteger generation)
        || reason == null
        || !REASON.matcher(reason).matches()
        || !("TENANT:" + tenant).equals(text(fields.get("confirm_scope")))) {
      return error(400, "SCOPE_NOT_CONFIRMED");
    }
    try {
      if (api.operators()
          .authorize(auth.issuer(), auth.subject(), tenant, Operators.Permission.RECOVER)
          .isEmpty()) {
        return error(403, "NOT_AUTHORIZED");
      }
    } catch (Operators.Unavailable e) {
      return error(503, "OPERATOR_REGISTRY_UNAVAILABLE");
    }
    Map<String, Object> answer;
    try {
      answer =
          api.coordinator()
              .recover(auth.issuer(), auth.subject(), tenant, generation.value(), reason);
    } catch (SQLException | RuntimeException e) {
      return error(503, "STORE_UNAVAILABLE");
    }
    JsonObject.Builder b = JsonObject.builder();
    answer.forEach(
        (k, v) -> {
          if (v instanceof Long l) {
            b.put(k, l);
          } else if (v instanceof Boolean bool) {
            b.put(k, bool);
          } else {
            b.put(k, String.valueOf(v));
          }
        });
    String outcome = String.valueOf(answer.get("outcome"));
    LOG.info("recovery of {} by {}: {}", tenant, auth.subject(), outcome);
    int status =
        switch (outcome) {
          case "RECOVERED" -> 200;
          case "NOT_AUTHORIZED" -> 403;
          default -> 409;
        };
    return json(status, b.build());
  }

  @GetMapping("/v1/admin/tenants/{tenant}/kill-state")
  ResponseEntity<byte[]> killState(@PathVariable String tenant, HttpServletRequest request)
      throws IOException {
    byte[] body = body(request);
    Auth auth = authenticate(request, body);
    if (auth.refusal().isPresent()) {
      return auth.refusal().get();
    }
    ResponseEntity<byte[]> refused = authorizeKill(auth, tenant);
    if (refused != null) {
      return refused;
    }
    JsonObject.Builder b =
        JsonObject.builder()
            .put("tenant_id", tenant)
            .put("latch_pending", api.latch().withheldTenants().contains(tenant));
    try {
      api.store()
          .killState(tenant)
          .ifPresent(
              k ->
                  b.put("state", k.state())
                      .put("kill_generation", k.generation())
                      .put("leased", k.leased()));
    } catch (SQLException | RuntimeException e) {
      b.put("database", "UNAVAILABLE");
    }
    return json(200, b.build());
  }

  @GetMapping("/v1/admin/tenants/{tenant}/tasks/{task}/stop-report")
  ResponseEntity<byte[]> stopReport(
      @PathVariable String tenant, @PathVariable String task, HttpServletRequest request)
      throws IOException {
    byte[] body = body(request);
    Auth auth = authenticate(request, body);
    if (auth.refusal().isPresent()) {
      return auth.refusal().get();
    }
    ResponseEntity<byte[]> refused = authorizeKill(auth, tenant);
    if (refused != null) {
      return refused;
    }
    if (!ID.matcher(task).matches()) {
      return error(404, "NO_SUCH_TASK");
    }
    try {
      Optional<KillStore.TaskStop> stop = api.store().task(tenant, task);
      if (stop.isEmpty()) {
        return error(404, "NO_SUCH_TASK");
      }
      JsonObject work = api.taskStops().workReport(tenant, task, stop.get().changedAt());
      return json(
          200,
          JsonObject.builder()
              .put("tenant_id", tenant)
              .put("task_id", task)
              .put("lifecycle_state", stop.get().state())
              .put("lifecycle_generation", stop.get().generation())
              .put("cut", stop.get().changedAt().toString())
              .put("report", work)
              .build());
    } catch (SQLException | RuntimeException e) {
      return error(503, "STORE_UNAVAILABLE");
    }
  }

  private ResponseEntity<byte[]> authorizeKill(Auth auth, String tenant) {
    if (!ID.matcher(tenant).matches()) {
      return error(404, "NO_SUCH_TENANT");
    }
    try {
      return api.operators()
              .authorize(auth.issuer(), auth.subject(), tenant, Operators.Permission.KILL)
              .isEmpty()
          ? error(403, "NOT_AUTHORIZED")
          : null;
    } catch (Operators.Unavailable e) {
      return error(503, "OPERATOR_REGISTRY_UNAVAILABLE");
    }
  }

  /** The verified operator, or the refusal to answer with. */
  private record Auth(
      String issuer,
      String subject,
      VerifiedToken token,
      Optional<ResponseEntity<byte[]>> refusal) {}

  private Auth authenticate(HttpServletRequest request, byte[] body) {
    if (api.verifier().isEmpty()) {
      return new Auth(null, null, null, Optional.of(error(503, "NOT_CONFIGURED")));
    }
    if (body.length > MAX_BYTES) {
      return new Auth(null, null, null, Optional.of(error(413, "DOCUMENT_TOO_LARGE")));
    }
    String authorization = request.getHeader("Authorization");
    String token =
        authorization != null && authorization.startsWith("Bearer ")
            ? authorization.substring("Bearer ".length())
            : null;
    try {
      VerifiedToken verified =
          OperatorTokens.verify(
              api.verifier().get(),
              api.replayGuard(),
              token,
              request.getMethod(),
              request.getRequestURI(),
              body,
              api.clock().instant());
      return new Auth(verified.issuer(), verified.subject(), verified, Optional.empty());
    } catch (IdentityRejectedException e) {
      LOG.warn("supervisor rejected an operator identity: {}", e.rejection());
      return new Auth(null, null, null, Optional.of(error(401, "UNAUTHENTICATED")));
    }
  }

  private static byte[] body(HttpServletRequest request) throws IOException {
    try (InputStream in = request.getInputStream()) {
      return in.readNBytes(MAX_BYTES + 1);
    }
  }

  /** A strict JSON object with exactly the required members and at most the optional ones. */
  private static Map<String, JsonValue> fields(
      byte[] body, Set<String> required, Set<String> optional) {
    JsonObject object;
    try {
      object = StrictJsonParser.parseObject(body, ParseLimits.UNTRUSTED_INPUT);
    } catch (RuntimeException e) {
      throw new IllegalArgumentException("parse", e);
    }
    Set<String> names = object.members().keySet();
    if (!names.containsAll(required)) {
      throw new IllegalArgumentException("missing");
    }
    for (String name : names) {
      if (!required.contains(name) && !optional.contains(name)) {
        throw new IllegalArgumentException("unexpected");
      }
    }
    return object.members();
  }

  private static String text(JsonValue value) {
    return value instanceof JsonString s ? s.value() : null;
  }

  private static String id(JsonValue value) {
    String text = text(value);
    return text != null && ID.matcher(text).matches() ? text : null;
  }

  private static ResponseEntity<byte[]> json(int status, JsonObject body) {
    return ResponseEntity.status(status)
        .contentType(MediaType.APPLICATION_JSON)
        .body(CanonicalJson.bytes(body));
  }

  private static ResponseEntity<byte[]> error(int status, String code) {
    return json(status, JsonObject.builder().put("code", code).build());
  }
}
