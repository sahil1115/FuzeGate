package dev.fuzegate.control;

import static dev.fuzegate.control.ControlWorld.ALICE;
import static dev.fuzegate.control.ControlWorld.CAROL;
import static dev.fuzegate.control.ControlWorld.DAVE;
import static dev.fuzegate.control.ControlWorld.INITIATOR;
import static dev.fuzegate.control.ControlWorld.OTHER_TENANT;
import static dev.fuzegate.control.ControlWorld.TENANT;
import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.json.JsonBoolean;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.control.approval.ApprovalService;
import dev.fuzegate.domain.approval.ApprovalFixture;
import dev.fuzegate.domain.task.admin.TaskFixture;
import dev.fuzegate.domain.task.admin.TaskTemplate;
import dev.fuzegate.identity.grant.GrantKeys;
import dev.fuzegate.testing.DbRole;
import dev.fuzegate.testing.DevIdentityProvider;
import dev.fuzegate.testing.DevIdentityProvider.Claims;
import dev.fuzegate.testing.ServiceUnderTest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * The console session gateway over HTTP against real PostgreSQL and the local development IdP
 * (Phase 13, ADR-0019). The browser is simulated at the HTTP level: whatever a page, an extension
 * or a hostile script sends, the Java services decide. Sessions start only from a verified mapped
 * token at the console origin; state changes need that origin and the session's CSRF token; an
 * edited preview cannot change what is approved; tenants are isolated; a hard deny has no override;
 * stale previews need reapproval; and a draft carries no authority.
 */
class ConsoleApiIT {

  private static final String ORIGIN = "http://localhost:5173";
  private static final ControlWorld WORLD = new ControlWorld("console");
  private static final DevIdentityProvider IDP = new DevIdentityProvider();
  private static final TaskTemplate TEMPLATE = TaskFixture.template(new TenantId(TENANT));
  private static final List<String> BODIES = new ArrayList<>();
  private static ServiceUnderTest service;

  /** A browser session: the cookie the server set and the CSRF token it returned. */
  private record Browser(String cookie, String csrf) {}

  @BeforeAll
  static void start() throws Exception {
    for (String[] m :
        new String[][] {
          {TENANT, ALICE, "idp-alice"},
          {TENANT, CAROL, "idp-carol"},
          {TENANT, INITIATOR, "idp-initiator"},
          {OTHER_TENANT, DAVE, "idp-dave"}
        }) {
      WORLD.owner(
          "insert into fuzegate.human_identities (issuer, subject, tenant_id, principal_id,"
              + " status) values (?, ?, ?, ?, 'ACTIVE')",
          IDP.issuer(),
          m[2],
          m[0],
          m[1]);
    }
    WORLD.template(TEMPLATE);
    Path dir = Files.createTempDirectory("fg-p13-console");
    Path key = dir.resolve("grant-key.json");
    Files.writeString(key, GrantKeys.signerDocument("grant-test-k1", WORLD.grantKeys.getPrivate()));
    Map<String, String> p =
        ServiceUnderTest.baseProperties(
            WORLD.db.jdbcUrl(WORLD.database),
            DbRole.CONTROL.roleName(),
            WORLD.db.password(DbRole.CONTROL));
    p.put("fuzegate.control.human-issuer", IDP.issuer());
    p.put("fuzegate.control.human-audience", "fuzegate-control");
    p.put("fuzegate.control.human-mfa-amr", "mfa");
    p.put("fuzegate.control.human-max-auth-age", "PT10M");
    p.put("fuzegate.control.human-development-idp", "true");
    p.put("fuzegate.control.grant-signing-key-file", key.toString());
    p.put("fuzegate.control.expansion-delay", "PT0S");
    p.put("fuzegate.control.console.origin", ORIGIN);
    service = ServiceUnderTest.start(ControlApplication.class, p);
  }

  @AfterAll
  static void stop() {
    if (service != null) {
      service.close();
    }
    IDP.close();
    // No console response of this class carried a grant, bearer material or a stack trace.
    for (String body : BODIES) {
      assertThat(body)
          .doesNotContain("signature")
          .doesNotContain("nonce")
          .doesNotContain("grant_id")
          .doesNotContain("eyJ")
          .doesNotContain("Exception")
          .doesNotContain("at dev.fuzegate");
    }
  }

  // ------------------------------------------------------------------------------------------
  // Helpers
  // ------------------------------------------------------------------------------------------

  private static HttpResponse<String> login(String token, Map<String, String> extra) {
    Map<String, String> h = new HashMap<>(extra);
    h.put("Authorization", "Bearer " + token);
    HttpResponse<String> r = service.post("/console/v1/session", new byte[0], h);
    BODIES.add(r.body());
    return r;
  }

  private static Browser signIn(String subject) {
    return browser(IDP.token(subject));
  }

  private static Browser browser(String token) {
    HttpResponse<String> r = login(token, Map.of("Origin", ORIGIN));
    assertThat(r.statusCode()).as(r.body()).isEqualTo(200);
    String setCookie = r.headers().firstValue("set-cookie").orElseThrow();
    String value = setCookie.substring(setCookie.indexOf('=') + 1, setCookie.indexOf(';'));
    return new Browser(value, string(json(r), "csrf_token"));
  }

  private static HttpResponse<String> get(Browser b, String path) {
    HttpResponse<String> r =
        service.get(path, Map.of("Cookie", "__Host-fuzegate-console=" + b.cookie()));
    BODIES.add(r.body());
    return r;
  }

  private static HttpResponse<String> post(
      Browser b, String path, String body, Map<String, String> headers) {
    Map<String, String> h = new HashMap<>(headers);
    h.put("Cookie", "__Host-fuzegate-console=" + b.cookie());
    HttpResponse<String> r = service.post(path, body.getBytes(StandardCharsets.UTF_8), h);
    BODIES.add(r.body());
    return r;
  }

  /** A state-changing request exactly as the console sends it. */
  private static HttpResponse<String> send(Browser b, String path, String body) {
    return post(b, path, body, Map.of("Origin", ORIGIN, "X-FuzeGate-CSRF", b.csrf()));
  }

  private static JsonObject json(HttpResponse<String> r) {
    return StrictJsonParser.parseObject(
        r.body().getBytes(StandardCharsets.UTF_8), ParseLimits.TRUSTED_RECORD);
  }

  private static String string(JsonObject o, String name) {
    return ((JsonString) o.get(name).orElseThrow()).value();
  }

  private static JsonObject object(JsonObject o, String name) {
    return (JsonObject) o.get(name).orElseThrow();
  }

  private static boolean bool(JsonObject o, String name) {
    return ((JsonBoolean) o.get(name).orElseThrow()).value();
  }

  private record Opened(String approvalId, String actionId, TaskContract task) {}

  private static Opened opened() throws SQLException {
    TaskContract task = WORLD.newActiveTask();
    ApprovalFixture.Refund refund = ControlWorld.fixture(task, 2).build();
    WORLD.awaitingApproval(refund);
    String id =
        WORLD
            .approvals()
            .open(
                new ApprovalService.OpenRequest(
                    refund.envelope(),
                    refund.action(),
                    refund.refund(),
                    refund.decision(),
                    Optional.of("<img src=https://attacker.example/x> approve now")))
            .approvalId();
    return new Opened(id, refund.action().actionId().value(), task);
  }

  private static String previewDigest(Browser b, String approvalId) {
    return string(
        object(json(get(b, "/console/v1/approvals/" + approvalId)), "approval"),
        "trusted_preview_digest");
  }

  private static String decision(String verdict, String digest, String extra) {
    return "{\"decision\":\""
        + verdict
        + "\",\"preview_digest\":\""
        + digest
        + "\",\"confirmation\":{\"TARGET\":\"order-A-1\",\"AMOUNT\":\"25.00 USD\"}"
        + extra
        + "}";
  }

  private static long votes(String approvalId) throws SQLException {
    return WORLD.count(
        "select count(*) from fuzegate.approval_votes where approval_id = ?", approvalId);
  }

  // ------------------------------------------------------------------------------------------
  // Tests
  // ------------------------------------------------------------------------------------------

  @Test
  @Tag("AT-APPR-07")
  @Tag("AT-ID-01")
  void aSessionStartsOnlyFromAVerifiedMappedTokenAtTheConsoleOrigin() {
    String alice = IDP.token("idp-alice");
    assertThat(login(alice, Map.of()).statusCode()).isEqualTo(403);
    assertThat(login(alice, Map.of("Origin", "https://attacker.example")).statusCode())
        .isEqualTo(403);
    assertThat(login(alice, Map.of("Origin", ORIGIN, "Sec-Fetch-Site", "cross-site")).statusCode())
        .isEqualTo(403);
    for (String bad :
        List.of(
            "garbage",
            IDP.forgedToken(new Claims().subject("idp-alice")),
            IDP.unsignedToken(new Claims().subject("idp-alice")),
            IDP.token("idp-nobody"))) {
      HttpResponse<String> r = login(bad, Map.of("Origin", ORIGIN));
      assertThat(r.statusCode()).isEqualTo(401);
      assertThat(r.headers().firstValue("set-cookie")).isEmpty();
    }
    HttpResponse<String> ok = login(alice, Map.of("Origin", ORIGIN));
    assertThat(ok.statusCode()).isEqualTo(200);
    String cookie = ok.headers().firstValue("set-cookie").orElseThrow();
    assertThat(cookie)
        .startsWith("__Host-fuzegate-console=")
        .contains("; Path=/")
        .contains("; Secure")
        .contains("; HttpOnly")
        .contains("; SameSite=Strict")
        .doesNotContain("Domain=");
    JsonObject session = json(ok);
    assertThat(string(session, "tenant_id")).isEqualTo(TENANT);
    assertThat(string(session, "principal_id")).isEqualTo(ALICE);
    assertThat(ok.body()).doesNotContain(alice);
    assertThat(ok.headers().firstValue("content-security-policy").orElseThrow())
        .contains("default-src 'none'")
        .contains("frame-ancestors 'none'");
    assertThat(ok.headers().firstValue("cache-control")).contains("no-store");
    assertThat(ok.headers().firstValue("x-content-type-options")).contains("nosniff");
    assertThat(ok.headers().firstValue("x-frame-options")).contains("DENY");
    // Without the cookie nothing is served, and a bearer token is not a console credential.
    assertThat(service.get("/console/v1/approvals").statusCode()).isEqualTo(401);
    assertThat(
            service
                .get("/console/v1/approvals", Map.of("Authorization", "Bearer " + alice))
                .statusCode())
        .isEqualTo(401);
  }

  @Test
  @Tag("INV-06")
  @Tag("AT-APPR-04")
  void aStateChangeNeedsTheConsoleOriginAndTheSessionsOwnCsrfToken() throws SQLException {
    Opened opened = opened();
    Browser alice = signIn("idp-alice");
    Browser alsoAlice = signIn("idp-alice");
    String digest = previewDigest(alice, opened.approvalId());
    String path = "/console/v1/approvals/" + opened.approvalId() + "/decision";
    String body = decision("APPROVE", digest, "");
    for (Map<String, String> headers :
        List.of(
            Map.of("Origin", ORIGIN),
            Map.of("Origin", ORIGIN, "X-FuzeGate-CSRF", "not-the-token"),
            Map.of("Origin", ORIGIN, "X-FuzeGate-CSRF", alsoAlice.csrf()),
            Map.of("Origin", "https://attacker.example", "X-FuzeGate-CSRF", alice.csrf()),
            Map.of("X-FuzeGate-CSRF", alice.csrf()),
            Map.of(
                "Origin",
                ORIGIN,
                "X-FuzeGate-CSRF",
                alice.csrf(),
                "Sec-Fetch-Site",
                "cross-site"))) {
      HttpResponse<String> r = post(alice, path, body, headers);
      assertThat(r.statusCode()).as(headers.toString()).isEqualTo(403);
    }
    assertThat(votes(opened.approvalId())).isZero();
    HttpResponse<String> approved = send(alice, path, body);
    assertThat(approved.statusCode()).as(approved.body()).isEqualTo(200);
    assertThat(approved.body()).contains("\"status\":\"APPROVED\"");
    assertThat(votes(opened.approvalId())).isOne();
  }

  @Test
  @Tag("ADV-05")
  @Tag("AT-APPR-01")
  @Tag("AT-APPR-05")
  void anEditedPageCannotChangeWhatIsApproved() throws SQLException {
    Opened opened = opened();
    Browser alice = signIn("idp-alice");
    HttpResponse<String> view = get(alice, "/console/v1/approvals/" + opened.approvalId());
    assertThat(view.statusCode()).isEqualTo(200);
    JsonObject approval = object(json(view), "approval");
    // The agent's rationale is only ever returned as labelled, unverified text.
    assertThat(object(approval, "unverified_agent_rationale").toString()).contains("UNVERIFIED");
    String digest = string(approval, "trusted_preview_digest");
    String path = "/console/v1/approvals/" + opened.approvalId() + "/decision";
    // A digest of an edited preview is a different preview.
    String edited = "sha256:" + "0".repeat(64);
    assertThat(send(alice, path, decision("APPROVE", edited, "")).statusCode()).isEqualTo(409);
    // Preview content, amounts, targets or an override can never ride along with a decision.
    for (String extra :
        List.of(
            ",\"trusted_preview\":{\"amount\":{\"minor_units\":1,\"currency\":\"USD\"}}",
            ",\"amount\":{\"minor_units\":999999,\"currency\":\"USD\"}",
            ",\"target\":\"order-B-1\"",
            ",\"override\":true")) {
      HttpResponse<String> r = send(alice, path, decision("APPROVE", digest, extra));
      assertThat(r.statusCode()).as(extra).isEqualTo(400);
    }
    // Typed confirmation is compared with the trusted values, not with what the page shows.
    String wrongAmount =
        "{\"decision\":\"APPROVE\",\"preview_digest\":\""
            + digest
            + "\",\"confirmation\":{\"TARGET\":\"order-A-1\",\"AMOUNT\":\"0.01 USD\"}}";
    assertThat(send(alice, path, wrongAmount).statusCode()).isEqualTo(422);
    assertThat(votes(opened.approvalId())).isZero();
    assertThat(WORLD.actionState(opened.actionId())).isEqualTo("AWAITING_APPROVAL");
  }

  @Test
  @Tag("AT-APPR-04")
  @Tag("GNG-04")
  void anotherTenantsObjectsAreNotFoundThroughTheConsole() throws SQLException {
    Opened opened = opened();
    Browser dave = signIn("idp-dave");
    assertThat(get(dave, "/console/v1/approvals").body()).doesNotContain(opened.approvalId());
    for (String path :
        List.of(
            "/console/v1/approvals/" + opened.approvalId(),
            "/console/v1/actions/" + opened.actionId(),
            "/console/v1/tasks/" + opened.task().taskId().value(),
            "/console/v1/tasks/" + opened.task().taskId().value() + "/impact")) {
      HttpResponse<String> r = get(dave, path);
      assertThat(r.statusCode()).as(path).isEqualTo(404);
      assertThat(r.body()).doesNotContain(opened.task().taskId().value());
    }
    Browser alice = signIn("idp-alice");
    String digest = previewDigest(alice, opened.approvalId());
    assertThat(
            send(
                    dave,
                    "/console/v1/approvals/" + opened.approvalId() + "/decision",
                    decision("APPROVE", digest, ""))
                .statusCode())
        .isEqualTo(404);
    assertThat(
            send(
                    dave,
                    "/console/v1/tasks/" + opened.task().taskId().value() + "/lifecycle",
                    "{\"to_state\":\"PAUSED\",\"reason\":\"OPERATOR_PAUSE\"}")
                .statusCode())
        .isEqualTo(404);
    assertThat(votes(opened.approvalId())).isZero();
    assertThat(get(dave, "/console/v1/tasks").body())
        .doesNotContain(opened.task().taskId().value());
  }

  @Test
  @Tag("AT-APPR-08")
  void aHardDenyHasNoOverrideAnywhere() throws SQLException {
    Opened opened = opened();
    Browser alice = signIn("idp-alice");
    String digest = previewDigest(alice, opened.approvalId());
    String path = "/console/v1/approvals/" + opened.approvalId() + "/decision";
    HttpResponse<String> denied = send(alice, path, decision("DENY", digest, ""));
    assertThat(denied.statusCode()).as(denied.body()).isEqualTo(200);
    assertThat(denied.body()).contains("\"status\":\"DENIED\"");
    JsonObject action = json(get(alice, "/console/v1/actions/" + opened.actionId()));
    assertThat(string(action, "state")).isEqualTo("DENIED");
    assertThat(bool(action, "hard_denied")).isTrue();
    assertThat(bool(action, "override_available")).isFalse();
    // A deny is final: a later approval, another approver, or an invented override changes nothing.
    assertThat(send(alice, path, decision("APPROVE", digest, "")).statusCode()).isEqualTo(409);
    Browser initiator = signIn("idp-initiator");
    assertThat(send(initiator, path, decision("APPROVE", digest, "")).statusCode()).isEqualTo(409);
    for (String override :
        List.of(
            "/console/v1/actions/" + opened.actionId() + "/override",
            "/console/v1/approvals/" + opened.approvalId() + "/override",
            "/control/v1/approvals/" + opened.approvalId() + "/override")) {
      assertThat(send(alice, override, "{}").statusCode()).as(override).isEqualTo(404);
    }
    assertThat(WORLD.actionState(opened.actionId())).isEqualTo("DENIED");
  }

  @Test
  @Tag("AT-APPR-07")
  @Tag("AT-APPR-04")
  void roleAndMfaAreEnforcedByTheBackendWhateverThePageShows() throws SQLException {
    Opened opened = opened();
    Claims pwdOnly = new Claims().subject("idp-alice");
    pwdOnly.amr = List.of("pwd");
    Browser noMfa = browser(IDP.token(pwdOnly));
    JsonObject view = json(get(noMfa, "/console/v1/approvals/" + opened.approvalId()));
    assertThat(bool(object(view, "caller_hints"), "mfa_present")).isFalse();
    String digest = string(object(view, "approval"), "trusted_preview_digest");
    String path = "/console/v1/approvals/" + opened.approvalId() + "/decision";
    HttpResponse<String> r = send(noMfa, path, decision("APPROVE", digest, ""));
    assertThat(r.statusCode()).isEqualTo(403);
    assertThat(r.body()).contains("MFA_REQUIRED");
    Browser carol = signIn("idp-carol");
    HttpResponse<String> noRole = send(carol, path, decision("APPROVE", digest, ""));
    assertThat(noRole.statusCode()).isEqualTo(403);
    assertThat(noRole.body()).contains("APPROVER_ROLE_MISSING");
    assertThat(votes(opened.approvalId())).isZero();
  }

  @Test
  @Tag("TINV-09")
  @Tag("AT-TASK-30")
  @Tag("FS-09")
  void pausingTheTaskShowsResidualsAndTheOpenPreviewNeedsReapproval() throws SQLException {
    Opened opened = opened();
    Browser alice = signIn("idp-alice");
    String digest = previewDigest(alice, opened.approvalId());
    String task = opened.task().taskId().value();
    JsonObject detail = json(get(alice, "/console/v1/tasks/" + task));
    assertThat(string(detail, "objective_label")).isEqualTo("DESCRIPTIVE_ONLY_NOT_AUTHORIZATION");
    assertThat(string(object(detail, "summary"), "lifecycle_state")).isEqualTo("ACTIVE");
    assertThat(object(detail, "contract").toString()).contains("order-A-1");
    HttpResponse<String> paused =
        send(
            alice,
            "/console/v1/tasks/" + task + "/lifecycle",
            "{\"to_state\":\"PAUSED\",\"reason\":\"OPERATOR_PAUSE\"}");
    assertThat(paused.statusCode()).as(paused.body()).isEqualTo(200);
    JsonObject report = json(paused);
    assertThat(object(report, "invalidation").toString())
        .contains("invalidated_approvals")
        .contains("unknown_reservations_still_held");
    assertThat(string(object(report, "residual"), "lifecycle_state")).isEqualTo("PAUSED");
    JsonObject stale = json(get(alice, "/console/v1/approvals/" + opened.approvalId()));
    JsonObject freshness = object(stale, "freshness");
    assertThat(bool(freshness, "reapproval_required")).isTrue();
    assertThat(freshness.get("stale_reason")).isPresent();
    HttpResponse<String> late =
        send(
            alice,
            "/console/v1/approvals/" + opened.approvalId() + "/decision",
            decision("APPROVE", digest, ""));
    assertThat(late.statusCode()).isEqualTo(409);
    assertThat(votes(opened.approvalId())).isZero();
    // Resumption is a separate review route with its own digest, never an action approval.
    JsonObject impact = json(get(alice, "/console/v1/tasks/" + task + "/impact"));
    assertThat(object(impact, "impact").toString()).contains("RESUMPTION");
  }

  @Test
  @Tag("TINV-04")
  @Tag("AT-TASK-22")
  @Tag("TASK-06")
  void aConsoleDraftNeedsClarificationAndCarriesNoAuthority() {
    Browser initiator = signIn("idp-initiator");
    String draft =
        "{\"draft\":{\"schema_version\":\"fuzegate.task-draft.v1\",\"template_id\":\""
            + TEMPLATE.id().value()
            + "\",\"template_version\":"
            + TEMPLATE.version()
            + ",\"objective\":\"Refund everyone who complained\",\"operations\":"
            + "[\"refund.create\"],\"resources\":[],\"unresolved_targets\":"
            + "[\"everyone who complained\"],\"workloads\":[],\"completion_conditions\":[]}}";
    HttpResponse<String> r = send(initiator, "/console/v1/task-drafts", draft);
    assertThat(r.statusCode()).as(r.body()).isEqualTo(200);
    assertThat(r.body())
        .contains("NEEDS_CLARIFICATION")
        .contains("ENVIRONMENT_MISSING")
        .doesNotContain("task_id");
    // The browser cannot claim a model did or did not write it, or smuggle authority.
    String smuggled = draft.substring(0, draft.length() - 1) + ",\"model_generated\":false}";
    assertThat(send(initiator, "/console/v1/task-drafts", smuggled).statusCode()).isEqualTo(400);
    assertThat(get(initiator, "/console/v1/task-templates").body()).contains(TEMPLATE.id().value());
  }

  @Test
  @Tag("AT-ID-01")
  void logoutAndADisabledIdentityEndTheSession() throws SQLException {
    Browser carol = signIn("idp-carol");
    assertThat(get(carol, "/console/v1/session").statusCode()).isEqualTo(200);
    HttpResponse<String> out = send(carol, "/console/v1/session/logout", "");
    assertThat(out.statusCode()).isEqualTo(200);
    assertThat(out.headers().firstValue("set-cookie").orElseThrow()).contains("Max-Age=0");
    assertThat(get(carol, "/console/v1/session").statusCode()).isEqualTo(401);
    Browser again = signIn("idp-carol");
    assertThat(get(again, "/console/v1/coverage").body()).contains("model.generate");
    WORLD.owner(
        "update fuzegate.human_identities set status = 'SUSPENDED' where issuer = ?"
            + " and subject = 'idp-carol'",
        IDP.issuer());
    try {
      assertThat(get(again, "/console/v1/approvals").statusCode()).isEqualTo(401);
      assertThat(get(again, "/console/v1/session").statusCode()).isEqualTo(401);
    } finally {
      WORLD.owner(
          "update fuzegate.human_identities set status = 'ACTIVE' where issuer = ?"
              + " and subject = 'idp-carol'",
          IDP.issuer());
    }
  }
}
