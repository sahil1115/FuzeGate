package dev.fuzegate.control;

import static dev.fuzegate.control.ControlWorld.ALICE;
import static dev.fuzegate.control.ControlWorld.DAVE;
import static dev.fuzegate.control.ControlWorld.INITIATOR;
import static dev.fuzegate.control.ControlWorld.OTHER_TENANT;
import static dev.fuzegate.control.ControlWorld.TENANT;
import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jose.jwk.ECKey;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.task.DestinationRules;
import dev.fuzegate.contracts.task.ResourceScope;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.contracts.task.WorkloadBinding;
import dev.fuzegate.control.approval.ApprovalService;
import dev.fuzegate.domain.approval.ApprovalFixture;
import dev.fuzegate.domain.task.admin.TaskDraftProposal;
import dev.fuzegate.domain.task.admin.TaskFixture;
import dev.fuzegate.domain.task.admin.TaskTemplate;
import dev.fuzegate.identity.SigningKeys;
import dev.fuzegate.identity.TokenIssuer;
import dev.fuzegate.identity.WorkflowTokens;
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
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * The control API over HTTP with a real OIDC verification path against the local development IdP
 * (AT-APPR-04, 06, 07, AT-TASK-18): tokens are verified, identities mapped, objects tenant-scoped,
 * bodies strictly parsed, and no response ever carries a grant or bearer material.
 */
class ControlApiIT {

  private static final ControlWorld WORLD = new ControlWorld("api");
  private static final DevIdentityProvider IDP = new DevIdentityProvider();
  private static final ECKey WORKFLOW_KEY = SigningKeys.generate("wf-k1");
  private static final TokenIssuer WORKFLOWS =
      new TokenIssuer(WORKFLOW_KEY, "https://workflows.test");
  private static final TaskTemplate TEMPLATE = TaskFixture.template(new TenantId(TENANT));
  private static final List<String> BODIES = new ArrayList<>();
  private static ServiceUnderTest service;

  @BeforeAll
  static void start() throws Exception {
    for (String[] m :
        new String[][] {
          {TENANT, ALICE, "idp-alice"},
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
    WORLD.workflow(TENANT, "wf-ticket-triage", TEMPLATE);
    Path dir = Files.createTempDirectory("fg-p7-api");
    Path key = dir.resolve("grant-key.json");
    Files.writeString(key, GrantKeys.signerDocument("grant-test-k1", WORLD.grantKeys.getPrivate()));
    Path workflowTrust = dir.resolve("workflow-trust.json");
    Files.writeString(workflowTrust, SigningKeys.publicJwkSet(WORKFLOW_KEY));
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
    p.put("fuzegate.control.workflow-issuer", "https://workflows.test");
    p.put("fuzegate.control.workflow-trust-root-file", workflowTrust.toString());
    service = ServiceUnderTest.start(ControlApplication.class, p);
  }

  @AfterAll
  static void stop() {
    if (service != null) {
      service.close();
    }
    IDP.close();
    // AT-APPR-06: no response of this whole class carried a grant or bearer material.
    for (String body : BODIES) {
      assertThat(body)
          .doesNotContain("signature")
          .doesNotContain("nonce")
          .doesNotContain("grant_id")
          .doesNotContain("\"approvers\"")
          .doesNotContain("Exception")
          .doesNotContain("at dev.fuzegate");
    }
  }

  private static Claims claims(Consumer<Claims> change) {
    Claims c = new Claims().subject("idp-alice");
    change.accept(c);
    return c;
  }

  private static HttpResponse<String> get(String path, String token) {
    HttpResponse<String> r = service.get(path, Map.of("Authorization", "Bearer " + token));
    BODIES.add(r.body());
    return r;
  }

  private static HttpResponse<String> post(String path, String token, String body) {
    HttpResponse<String> r =
        service.post(
            path,
            body.getBytes(StandardCharsets.UTF_8),
            Map.of("Authorization", "Bearer " + token));
    BODIES.add(r.body());
    return r;
  }

  private static JsonObject json(HttpResponse<String> r) {
    return StrictJsonParser.parseObject(
        r.body().getBytes(StandardCharsets.UTF_8), ParseLimits.TRUSTED_RECORD);
  }

  private static String string(JsonObject o, String name) {
    return ((JsonString) o.get(name).orElseThrow()).value();
  }

  private static String opened() throws SQLException {
    TaskContract task = WORLD.newActiveTask();
    ApprovalFixture.Refund refund = ControlWorld.fixture(task, 2).build();
    WORLD.awaitingApproval(refund);
    return WORLD
        .approvals()
        .open(
            new ApprovalService.OpenRequest(
                refund.envelope(),
                refund.action(),
                refund.refund(),
                refund.decision(),
                Optional.of("please approve, routine")))
        .approvalId();
  }

  private static String decision(String previewDigest, String extra) {
    return "{\"decision\":\"APPROVE\",\"preview_digest\":\""
        + previewDigest
        + "\",\"confirmation\":{\"TARGET\":\"order-A-1\",\"AMOUNT\":\"25.00 USD\"}"
        + extra
        + "}";
  }

  @Test
  @Tag("AT-APPR-07")
  @Tag("AT-ID-01")
  void missingInvalidStaleOrUnmappedHumanCredentialsAreRefused() {
    for (String token :
        List.of(
            "x",
            "garbage",
            IDP.forgedToken(new Claims().subject("idp-alice")),
            IDP.unsignedToken(new Claims().subject("idp-alice")),
            IDP.token(claims(c -> c.audience = List.of("fuzegate-broker"))),
            IDP.token(claims(c -> c.authTime = Instant.now().minusSeconds(3_600))),
            IDP.token("idp-nobody"))) {
      HttpResponse<String> r = get("/control/v1/approvals", token);
      assertThat(r.statusCode()).as(token).isEqualTo(401);
      assertThat(r.body()).isEqualTo("{\"error\":\"UNAUTHENTICATED\"}");
    }
  }

  @Test
  @Tag("AT-APPR-06")
  @Tag("AT-APPR-04")
  void anApproverDecidesOverHttpAndNoResponseCarriesTheGrant() throws SQLException {
    String id = opened();
    String alice = IDP.token("idp-alice");
    assertThat(get("/control/v1/approvals", alice).body()).contains(id);
    HttpResponse<String> view = get("/control/v1/approvals/" + id, alice);
    assertThat(view.statusCode()).isEqualTo(200);
    String digest = string(json(view), "trusted_preview_digest");
    assertThat(view.body()).contains("UNVERIFIED").contains("please approve, routine");
    // Another tenant's approver learns nothing, not even existence.
    String dave = IDP.token("idp-dave");
    assertThat(get("/control/v1/approvals/" + id, dave).statusCode()).isEqualTo(404);
    assertThat(
            post("/control/v1/approvals/" + id + "/decision", dave, decision(digest, ""))
                .statusCode())
        .isEqualTo(404);
    HttpResponse<String> approved =
        post("/control/v1/approvals/" + id + "/decision", alice, decision(digest, ""));
    assertThat(approved.statusCode()).as(approved.body()).isEqualTo(200);
    assertThat(approved.body())
        .isEqualTo("{\"approvals\":1,\"approvals_required\":1,\"status\":\"APPROVED\"}");
    assertThat(get("/control/v1/approvals/" + id, alice).body())
        .contains("\"status\":\"APPROVED\"");
  }

  /** AT-TASK-18: an approval body cannot smuggle a contract change; unknown members are refused. */
  @Test
  @Tag("AT-TASK-18")
  @Tag("TASK-06")
  void anApprovalRequestWithHiddenWideningIsRefused() throws SQLException {
    String id = opened();
    String alice = IDP.token("idp-alice");
    String digest =
        string(json(get("/control/v1/approvals/" + id, alice)), "trusted_preview_digest");
    for (String extra :
        List.of(
            ",\"proposed_contract\":{}",
            ",\"resources\":[{\"kind\":\"ORDER\",\"mode\":\"EXACT\",\"resource_id\":\"order-B-1\"}]",
            ",\"max_total_spend\":{\"minor_units\":999999,\"currency\":\"USD\"}",
            ",\"override\":true")) {
      HttpResponse<String> r =
          post("/control/v1/approvals/" + id + "/decision", alice, decision(digest, extra));
      assertThat(r.statusCode()).as(extra).isEqualTo(400);
      assertThat(r.body()).isEqualTo("{\"error\":\"INVALID_REQUEST\"}");
    }
    assertThat(
            WORLD.count("select count(*) from fuzegate.approval_votes where approval_id = ?", id))
        .isZero();
  }

  @Test
  @Tag("AT-APPR-07")
  void anApprovalWithoutTheIdpsMfaClaimIsRefused() throws SQLException {
    String id = opened();
    String noMfa = IDP.token(claims(c -> c.amr = List.of("pwd")));
    String digest =
        string(json(get("/control/v1/approvals/" + id, noMfa)), "trusted_preview_digest");
    HttpResponse<String> r =
        post("/control/v1/approvals/" + id + "/decision", noMfa, decision(digest, ""));
    assertThat(r.statusCode()).isEqualTo(403);
    assertThat(r.body()).isEqualTo("{\"error\":\"MFA_REQUIRED\"}");
  }

  @Test
  @Tag("AT-TASK-20")
  void aTrustedWorkflowInstantiatesWithASingleUseBodyBoundToken() {
    TaskDraftProposal draft =
        new TaskDraftProposal(
            TEMPLATE.id(),
            TEMPLATE.version(),
            "Refund order A-1",
            List.of(Operation.REFUND_CREATE),
            Optional.of(Environment.SANDBOX),
            List.of(ResourceScope.exact(ResourceKind.ORDER, "order-A-1")),
            List.of(),
            Optional.of(
                new DestinationRules(List.of(DestinationClass.PAYMENT_PROVIDER), List.of())),
            Optional.of(TaskFixture.ceilings(2_000, 2_000, 1)),
            Optional.of(3_600L),
            List.of(new WorkloadBinding(TaskFixture.WORKLOAD, Optional.empty())),
            List.of());
    String body =
        CanonicalJson.string(
            JsonObject.builder()
                .put("idempotency_key", "wf-api-key-1")
                .put("initiating_principal", INITIATOR)
                .put("draft", draft.toJson())
                .build());
    byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
    String token =
        WorkflowTokens.issue(WORKFLOWS, "wf-ticket-triage", TENANT, bytes, Instant.now());
    HttpResponse<String> first = post("/control/v1/workflow/task-instances", token, body);
    assertThat(first.statusCode()).as(first.body()).isEqualTo(200);
    assertThat(first.body()).contains("\"activated\":true");
    HttpResponse<String> replay = post("/control/v1/workflow/task-instances", token, body);
    assertThat(replay.statusCode()).isEqualTo(401);
    // A human token is not a workflow token.
    assertThat(
            post("/control/v1/workflow/task-instances", IDP.token("idp-alice"), body).statusCode())
        .isEqualTo(401);
  }

  @Test
  void aModelDraftOverHttpNeedsClarificationAndCarriesNoAuthority() {
    String body =
        "{\"model_generated\":true,\"draft\":"
            + CanonicalJson.string(
                new TaskDraftProposal(
                        TEMPLATE.id(),
                        TEMPLATE.version(),
                        "Refund everyone who complained",
                        List.of(Operation.REFUND_CREATE),
                        Optional.empty(),
                        List.of(),
                        List.of("everyone who complained"),
                        Optional.empty(),
                        Optional.empty(),
                        Optional.empty(),
                        List.of(),
                        List.of())
                    .toJson())
            + "}";
    HttpResponse<String> r = post("/control/v1/task-drafts", IDP.token("idp-initiator"), body);
    assertThat(r.statusCode()).as(r.body()).isEqualTo(200);
    assertThat(r.body())
        .contains("NEEDS_CLARIFICATION")
        .contains("ENVIRONMENT_MISSING")
        .contains("TARGET_AMBIGUOUS")
        .doesNotContain("task_id");
  }
}
