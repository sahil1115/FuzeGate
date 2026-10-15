package dev.fuzegate.e2e;

import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.control.ControlApplication;
import dev.fuzegate.domain.approval.ConfirmationField;
import dev.fuzegate.identity.grant.GrantKeys;
import dev.fuzegate.testing.DbRole;
import dev.fuzegate.testing.DevIdentityProvider;
import dev.fuzegate.testing.ServiceUnderTest;
import java.io.IOException;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.SQLException;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * TEST-ONLY Checkpoint C2 fixture: the real control service (Spring Boot, its own database role)
 * over HTTP against a {@link DispatchHarness} database, verifying human tokens from the local
 * development IdP (simulated MFA, never enterprise MFA) and signing grants with the harness's grant
 * key, so the harness's executors verify what this service issues. Every response body is kept for
 * the leakage checks.
 */
final class ControlPlane implements AutoCloseable {

  static final String ALICE_SUBJECT = "idp-alice";

  final DispatchHarness h;
  // The launcher's key only when the local demo sets DevIdentityProvider.KEY_FILE_PROPERTY.
  final DevIdentityProvider idp = DevIdentityProvider.configured();
  final ServiceUnderTest service;
  final List<String> bodies = new CopyOnWriteArrayList<>();
  private final Path dir;

  ControlPlane(DispatchHarness h) throws IOException, SQLException {
    this(h, Map.of());
  }

  /**
   * As above, with extra control properties (Phase 10: the broker service issuer and trust root of
   * the internal approval-request route).
   */
  ControlPlane(DispatchHarness h, Map<String, String> extra) throws IOException, SQLException {
    this.h = h;
    h.world.owner(
        "insert into fuzegate.human_identities (issuer, subject, tenant_id, principal_id, status)"
            + " values (?, ?, ?, ?, 'ACTIVE')",
        idp.issuer(),
        ALICE_SUBJECT,
        B2World.TENANT,
        DispatchHarness.ALICE);
    // Company authority the control plane checks before publishing a version: the initiator and
    // the workload hold the operations the contracts allow (the Phase 7 registry does the same).
    for (String operation : List.of("refund.create", "support.read")) {
      h.world.owner(
          "insert into fuzegate.principal_operation_grants (tenant_id, principal_id, operation)"
              + " values (?, ?, ?) on conflict do nothing",
          B2World.TENANT,
          dev.fuzegate.domain.task.admin.TaskFixture.INITIATOR.value(),
          operation);
      h.world.owner(
          "insert into fuzegate.workload_operation_grants (tenant_id, workload_id, operation)"
              + " values (?, 'wl-support-agent', ?) on conflict do nothing",
          B2World.TENANT,
          operation);
    }
    // Alice may also review task changes: her narrowing is applied at once.
    h.world.owner(
        "insert into fuzegate.control_roles (tenant_id, principal_id, role, operation)"
            + " values (?, ?, 'TASK_CHANGE_REVIEWER', '-') on conflict do nothing",
        B2World.TENANT,
        DispatchHarness.ALICE);
    this.dir = Files.createTempDirectory("fuzegate-c2-control");
    Path key = dir.resolve("grant-key.json");
    Files.writeString(key, GrantKeys.signerDocument("grant-p8-k1", h.grantKeys.getPrivate()));
    Map<String, String> p =
        ServiceUnderTest.baseProperties(
            h.world.p.db.jdbcUrl(h.world.database),
            DbRole.CONTROL.roleName(),
            h.world.p.db.password(DbRole.CONTROL));
    p.put("fuzegate.control.human-issuer", idp.issuer());
    p.put("fuzegate.control.human-audience", "fuzegate-control");
    p.put("fuzegate.control.human-mfa-amr", "mfa");
    p.put("fuzegate.control.human-max-auth-age", "PT10M");
    p.put("fuzegate.control.human-development-idp", "true");
    p.put("fuzegate.control.grant-signing-key-file", key.toString());
    p.put("fuzegate.control.expansion-delay", "PT0S");
    p.putAll(extra);
    this.service = ServiceUnderTest.start(ControlApplication.class, p);
  }

  /** A fresh human token for Alice from the local development IdP. */
  String alice() {
    return idp.token(ALICE_SUBJECT);
  }

  HttpResponse<String> get(String path, String token) {
    HttpResponse<String> r = service.get(path, Map.of("Authorization", "Bearer " + token));
    bodies.add(r.body());
    return r;
  }

  HttpResponse<String> post(String path, String token, String body) {
    HttpResponse<String> r =
        service.post(
            path,
            body.getBytes(StandardCharsets.UTF_8),
            Map.of("Authorization", "Bearer " + token));
    bodies.add(r.body());
    return r;
  }

  static JsonObject json(HttpResponse<String> r) {
    return StrictJsonParser.parseObject(
        r.body().getBytes(StandardCharsets.UTF_8), ParseLimits.TRUSTED_RECORD);
  }

  /**
   * Alice reviews the approval over HTTP (the trusted preview she is shown) and approves exactly
   * what she saw, typing the target and amount.
   */
  HttpResponse<String> approve(DispatchHarness.Pending pending) {
    String token = alice();
    HttpResponse<String> view = get("/control/v1/approvals/" + pending.approvalId(), token);
    if (view.statusCode() != 200) {
      return view;
    }
    String preview = ((JsonString) json(view).get("trusted_preview_digest").orElseThrow()).value();
    Map<ConfirmationField, String> typed = DispatchHarness.confirmation(pending);
    String body =
        "{\"decision\":\"APPROVE\",\"preview_digest\":\""
            + preview
            + "\",\"confirmation\":{\"TARGET\":\""
            + typed.get(ConfirmationField.TARGET)
            + "\",\"AMOUNT\":\""
            + typed.get(ConfirmationField.AMOUNT)
            + "\"}}";
    return post("/control/v1/approvals/" + pending.approvalId() + "/decision", token, body);
  }

  /** Alice pauses the task over HTTP. */
  HttpResponse<String> pause(TaskContract task) {
    return post(
        "/control/v1/tasks/" + task.taskId().value() + "/lifecycle",
        alice(),
        "{\"to_state\":\"PAUSED\",\"reason\":\"C2_PAUSE\"}");
  }

  /** Alice moves the task to {@code toState} (PAUSED, COMPLETED or REVOKED) over HTTP. */
  HttpResponse<String> lifecycle(TaskContract task, String toState, String reason) {
    return post(
        "/control/v1/tasks/" + task.taskId().value() + "/lifecycle",
        alice(),
        "{\"to_state\":\"" + toState + "\",\"reason\":\"" + reason + "\"}");
  }

  /**
   * Alice (a change reviewer) proposes the next version over HTTP; a narrowing publishes at once.
   */
  HttpResponse<String> change(TaskContract proposed, String reason) {
    return post(
        "/control/v1/tasks/" + proposed.taskId().value() + "/changes",
        alice(),
        "{\"proposed_contract\":"
            + CanonicalJson.string(proposed.toJson())
            + ",\"reason\":\""
            + reason
            + "\"}");
  }

  @Override
  public void close() throws IOException {
    service.close();
    idp.close();
    try (var files = Files.list(dir)) {
      for (Path f : files.toList()) {
        Files.deleteIfExists(f);
      }
    }
    Files.deleteIfExists(dir);
  }
}
