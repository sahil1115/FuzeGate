package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.supervisor.kill.KillCoordinator;
import dev.fuzegate.testing.DbRole;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.sql.Connection;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Console tenant-containment summary (ADR-0019 note, CTS-D1..D6, provisional ENV-LOCAL): {@code GET
 * /console/v1/tenant-containment} on the real control service's console session gateway, over real
 * PostgreSQL. Kills go through the supervisor's own {@code KillCoordinator}, and recovery through
 * its existing human path. Every refusal must carry no state field and {@code Cache-Control:
 * no-store}.
 */
@Tag("AT-CTS")
class ConsoleTenantContainmentIT {

  static final String ROUTE = "/console/v1/tenant-containment";
  static final String ORIGIN = "http://127.0.0.1:4173";
  static final String GLOBEX = "tenant-globex";
  static final Set<String> MEMBERS =
      Set.of(
          "schema_version",
          "tenant_id",
          "observed_at",
          "kill_state",
          "lease_current_at_generation",
          "restore_fence_blocks_actions",
          "containment_permits_actions",
          "scope");
  static final List<String> STATE_FIELDS =
      List.of(
          "kill_state",
          "lease_current_at_generation",
          "restore_fence_blocks_actions",
          "containment_permits_actions",
          "observed_at");
  private static final String ISSUER = "https://operators.cts.test";

  private ReplyHarness r;

  @AfterEach
  void close() throws Exception {
    if (r != null) {
      try {
        r.t.h.world.p.db.administer("alter role fuzegate_control login");
        r.t.h.world.owner(
            "grant execute on function fuzegate.console_tenant_containment(text, text)"
                + " to fuzegate_control");
      } catch (Exception e) {
        // the function is absent before V24 (the red run): nothing to restore
      } finally {
        r.close();
      }
    }
  }

  // ------------------------------------------------------------------------------------------
  // fixture
  // ------------------------------------------------------------------------------------------

  private void start(String name) throws Exception {
    start(name, Map.of());
  }

  private void start(String name, Map<String, String> extra) throws Exception {
    java.util.Map<String, String> p = new java.util.HashMap<>(extra);
    p.put("fuzegate.control.console.origin", ORIGIN);
    r = new ReplyHarness(name, p);
  }

  private B2World world() {
    return r.t.h.world;
  }

  /** A mapped human of {@code tenant} at the development IdP, optionally with one control role. */
  private void human(String tenant, String subject, String principal, Optional<String> role)
      throws Exception {
    world()
        .owner(
            "insert into fuzegate.principals (tenant_id, principal_id, status)"
                + " values (?, ?, 'ACTIVE') on conflict do nothing",
            tenant,
            principal);
    world()
        .owner(
            "insert into fuzegate.human_identities (issuer, subject, tenant_id, principal_id,"
                + " status) values (?, ?, ?, ?, 'ACTIVE') on conflict do nothing",
            r.t.control.idp.issuer(),
            subject,
            tenant,
            principal);
    if (role.isPresent()) {
      world()
          .owner(
              "insert into fuzegate.control_roles (tenant_id, principal_id, role, operation)"
                  + " values (?, ?, ?, ?) on conflict do nothing",
              tenant,
              principal,
              role.get(),
              // An approver role is held per operation; the task roles are not.
              role.get().equals("ACTION_APPROVER") ? "support.read" : "-");
    }
  }

  /** A console session cookie for {@code subject} (simulated MFA at the development IdP). */
  private String session(String subject) {
    HttpResponse<String> s =
        r.t.control.service.post(
            "/console/v1/session",
            new byte[0],
            Map.of("Authorization", "Bearer " + r.t.control.idp.token(subject), "Origin", ORIGIN));
    assertThat(s.statusCode()).as(s.body()).isEqualTo(200);
    String setCookie = s.headers().firstValue("set-cookie").orElseThrow();
    return setCookie.substring(0, setCookie.indexOf(';'));
  }

  private HttpResponse<String> read(String cookie) {
    return read(cookie, ROUTE);
  }

  private HttpResponse<String> read(String cookie, String path) {
    return cookie == null
        ? r.t.control.service.get(path, Map.of())
        : r.t.control.service.get(path, Map.of("Cookie", cookie));
  }

  private static Map<String, Object> body(HttpResponse<String> response) {
    return SdkWorld.map(response.body());
  }

  /** A refusal: the status, no state field, and never cached. */
  private static void refused(HttpResponse<String> response, int status) {
    assertThat(response.statusCode()).as(response.body()).isEqualTo(status);
    for (String field : STATE_FIELDS) {
      assertThat(response.body()).doesNotContain("\"" + field + "\"");
    }
    assertThat(response.headers().firstValue("cache-control")).contains("no-store");
  }

  private static Map<String, Object> observed(HttpResponse<String> response) {
    assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
    assertThat(response.headers().firstValue("cache-control")).contains("no-store");
    Map<String, Object> b = body(response);
    assertThat(b.keySet()).isEqualTo(MEMBERS);
    assertThat(b)
        .containsEntry("schema_version", "fuzegate.console-tenant-containment.v1")
        .containsEntry("scope", "TENANT_CONTAINMENT_ONLY");
    Instant.parse((String) b.get("observed_at"));
    return b;
  }

  private void renewFor(int ttlSeconds) throws Exception {
    try (Connection c = world().connect(DbRole.SUPERVISOR)) {
      B2World.exec(
          c,
          "select fuzegate.renew_kill_leases('test-lease-fixture', ?, array[]::text[])",
          ttlSeconds);
    }
  }

  // ------------------------------------------------------------------------------------------
  // authentication, roles, isolation
  // ------------------------------------------------------------------------------------------

  /** AT-CTS-01: no cookie, a logged-out session and an idle-expired session: 401, no state. */
  @Test
  @Tag("AT-CTS-01")
  void noSessionAnEndedSessionAndAnExpiredSessionAreRefusedWithoutState() throws Exception {
    start("cts_sessions", Map.of("fuzegate.control.console.idle-timeout", "PT3S"));
    refused(read(null), 401);
    refused(read("__Host-fuzegate-console=not-a-session"), 401);
    HttpResponse<String> signIn =
        r.t.control.service.post(
            "/console/v1/session",
            new byte[0],
            Map.of(
                "Authorization",
                "Bearer " + r.t.control.idp.token(ControlPlane.ALICE_SUBJECT),
                "Origin",
                ORIGIN));
    String setCookie = signIn.headers().firstValue("set-cookie").orElseThrow();
    String ended = setCookie.substring(0, setCookie.indexOf(';'));
    observed(read(ended));
    // A logout (the console's sign-out, with its CSRF token) ends the session.
    HttpResponse<String> logout =
        r.t.control.service.post(
            "/console/v1/session/logout",
            new byte[0],
            Map.of(
                "Cookie",
                ended,
                "Origin",
                ORIGIN,
                "X-FuzeGate-CSRF",
                (String) body(signIn).get("csrf_token")));
    assertThat(logout.statusCode()).as(logout.body()).isLessThan(300);
    refused(read(ended), 401);
    String expiring = session(ControlPlane.ALICE_SUBJECT);
    observed(read(expiring));
    Thread.sleep(4_000);
    refused(read(expiring), 401);
  }

  /**
   * AT-CTS-02: a mapped ACTIVE human of the tenant without any control role is refused (403, no
   * state). The database function itself returns no state for that principal.
   */
  @Test
  @Tag("AT-CTS-02")
  void aMappedHumanWithoutAControlRoleIsRefusedWithoutState() throws Exception {
    start("cts_no_role");
    human(B2World.TENANT, "idp-norole", "user-norole", Optional.empty());
    refused(read(session("idp-norole")), 403);
    assertThat(body(read(session("idp-norole")))).containsEntry("error", "NOT_AUTHORIZED");
    try (Connection c = world().connect(DbRole.CONTROL)) {
      List<Map<String, Object>> rows =
          query(
              c,
              "select * from fuzegate.console_tenant_containment(?, ?)",
              B2World.TENANT,
              "user-norole");
      assertThat(rows).hasSize(1);
      assertThat(rows.get(0).get("authorized")).isEqualTo(false);
      assertThat(rows.get(0).get("kill_state")).isNull();
      assertThat(rows.get(0).get("lease_current")).isNull();
      assertThat(rows.get(0).get("fence_blocks")).isNull();
    }
    // Each of the three roles is enough.
    for (String role : List.of("ACTION_APPROVER", "TASK_ACTIVATOR", "TASK_CHANGE_REVIEWER")) {
      String subject = "idp-" + role.toLowerCase(java.util.Locale.ROOT).replace('_', '-');
      human(B2World.TENANT, subject, "user-" + subject.substring(4), Optional.of(role));
      observed(read(session(subject)));
    }
  }

  /** AT-CTS-03: a human suspended mid-session loses the session at the next read. */
  @Test
  @Tag("AT-CTS-03")
  void aHumanRevokedMidSessionLosesTheSession() throws Exception {
    start("cts_revoked");
    human(B2World.TENANT, "idp-carol", "user-carol", Optional.of("TASK_CHANGE_REVIEWER"));
    String cookie = session("idp-carol");
    observed(read(cookie));
    world()
        .owner(
            "update fuzegate.human_identities set status = 'SUSPENDED' where subject = ?",
            "idp-carol");
    refused(read(cookie), 401);
    refused(read(cookie), 401);
  }

  /**
   * AT-CTS-04: the tenant comes only from the session. A globex human sees only globex; a query
   * parameter (even one naming the other tenant) is refused with 400 and no state.
   */
  @Test
  @Tag("AT-CTS-04")
  void theTenantComesOnlyFromTheSessionAndParametersAreRefused() throws Exception {
    start("cts_isolation");
    world()
        .owner(
            "insert into fuzegate.kill_switches (tenant_id, generation, state, reason_code)"
                + " values (?, 0, 'LIVE', 'PROVISIONED') on conflict do nothing",
            GLOBEX);
    human(GLOBEX, "idp-dave", "user-dave", Optional.of("TASK_CHANGE_REVIEWER"));
    r.rig.killAndVerify(
        new KillCoordinator.KillRequest(B2World.TENANT, Optional.empty(), "CTS_HALT", false));
    String dave = session("idp-dave");
    Map<String, Object> globex = observed(read(dave));
    assertThat(globex).containsEntry("tenant_id", GLOBEX).containsEntry("kill_state", "LIVE");
    assertThat(read(dave).body()).doesNotContain(B2World.TENANT);
    String alice = session(ControlPlane.ALICE_SUBJECT);
    assertThat(observed(read(alice)))
        .containsEntry("tenant_id", B2World.TENANT)
        .containsEntry("kill_state", "HALTED");
    refused(read(dave, ROUTE + "?tenant=" + B2World.TENANT), 400);
    refused(read(alice, ROUTE + "?tenant=" + GLOBEX), 400);
    refused(read(alice, ROUTE + "?x=1"), 400);
  }

  // ------------------------------------------------------------------------------------------
  // observed containment
  // ------------------------------------------------------------------------------------------

  /**
   * AT-CTS-05, 07, 08: LIVE with a current lease and no fence permits (positive control); an
   * expired lease and then no lease row at all never permit; a renewal permits again.
   */
  @Test
  @Tag("AT-CTS-05")
  @Tag("AT-CTS-07")
  @Tag("AT-CTS-08")
  void theLiveTenantWithACurrentLeaseAndNoFencePermits() throws Exception {
    start("cts_lease");
    String alice = session(ControlPlane.ALICE_SUBJECT);
    assertThat(observed(read(alice)))
        .containsEntry("kill_state", "LIVE")
        .containsEntry("lease_current_at_generation", true)
        .containsEntry("restore_fence_blocks_actions", false)
        .containsEntry("containment_permits_actions", true);
    r.t.h.leasing(false);
    renewFor(5);
    Thread.sleep(6_000);
    assertThat(observed(read(alice)))
        .containsEntry("kill_state", "LIVE")
        .containsEntry("lease_current_at_generation", false)
        .containsEntry("containment_permits_actions", false);
    try (Connection c = world().connect(DbRole.MIGRATOR)) {
      c.setAutoCommit(false);
      B2World.exec(c, "alter table fuzegate.kill_leases disable trigger kill_leases_no_delete");
      B2World.exec(c, "delete from fuzegate.kill_leases where tenant_id = ?", B2World.TENANT);
      B2World.exec(c, "alter table fuzegate.kill_leases enable trigger kill_leases_no_delete");
      c.commit();
    }
    assertThat(observed(read(alice)))
        .containsEntry("lease_current_at_generation", false)
        .containsEntry("containment_permits_actions", false);
    r.t.h.leasing(true);
    assertThat(observed(read(alice))).containsEntry("containment_permits_actions", true);
  }

  /**
   * AT-CTS-06, 09: after a tenant kill through the supervisor's coordinator the tenant is HALTED
   * and nothing permits (the task lifecycle is unchanged). After the human recovery, before any
   * renewal, the tenant is LIVE but the lease belongs to an older generation: still no permit. A
   * renewal at the new generation permits again.
   */
  @Test
  @Tag("AT-CTS-06")
  @Tag("AT-CTS-09")
  void aHaltedTenantAndAStaleGenerationLeaseNeverPermit() throws Exception {
    start("cts_halted");
    world()
        .owner(
            "insert into fuzegate.operators (issuer, subject, tenant_id, operator_id, may_kill,"
                + " may_recover, status) values (?, 'bob-lead', ?, 'op-bob', false, true,"
                + " 'ACTIVE')",
            ISSUER,
            B2World.TENANT);
    String alice = session(ControlPlane.ALICE_SUBJECT);
    Map<String, Object> killed =
        r.rig.killAndVerify(
            new KillCoordinator.KillRequest(B2World.TENANT, Optional.empty(), "CTS_HALT", false));
    long generation =
        ((KillCoordinator.Engagement) killed.get("engagement")).generation().orElseThrow();
    assertThat(observed(read(alice)))
        .containsEntry("kill_state", "HALTED")
        .containsEntry("lease_current_at_generation", false)
        .containsEntry("containment_permits_actions", false);
    r.t.h.leasing(false);
    Map<String, Object> recovered =
        r.rig.coordinator.recover(
            ISSUER, "bob-lead", B2World.TENANT, generation, "INCIDENT_CLOSED");
    assertThat(recovered.get("outcome")).as(recovered.toString()).isEqualTo("RECOVERED");
    assertThat(
            world()
                .single(
                    "select count(*) from fuzegate.kill_leases l join fuzegate.kill_switches k"
                        + " on k.tenant_id = l.tenant_id where l.tenant_id = ?"
                        + " and l.generation <> k.generation",
                    B2World.TENANT))
        .as("the lease row belongs to an older generation")
        .isEqualTo(1L);
    assertThat(observed(read(alice)))
        .containsEntry("kill_state", "LIVE")
        .containsEntry("lease_current_at_generation", false)
        .containsEntry("containment_permits_actions", false);
    r.t.h.leasing(true);
    assertThat(observed(read(alice))).containsEntry("containment_permits_actions", true);
  }

  /**
   * AT-CTS-10: a restore fence blocks; the answer discloses no recovery epoch, holds or effects.
   */
  @Test
  @Tag("AT-CTS-10")
  void aRestoreFenceBlocksWithoutDisclosingRecoveryInternals() throws Exception {
    start("cts_fence");
    String alice = session(ControlPlane.ALICE_SUBJECT);
    world()
        .owner(
            "update fuzegate.recovery_fence set epoch = epoch + 1, state = 'FENCED'"
                + " where fence_id = 1");
    HttpResponse<String> response = read(alice);
    assertThat(observed(response))
        .containsEntry("kill_state", "LIVE")
        .containsEntry("restore_fence_blocks_actions", true)
        .containsEntry("containment_permits_actions", false);
    for (String internal : List.of("epoch", "hold", "effect", "journal", "FENCED")) {
      assertThat(response.body()).doesNotContainIgnoringCase(internal);
    }
  }

  /**
   * AT-CTS-11, 12: the database function unavailable (TEST-ONLY: EXECUTE revoked from the control
   * role), then the control role refused by the database: sanitized 503, no state, never cached.
   */
  @Test
  @Tag("AT-CTS-11")
  @Tag("AT-CTS-12")
  void anUnavailableSourceFailsClosedWithoutState() throws Exception {
    start("cts_unavailable");
    String alice = session(ControlPlane.ALICE_SUBJECT);
    world()
        .owner(
            "revoke execute on function fuzegate.console_tenant_containment(text, text)"
                + " from fuzegate_control");
    HttpResponse<String> down = read(alice);
    refused(down, 503);
    world()
        .owner(
            "grant execute on function fuzegate.console_tenant_containment(text, text)"
                + " to fuzegate_control");
    observed(read(alice));
    world().p.db.administer("alter role fuzegate_control nologin");
    world()
        .p
        .db
        .administer(
            "select pg_terminate_backend(pid) from pg_stat_activity"
                + " where usename = 'fuzegate_control'");
    refused(read(alice), 503);
  }

  /** AT-CTS-14: a closed member set, no-store on every answer, nothing internal. */
  @Test
  @Tag("AT-CTS-14")
  void theResponseIsClosedAndNeverCached() throws Exception {
    start("cts_closed");
    human(B2World.TENANT, "idp-norole", "user-norole", Optional.empty());
    String alice = session(ControlPlane.ALICE_SUBJECT);
    HttpResponse<String> ok = read(alice);
    observed(ok);
    // No member beyond the closed set (checked above), no numeric value (such as a generation),
    // and no internal name as a member.
    assertThat(ok.body()).doesNotContainPattern("\"\\s*:\\s*-?\\d");
    for (String internal :
        List.of("generation", "holder", "expires", "kill_id", "operator", "reason", "epoch")) {
      assertThat(ok.body()).doesNotContainIgnoringCase("\"" + internal + "\"");
    }
    refused(read(null), 401);
    refused(read(alice, ROUTE + "?a=b"), 400);
    refused(read(session("idp-norole")), 403);
  }

  /**
   * AT-CTS-15: the supervisor's kill does not need the control service or this route: with the
   * control service stopped, the supervisor's coordinator engages and halts the tenant. The
   * supervisor module does not depend on the control module.
   */
  @Test
  @Tag("AT-CTS-15")
  @Tag("AT-KILL-01")
  void theSupervisorKillNeedsNeitherTheControlServiceNorThisRoute() throws Exception {
    start("cts_independent");
    r.t.control.service.close();
    Map<String, Object> killed =
        r.rig.killAndVerify(
            new KillCoordinator.KillRequest(B2World.TENANT, Optional.empty(), "CTS_HALT", false));
    assertThat(((KillCoordinator.Engagement) killed.get("engagement")).outcome())
        .isEqualTo("ENGAGED");
    assertThat(
            world()
                .query(
                    "select state from fuzegate.kill_switches where tenant_id = ?", B2World.TENANT))
        .containsExactly(Map.of("state", "HALTED"));
    String pom =
        Files.readString(SdkClients.repository().resolve("java/fuzegate-supervisor/pom.xml"));
    assertThat(pom).doesNotContain("<artifactId>fuzegate-control</artifactId>");
  }

  /**
   * AT-CTS-21: the function is a hardened SECURITY DEFINER owned by the migration owner, with a
   * fixed search_path, executable only by the control role (not PUBLIC or any other runtime role),
   * and the control role still has no access to the kill tables or the lease predicate.
   */
  @Test
  @Tag("AT-CTS-21")
  void theFunctionIsNarrowlyGrantedAndHardened() throws Exception {
    start("cts_privileges");
    Map<String, Object> f =
        world()
            .query(
                "select p.prosecdef, pg_get_userbyid(p.proowner) as owner,"
                    + " array_to_string(p.proconfig, ',') as config,"
                    + " has_function_privilege('public', p.oid, 'EXECUTE') as public_execute"
                    + " from pg_proc p join pg_namespace n on n.oid = p.pronamespace"
                    + " where n.nspname = 'fuzegate' and p.proname = 'console_tenant_containment'")
            .get(0);
    assertThat(f.get("prosecdef")).isEqualTo(true);
    assertThat(f.get("owner")).isEqualTo(DbRole.MIGRATOR.roleName());
    assertThat((String) f.get("config")).contains("search_path=pg_catalog, pg_temp");
    assertThat(f.get("public_execute")).isEqualTo(false);
    for (DbRole role : DbRole.values()) {
      if (role == DbRole.MIGRATOR) {
        continue;
      }
      boolean may =
          world()
                  .single(
                      "select count(*) where has_function_privilege(?,"
                          + " 'fuzegate.console_tenant_containment(text, text)', 'EXECUTE')",
                      role.roleName())
              == 1L;
      assertThat(may).as(role.roleName()).isEqualTo(role == DbRole.CONTROL);
    }
    String control = DbRole.CONTROL.roleName();
    assertThat(
            world()
                .single(
                    "select count(*) where has_table_privilege(?, 'fuzegate.kill_switches',"
                        + " 'SELECT') or has_table_privilege(?, 'fuzegate.kill_leases', 'SELECT')"
                        + " or has_function_privilege(?, 'fuzegate.kill_lease_current(text, bigint)',"
                        + " 'EXECUTE')",
                    control,
                    control,
                    control))
        .isZero();
  }

  private static List<Map<String, Object>> query(Connection c, String sql, Object... args)
      throws Exception {
    try (var s = c.prepareStatement(sql)) {
      for (int i = 0; i < args.length; i++) {
        s.setObject(i + 1, args[i]);
      }
      try (var rows = s.executeQuery()) {
        List<Map<String, Object>> out = new java.util.ArrayList<>();
        int n = rows.getMetaData().getColumnCount();
        while (rows.next()) {
          Map<String, Object> row = new java.util.HashMap<>();
          for (int i = 1; i <= n; i++) {
            row.put(rows.getMetaData().getColumnLabel(i), rows.getObject(i));
          }
          out.add(row);
        }
        return out;
      }
    }
  }
}
