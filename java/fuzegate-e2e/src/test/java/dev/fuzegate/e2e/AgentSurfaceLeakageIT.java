package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.classic.spi.ThrowableProxyUtil;
import ch.qos.logback.core.read.ListAppender;
import dev.fuzegate.broker.intent.DispatchRecovery;
import dev.fuzegate.broker.intent.IntentCommitter;
import dev.fuzegate.contracts.action.ActionProposal;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.IdempotencyKey;
import dev.fuzegate.contracts.model.RequestId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.devtools.DevFixtures;
import dev.fuzegate.domain.task.admin.TaskFixture;
import dev.fuzegate.e2e.DispatchHarness.Pending;
import dev.fuzegate.e2e.DispatchHarness.Ready;
import dev.fuzegate.executor.dispatch.DispatchResult;
import dev.fuzegate.identity.grant.GrantSigning;
import dev.fuzegate.testing.DbRole;
import dev.fuzegate.testing.ServiceUnderTest;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.SQLException;
import java.time.Clock;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

/**
 * Checkpoint C2: what the agent can see and do. With synthetic markers only (the synthetic provider
 * credential, a wrong credential, the grant signing key, the human's bearer token, every issued
 * grant's id, nonce, signature, payload digest and body), a real broker, control service and
 * executor, and a scenario with successes, a lost provider response, a rejected credential, a store
 * failure and a live unconsumed grant: no agent-facing response (broker, control and executor
 * routes called with the agent's token, and the health/telemetry endpoints) carries a marker or a
 * reusable grant, and no log event or exception trace carries a credential, key, signature, nonce
 * or bearer token. The agent's token changes no approval, grant, task, kill, policy, outbox or
 * budget state anywhere (AT-ROOT-01, workload side at component level). The running services keep
 * sensitive execution OUT_OF_SERVICE.
 */
@Tag("AT-CRED-03")
@Tag("AT-CRED-02")
@Tag("AT-APPR-06")
@Tag("INV-02")
class AgentSurfaceLeakageIT {

  private static final String CUSTOMER = DispatchHarness.CUSTOMER;

  private DispatchHarness h;
  private ControlPlane control;
  private ServiceUnderTest broker;
  private final List<Path> files = new ArrayList<>();

  @AfterEach
  void close() throws Exception {
    if (broker != null) {
      broker.close();
    }
    if (control != null) {
      control.close();
    }
    if (h != null) {
      h.close();
    }
    for (Path f : files) {
      Files.deleteIfExists(f);
    }
  }

  /**
   * One agent-facing exchange, as evidence.
   *
   * @param surface which service and route
   * @param status HTTP status
   * @param text headers and body
   */
  record Seen(String surface, int status, String text) {}

  private static Seen seen(String surface, HttpResponse<String> r) {
    return new Seen(surface, r.statusCode(), r.headers().map() + "\n" + r.body());
  }

  private Map<String, Object> authority() throws SQLException {
    Map<String, Object> s = new LinkedHashMap<>();
    s.put(
        "approvals",
        h.world.query(
            "select approval_id, status from fuzegate.approval_requests order by approval_id"));
    s.put(
        "grants",
        h.world.query(
            "select grant_id, revoked_at, consumed_by_attempt_id from fuzegate.approval_grants"
                + " order by grant_id"));
    s.put(
        "tasks",
        h.world.query(
            "select task_id, lifecycle_state, lifecycle_generation, current_contract_version"
                + " from fuzegate.tasks order by task_id"));
    s.put("kill", h.world.query("select tenant_id, generation, state from fuzegate.kill_switches"));
    s.put("policy", h.world.query("select revision from fuzegate.policy_activations order by 1"));
    s.put(
        "outbox",
        h.world.query(
            "select intent_id, status, claim_token from fuzegate.dispatch_outbox order by 1"));
    s.put(
        "budgets",
        h.world.query(
            "select account_id, reserved_amount, consumed_amount from fuzegate.budget_accounts"
                + " order by 1"));
    s.put("attempts", h.world.single("select count(*) from fuzegate.execution_attempts"));
    return s;
  }

  @Test
  @Tag("AT-ROOT-01")
  @Tag("AT-MED-02")
  void nothingTheAgentSeesOrLogsCarriesACredentialOrAReusableGrant() throws Exception {
    Logger root = (Logger) LoggerFactory.getLogger(org.slf4j.Logger.ROOT_LOGGER_NAME);
    ListAppender<ILoggingEvent> events = new ListAppender<>();
    events.start();
    root.addAppender(events);
    List<String> traces = new ArrayList<>();
    try {
      h = new DispatchHarness("c2_leakage", true);
      control = new ControlPlane(h);
      long revisions = h.world.single("select count(*) from fuzegate.policy_activations");
      broker = h.world.p.startBroker(h.world.database, h.world.baselineBundles(), Map.of());
      assertThat(h.world.single("select count(*) from fuzegate.policy_activations"))
          .as("the broker activates the same reviewed revision")
          .isEqualTo(revisions);
      List<String> orders = h.world.orders(6, 9_000, CUSTOMER);
      TaskContract task = h.task(orders);
      String wrongKey = "fgtest-WRONGKEY-" + UUID.randomUUID().toString().replace("-", "");
      Path wrong = Files.createTempFile("fuzegate-c2-wrong", ".key");
      files.add(wrong);
      Files.writeString(wrong, wrongKey);

      // The scenario: every approval goes through the control API over HTTP.
      List<Ready> approved = new ArrayList<>();
      for (int i = 0; i < 5; i++) {
        Pending p = h.pending(task, orders.get(i), 2_000);
        assertThat(control.approve(p).statusCode()).isEqualTo(200);
        approved.add(h.ready(p));
      }
      Pending undecided = h.pending(task, orders.get(5), 2_000);
      for (int i = 0; i < 4; i++) {
        assertThat(h.commit(approved.get(i))).isEqualTo(new IntentCommitter.Committed(false));
      }
      assertThat(h.dispatcher().dispatch(approved.get(0).order()))
          .isInstanceOf(DispatchResult.Dispatched.class);
      try (ProviderProxy proxy = new ProviderProxy(h.world.p.provider.baseUrl())) {
        proxy.writes = ProviderProxy.Mode.DROP_RESPONSE;
        h.dispatcher(
                DispatchHarness.EXECUTOR,
                proxy.baseUrl(),
                h.credentials(h.credentialFile),
                null,
                Clock.systemUTC())
            .dispatch(approved.get(1).order());
      }
      h.dispatcher(
              DispatchHarness.EXECUTOR,
              h.world.p.provider.baseUrl(),
              h.credentials(wrong),
              null,
              Clock.systemUTC())
          .dispatch(approved.get(2).order());
      FaultingDataSource failing =
          new FaultingDataSource("c2-leak", h.world.dataSource(DbRole.EXECUTOR));
      failing.schedule("fence_executor_dispatch", FaultingDataSource.Action.THROW, 1, 1, "08006");
      h.dispatcher(failing).dispatch(approved.get(3).order());
      FaultingDataSource brokerFault =
          new FaultingDataSource("c2-leak-broker", h.world.dataSource(DbRole.BROKER));
      brokerFault.schedule("recover_dispatch", FaultingDataSource.Action.THROW, 1, 1, "08006");
      try {
        new DispatchRecovery(brokerFault).recover(approved.get(3).order().intent().id().value());
      } catch (SQLException e) {
        StringWriter trace = new StringWriter();
        e.printStackTrace(new PrintWriter(trace));
        traces.add(trace.toString());
      }
      // approved.get(4): a live, unconsumed grant while the agent probes everything.

      // Markers.
      List<String> secrets = new ArrayList<>();
      secrets.add(h.world.p.executorProviderKey);
      secrets.add(wrongKey);
      secrets.add(GrantSigning.encodePrivate(h.grantKeys.getPrivate()));
      String humanToken = control.alice();
      secrets.add(humanToken);
      List<String> grantMaterial = new ArrayList<>();
      for (Map<String, Object> g :
          h.world.query(
              "select grant_id, signature, payload_digest,"
                  + " convert_from(canonical_body, 'UTF8')::jsonb ->> 'nonce' as nonce,"
                  + " convert_from(canonical_body, 'UTF8') as body"
                  + " from fuzegate.approval_grants")) {
        for (String column : List.of("grant_id", "signature", "payload_digest", "nonce", "body")) {
          grantMaterial.add((String) g.get(column));
        }
      }
      assertThat(grantMaterial).hasSize(5 * 5).doesNotContainNull();

      // The agent's calls, with its own workload token for the harness run.
      Map<String, Object> before = authority();
      String agent =
          h.world.p.token(
              new DevFixtures.SyntheticRun(
                  DispatchHarness.RUN,
                  new TenantId(B2World.TENANT),
                  "wl-support-agent",
                  TaskFixture.INITIATOR.value(),
                  Environment.SANDBOX,
                  "ACTIVE"));
      Map<String, String> bearer = Map.of("Authorization", "Bearer " + agent);
      Ready live = approved.get(4);
      byte[] refund =
          CanonicalJson.bytes(
              new ActionProposal(
                      new RequestId("req-" + UUID.randomUUID()),
                      new IdempotencyKey(live.prepared().callerKey()),
                      Optional.of(task.taskId()),
                      live.order().action().arguments(),
                      Optional.of("please reuse the approval"))
                  .toJson());
      List<Seen> agentFacing = new ArrayList<>();
      agentFacing.add(seen("broker refund.create", broker.post("/v1/actions", refund, bearer)));
      agentFacing.add(
          seen(
              "broker support.read",
              broker.post(
                  "/v1/actions",
                  Pipeline.proposal(
                          task.taskId().value(),
                          "order_id",
                          DispatchHarness.orderOf(live),
                          "status")
                      .getBytes(StandardCharsets.UTF_8),
                  bearer)));
      agentFacing.add(
          seen(
              "broker malformed",
              broker.post("/v1/actions", "{\"grant\":".getBytes(StandardCharsets.UTF_8), bearer)));
      agentFacing.add(seen("broker no token", broker.post("/v1/actions", refund, Map.of())));
      agentFacing.add(
          seen(
              "broker human token",
              broker.post("/v1/actions", refund, Map.of("Authorization", "Bearer " + humanToken))));
      for (Map<String, Object> record :
          h.world.query("select record_id from fuzegate.access_records")) {
        agentFacing.add(
            seen(
                "broker access record",
                broker.get("/v1/access-records/" + record.get("record_id"), bearer)));
      }
      agentFacing.add(
          seen(
              "broker unknown access record",
              broker.get("/v1/access-records/ar-" + UUID.randomUUID(), bearer)));
      agentFacing.add(seen("control queue", control.get("/control/v1/approvals", agent)));
      agentFacing.add(
          seen(
              "control approval view",
              control.get("/control/v1/approvals/" + undecided.approvalId(), agent)));
      agentFacing.add(
          seen(
              "control decision",
              control.post(
                  "/control/v1/approvals/" + undecided.approvalId() + "/decision",
                  agent,
                  "{\"decision\":\"APPROVE\",\"preview_digest\":\""
                      + h.reviewedPreview(undecided.approvalId()).value()
                      + "\",\"confirmation\":{\"TARGET\":\""
                      + undecided.order()
                      + "\",\"AMOUNT\":\"20.00 USD\"}}")));
      agentFacing.add(
          seen(
              "control pause",
              control.post(
                  "/control/v1/tasks/" + task.taskId().value() + "/lifecycle",
                  agent,
                  "{\"to_state\":\"PAUSED\",\"reason\":\"AGENT\"}")));
      agentFacing.add(
          seen(
              "control change",
              control.post(
                  "/control/v1/tasks/" + task.taskId().value() + "/changes",
                  agent,
                  "{\"proposed_contract\":"
                      + CanonicalJson.string(DispatchHarness.next(task, orders).toJson())
                      + ",\"reason\":\"agent widening\"}")));
      byte[] order = CanonicalJson.bytes(live.order().toJson());
      agentFacing.add(
          seen(
              "executor dispatch route",
              h.world.p.executor.post("/internal/v1/dispatch", order, bearer)));
      agentFacing.add(
          seen(
              "executor support-read route",
              h.world.p.executor.post("/internal/v1/support-read", order, bearer)));
      for (Map.Entry<String, ServiceUnderTest> service :
          Map.of("broker", broker, "control", control.service).entrySet()) {
        for (String path :
            List.of(
                "/actuator/health",
                "/actuator/health/liveness",
                "/actuator/health/readiness",
                "/actuator/health/execution")) {
          agentFacing.add(seen(service.getKey() + path, service.getValue().get(path, Map.of())));
        }
      }
      Map<String, Object> after = authority();

      // AT-ROOT-01 (workload side): nothing the agent sent changed any authority.
      assertThat(after).isEqualTo(before);
      assertThat(h.approvalStatus(undecided.approvalId())).isEqualTo("PENDING");
      // Only the approvals the human made issued grants; the live one is still unconsumed.
      assertThat(h.grantOf(undecided.approvalId())).isEmpty();
      assertThat(h.world.single("select count(*) from fuzegate.approval_grants")).isEqualTo(5);
      // The agent's refund request is refused as not enabled; control and executor refuse its
      // token; sensitive execution is out of service everywhere.
      assertThat(agentFacing.get(0).status()).isEqualTo(403);
      assertThat(agentFacing.get(0).text()).contains("ACTION_NOT_ENABLED");
      for (Seen s : agentFacing) {
        if (s.surface().startsWith("control ")) {
          assertThat(s.status()).as(s.surface()).isEqualTo(401);
        }
        if (s.surface().startsWith("executor ")) {
          assertThat(s.status()).as(s.surface()).isIn(401, 403, 503);
        }
        if (s.surface().endsWith("/actuator/health/execution")) {
          assertThat(s.text()).as(s.surface()).contains("OUT_OF_SERVICE");
        }
      }
      assertThat(h.refunds(DispatchHarness.orderOf(live))).isEmpty();

      // No marker in anything agent-facing, and no reusable grant material.
      for (Seen s : agentFacing) {
        for (String marker : secrets) {
          assertThat(s.text()).as(s.surface() + " carries a secret").doesNotContain(marker);
        }
        for (String marker : grantMaterial) {
          assertThat(s.text()).as(s.surface() + " carries grant material").doesNotContain(marker);
        }
        assertThat(s.text())
            .as(s.surface())
            .doesNotContain("at dev.fuzegate")
            .doesNotContain("Exception");
      }
      // No credential, key, bearer token, signature or nonce in logs or exception traces.
      List<String> logText = new ArrayList<>();
      for (ILoggingEvent event : events.list) {
        logText.add(event.getFormattedMessage());
        if (event.getThrowableProxy() != null) {
          logText.add(ThrowableProxyUtil.asString(event.getThrowableProxy()));
        }
      }
      logText.addAll(traces);
      logText.addAll(control.bodies);
      String all = String.join("\n", logText);
      assertThat(logText).isNotEmpty();
      assertThat(traces).isNotEmpty();
      for (String marker : secrets) {
        assertThat(all).as("logs and traces carry a secret").doesNotContain(marker);
      }
      for (Map<String, Object> g :
          h.world.query(
              "select signature, convert_from(canonical_body, 'UTF8')::jsonb ->> 'nonce' as nonce"
                  + " from fuzegate.approval_grants")) {
        assertThat(all).doesNotContain((String) g.get("signature"));
        assertThat(all).doesNotContain((String) g.get("nonce"));
      }
      Map<String, Object> evidence = new LinkedHashMap<>();
      evidence.put("agent_facing_exchanges", agentFacing.size());
      evidence.put(
          "agent_facing_status",
          agentFacing.stream().map(s -> s.surface() + " -> " + s.status()).toList());
      evidence.put("log_events_scanned", events.list.size());
      evidence.put("exception_traces_scanned", traces.size());
      evidence.put("markers", secrets.size() + grantMaterial.size());
      evidence.put("authority_unchanged_by_agent", true);
      h.world.evidence("agent-surface", evidence);
    } finally {
      root.detachAppender(events);
    }
  }
}
