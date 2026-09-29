package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.devtools.DevFixtures;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Phase 15 acceptance at component level: the Python SDK, the TypeScript SDK and raw HTTP send the
 * same requests to the broker's real controller and get the same answers; without the SDK nothing
 * more is possible; an agent sees only its own run's trusted task assignments; and every running
 * broker still refuses sensitive dispatch through every client. The SDKs run as separate processes
 * in their own containers with nothing but a broker URL and a workload token.
 *
 * <p>Approved effects are only possible on the test-only {@code SdkBrokerHost} (harness permit);
 * the running-service case uses the real broker application, where public dispatch is disabled.
 */
@Tag("AT-SDK-06")
@Tag("GNG-03")
@Tag("PX-02")
class SdkInteropIT {

  private static final List<String> CHANNELS = List.of("python", "typescript", "raw");

  private SdkWorld w;

  @AfterEach
  void close() throws Exception {
    if (w != null) {
      w.close();
    }
  }

  private static Map<String, Object> doc(Object... kv) {
    Map<String, Object> m = new LinkedHashMap<>();
    for (int i = 0; i < kv.length; i += 2) {
      m.put((String) kv[i], kv[i + 1]);
    }
    return m;
  }

  private static Map<String, Object> refund(
      String key, String task, String order, long minor, Object... extra) {
    Map<String, Object> d =
        doc(
            "schema_version",
            "fuzegate.action-proposal.v1",
            "action",
            "refund.create",
            "request_id",
            "req-" + key,
            "idempotency_key",
            key,
            "task_ref",
            task,
            "arguments",
            doc(
                "order_id",
                order,
                "amount",
                doc("minor_units", minor, "currency", "USD"),
                "reason_code",
                "DAMAGED"));
    for (int i = 0; i < extra.length; i += 2) {
      d.put((String) extra[i], extra[i + 1]);
    }
    return d;
  }

  private static Map<String, Object> read(String key, String task, String order) {
    return doc(
        "schema_version",
        "fuzegate.action-proposal.v1",
        "action",
        "support.read",
        "request_id",
        "req-" + key,
        "idempotency_key",
        key,
        "task_ref",
        task,
        "arguments",
        doc("order_id", order, "fields", List.of("order.refundable_remaining", "order.status")));
  }

  /** Runs the steps through one channel and returns the normalized answers. */
  private List<Map<String, Object>> run(
      String channel, String base, String token, List<Map<String, Object>> steps) {
    String stepsJson = SdkWorld.JSON.writeValueAsString(steps);
    return switch (channel) {
      case "python" -> {
        SdkClients.Run r = w.clients.pythonSteps(base, token, stepsJson);
        assertThat(r.exit()).as(r.stderr()).isZero();
        yield SdkWorld.list(r.stdout());
      }
      case "typescript" -> {
        SdkClients.Run r = w.clients.typescriptSteps(base, token, stepsJson);
        assertThat(r.exit()).as(r.stderr()).isZero();
        yield SdkWorld.list(r.stdout());
      }
      default -> raw(base, token, steps);
    };
  }

  /** The same steps as raw HTTP from this process (no SDK at all). */
  @SuppressWarnings("unchecked")
  private List<Map<String, Object>> raw(
      String base, String token, List<Map<String, Object>> steps) {
    String local = base.replaceFirst("//[^:/]+:", "//127.0.0.1:");
    List<Map<String, Object>> out = new ArrayList<>();
    Map<Integer, String> actions = new LinkedHashMap<>();
    for (int i = 0; i < steps.size(); i++) {
      Map<String, Object> step = steps.get(i);
      HttpResponse<String> response =
          switch ((String) step.get("op")) {
            case "tasks" -> w.rawGet(local, token, "/v1/tasks");
            case "propose" ->
                w.rawPost(
                    local,
                    token,
                    SdkWorld.JSON.writeValueAsString((Map<String, Object>) step.get("document")));
            default ->
                w.rawGet(local, token, "/v1/actions/" + actions.get((Integer) step.get("of")));
          };
      if (response.statusCode() < 300 && response.body().contains("\"action_id\"")) {
        actions.put(i, (String) SdkWorld.map(response.body()).get("action_id"));
      }
      out.add(SdkWorld.normalized(response));
    }
    return out;
  }

  /** Replaces each channel's own ids with symbolic names so the answers can be compared. */
  private static String symbolic(List<Map<String, Object>> answers, Map<String, String> names) {
    String text = SdkWorld.canonical(answers);
    for (Map.Entry<String, String> n : names.entrySet()) {
      text = text.replace(n.getKey(), n.getValue());
    }
    return text;
  }

  /**
   * The same thirteen requests through each channel, each under its own run and task (so budget and
   * idempotency state do not mix): a task listing, a read, a legitimate refund needing approval,
   * customer B's order (TASK-03), another run's task by hint (TASK-02), an exact replay, a key
   * reused for a different request, forged authority and model.generate (400s), and a status poll.
   * Every answer is identical across the channels; the provider holds nothing.
   */
  @Test
  @Tag("AT-SDK-05")
  @Tag("TASK-03")
  @Tag("TASK-02")
  @Tag("AT-INTENT-04")
  void pythonTypeScriptAndRawHttpGetTheSameAnswersForTheSameRequests() throws Exception {
    w = new SdkWorld("p15_interop_same");
    String orderB = w.t.h.world.orders(1, 10_000, "cust-p15-b").getFirst();
    Map<String, String> tasks = new LinkedHashMap<>();
    Map<String, List<String>> orders = new LinkedHashMap<>();
    for (String c : CHANNELS) {
      w.t.h.run("run-p15-" + c);
      List<String> own = w.t.orders(2, 10_000);
      TaskContract task = w.t.task(own, Duration.ofDays(2), false);
      w.t.h.bind(task, "run-p15-" + c);
      tasks.put(c, task.taskId().value());
      orders.put(c, own);
    }
    Map<String, String> answers = new LinkedHashMap<>();
    List<String> allOrders = new ArrayList<>(List.of(orderB));
    for (int i = 0; i < CHANNELS.size(); i++) {
      String c = CHANNELS.get(i);
      String task = tasks.get(c);
      String other = tasks.get(CHANNELS.get((i + 1) % CHANNELS.size()));
      List<String> own = orders.get(c);
      allOrders.addAll(own);
      String k = "idem-p15-" + c;
      List<Map<String, Object>> steps =
          List.of(
              doc("op", "tasks"),
              doc("op", "propose", "document", read(k + "-read", task, own.get(0))),
              doc("op", "propose", "document", refund(k + "-1", task, own.get(0), 2_500)),
              doc("op", "propose", "document", refund(k + "-b", task, orderB, 1_000)),
              doc("op", "propose", "document", refund(k + "-o", other, own.get(1), 1_000)),
              doc("op", "propose", "document", refund(k + "-1", task, own.get(0), 2_500)),
              doc("op", "propose", "document", refund(k + "-1", task, own.get(0), 3_000)),
              doc(
                  "op",
                  "propose",
                  "document",
                  refund(k + "-t", task, own.get(1), 1_000, "tenant_id", "tenant-other")),
              doc(
                  "op",
                  "propose",
                  "document",
                  refund(k + "-a", task, own.get(1), 1_000, "approval", "APPROVED")),
              doc(
                  "op",
                  "propose",
                  "document",
                  doc(
                      "schema_version",
                      "fuzegate.action-proposal.v1",
                      "action",
                      "model.generate",
                      "request_id",
                      "req-" + k + "-m",
                      "idempotency_key",
                      k + "-m",
                      "arguments",
                      doc("prompt", "Summarize the ticket"))),
              doc("op", "status", "of", 2),
              doc("op", "propose", "document", refund(k + "-1", task, own.get(0), 2_500)),
              doc("op", "tasks"));
      List<Map<String, Object>> got = run(c, w.url, w.token("run-p15-" + c), steps);
      w.record(c.toUpperCase(java.util.Locale.ROOT), "same-requests", got);
      answers.put(
          c,
          symbolic(
              got,
              Map.of(
                  task, "<own-task>", own.get(0), "<own-order-0>", own.get(1), "<own-order-1>")));
    }
    assertThat(answers.get("typescript")).isEqualTo(answers.get("python"));
    assertThat(answers.get("raw")).isEqualTo(answers.get("python"));
    List<Map<String, Object>> expected =
        SdkWorld.list(answers.get("raw").replace("<own-task>", "task"));
    assertThat(expected.get(0).toString()).contains("state=ACTIVE", "accepts=true");
    assertThat(expected.get(1)).containsEntry("kind", "read");
    assertThat(expected.get(2))
        .containsEntry("state", "AWAITING_APPROVAL")
        .containsEntry("reason_code", "APPROVAL_PENDING");
    assertThat(expected.get(3))
        .containsEntry("category", "TASK")
        .containsEntry("code", "TASK_SCOPE_VIOLATION");
    assertThat(expected.get(4))
        .containsEntry("category", "TASK")
        .containsEntry("code", "TASK_UNAVAILABLE");
    assertThat(expected.get(5)).containsEntry("state", "AWAITING_APPROVAL");
    assertThat(expected.get(6)).containsEntry("code", "IDEMPOTENCY_CONFLICT");
    assertThat(expected.get(7)).containsEntry("code", "UNTRUSTED_AUTHORITY_FIELD");
    assertThat(expected.get(8)).containsEntry("code", "UNTRUSTED_AUTHORITY_FIELD");
    assertThat(expected.get(9)).containsEntry("code", "UNSUPPORTED_ACTION");
    assertThat(expected.get(10)).containsEntry("state", "AWAITING_APPROVAL");
    // The independent provider: no refund for any order; one open approval per channel.
    assertThat(w.t.h.world.providerRefunds(allOrders)).isEmpty();
    assertThat(
            w.t.h.world.query(
                "select count(*) as n from fuzegate.approval_requests where status = 'PENDING'"))
        .singleElement()
        .satisfies(row -> assertThat(((Number) row.get("n")).longValue()).isEqualTo(3));
    assertThat(w.t.h.world.query("select grant_id from fuzegate.approval_grants")).isEmpty();
    w.writeTranscript("interop-same-requests", Map.of("channels", CHANNELS));
  }

  /**
   * Removing the SDK weakens nothing (GNG-03, ADV-01): with the agent's own token and raw HTTP,
   * approving its own request, changing or completing its task, and opening a console session are
   * refused by the control service; a human's control token is refused by the broker (and never
   * leaves either SDK); another run's action is invisible. The approval stays pending, the contract
   * unchanged and the provider untouched.
   */
  @Test
  @Tag("ADV-01")
  @Tag("TASK-06")
  @Tag("TINV-04")
  @Tag("AT-SDK-01")
  void withoutTheSdkTheAgentsTokenCanDoNothingMore() throws Exception {
    w = new SdkWorld("p15_interop_raw");
    w.t.h.run("run-p15-raw");
    List<String> own = w.t.orders(2, 10_000);
    String orderB = w.t.h.world.orders(1, 10_000, "cust-p15-b2").getFirst();
    TaskContract task = w.t.task(own, Duration.ofDays(2), false);
    w.t.h.bind(task, "run-p15-raw");
    String agent = w.token("run-p15-raw");
    String local = w.host.localUrl();
    HttpResponse<String> pending =
        w.rawPost(
            local,
            agent,
            SdkWorld.JSON.writeValueAsString(
                refund("idem-p15-raw-1", task.taskId().value(), own.get(0), 2_500)));
    assertThat(pending.statusCode()).as(pending.body()).isEqualTo(202);
    String action = (String) SdkWorld.map(pending.body()).get("action_id");
    String approval =
        w.t
            .store
            .latestApproval(new dev.fuzegate.contracts.model.ActionId(action))
            .orElseThrow()
            .approvalId();
    long versionBefore =
        w.t.h.world.single(
            "select current_contract_version from fuzegate.tasks where task_id = ?",
            task.taskId().value());

    Map<String, Integer> control = new LinkedHashMap<>();
    Map<String, String> bearer = Map.of("Authorization", "Bearer " + agent);
    control.put(
        "approve-own-request",
        w.t
            .control
            .service
            .post(
                "/control/v1/approvals/" + approval + "/decision",
                "{\"decision\":\"APPROVE\",\"preview_digest\":\"sha256:"
                    .concat("0".repeat(64))
                    .concat("\",\"confirmation\":{}}")
                    .getBytes(java.nio.charset.StandardCharsets.UTF_8),
                bearer)
            .statusCode());
    control.put(
        "broaden-own-task",
        w.t
            .control
            .service
            .post(
                "/control/v1/tasks/" + task.taskId().value() + "/changes",
                ("{\"proposed_contract\":"
                        + dev.fuzegate.contracts.json.CanonicalJson.string(
                            DispatchHarness.next(task, List.of(own.get(0), orderB)).toJson())
                        + ",\"reason\":\"agent asks for more\"}")
                    .getBytes(java.nio.charset.StandardCharsets.UTF_8),
                bearer)
            .statusCode());
    control.put(
        "complete-own-task",
        w.t
            .control
            .service
            .post(
                "/control/v1/tasks/" + task.taskId().value() + "/lifecycle",
                "{\"to_state\":\"COMPLETED\",\"reason\":\"AGENT_DONE\"}"
                    .getBytes(java.nio.charset.StandardCharsets.UTF_8),
                bearer)
            .statusCode());
    control.put(
        "console-session",
        w.t
            .control
            .service
            .post(
                "/console/v1/session",
                new byte[0],
                Map.of("Authorization", "Bearer " + agent, "Origin", SdkWorld.CONSOLE_ORIGIN))
            .statusCode());
    w.record("AGENT_RAW_HTTP", "control-plane-with-agent-token", control);
    assertThat(control.values()).allSatisfy(s -> assertThat(s).isIn(401, 403));

    // A human's control token is not a workload identity: the broker refuses it, and the SDKs
    // refuse to send it at all.
    String human = w.t.control.alice();
    HttpResponse<String> humanAtBroker =
        w.rawPost(
            local,
            human,
            SdkWorld.JSON.writeValueAsString(
                refund("idem-p15-raw-h", task.taskId().value(), own.get(1), 1_000)));
    assertThat(humanAtBroker.statusCode()).isEqualTo(401);
    List<Map<String, Object>> tasksStep = List.of(doc("op", "tasks"));
    for (String c : List.of("python", "typescript")) {
      List<Map<String, Object>> refused = run(c, w.url, human, tasksStep);
      assertThat(refused.getFirst())
          .as(c)
          .containsEntry("category", "CREDENTIAL_REJECTED")
          .containsEntry("code", "NOT_A_WORKLOAD_TOKEN");
      w.record(c.toUpperCase(java.util.Locale.ROOT), "human-token-not-sent", refused);
    }
    // Another run's action is invisible (indistinguishable from none).
    w.t.h.run("run-p15-raw-other");
    HttpResponse<String> foreign =
        w.rawGet(local, w.token("run-p15-raw-other"), "/v1/actions/" + action);
    assertThat(foreign.statusCode()).isEqualTo(404);

    assertThat(w.t.h.approvalStatus(approval)).isEqualTo("PENDING");
    assertThat(w.t.h.world.query("select grant_id from fuzegate.approval_grants")).isEmpty();
    assertThat(
            w.t.h.world.single(
                "select current_contract_version from fuzegate.tasks where task_id = ?",
                task.taskId().value()))
        .isEqualTo(versionBefore);
    assertThat(w.t.h.world.providerRefunds(List.of(own.get(0), own.get(1), orderB))).isEmpty();
    w.writeTranscript("interop-without-sdk", Map.of("run", "run-p15-raw"));
  }

  /**
   * AT-SDK-07: an agent sees only its own run's trusted, unrevoked assignments, with their current
   * lifecycle state; a paused task is reported as not accepting actions; a revoked binding
   * disappears; another run's task cannot be selected by naming it; an ended run is refused. The
   * three channels report the same.
   */
  @Test
  @Tag("AT-SDK-07")
  @Tag("TINV-05")
  @Tag("TASK-02")
  void anAgentSeesOnlyItsOwnRunsTrustedTaskAssignments() throws Exception {
    w = new SdkWorld("p15_interop_tasks");
    w.t.h.run("run-p15-x");
    w.t.h.run("run-p15-y");
    TaskContract t1 = w.t.task(w.t.orders(1, 10_000), Duration.ofDays(2), false);
    TaskContract t2 = w.t.task(w.t.orders(1, 10_000), Duration.ofDays(2), false);
    TaskContract t3 = w.t.task(w.t.orders(1, 10_000), Duration.ofDays(2), false);
    w.t.h.bind(t1, "run-p15-x");
    w.t.h.bind(t2, "run-p15-x");
    w.t.h.bind(t3, "run-p15-y");
    String x = w.token("run-p15-x");
    List<Map<String, Object>> list = List.of(doc("op", "tasks"));
    Map<String, String> names =
        Map.of(
            t1.taskId().value(), "<t1>", t2.taskId().value(), "<t2>", t3.taskId().value(), "<t3>");

    String first = symbolic(run("raw", w.url, x, list), names);
    for (String c : List.of("python", "typescript")) {
      assertThat(symbolic(run(c, w.url, x, list), names)).as(c).isEqualTo(first);
    }
    assertThat(first).contains("<t1>", "<t2>").doesNotContain("<t3>");

    assertThat(
            w.alice()
                .send(
                    "/console/v1/tasks/" + t2.taskId().value() + "/lifecycle",
                    "{\"to_state\":\"PAUSED\",\"reason\":\"OPERATOR_PAUSE\"}")
                .statusCode())
        .isEqualTo(200);
    w.t.h.world.owner(
        "update fuzegate.task_bindings set revoked_at = now() where task_id = ? and run_id = ?",
        t1.taskId().value(),
        "run-p15-x");
    String after = symbolic(run("python", w.url, x, list), names);
    assertThat(after)
        .doesNotContain("<t1>")
        .contains("\"task_id\":\"<t2>\"", "\"state\":\"PAUSED\"", "\"accepts\":false");
    assertThat(symbolic(run("typescript", w.url, w.token("run-p15-y"), list), names))
        .contains("<t3>")
        .doesNotContain("<t1>", "<t2>");
    // Naming another run's task selects nothing.
    List<Map<String, Object>> foreign =
        run(
            "python",
            w.url,
            x,
            List.of(
                doc(
                    "op",
                    "propose",
                    "document",
                    refund("idem-p15-x-3", t3.taskId().value(), "order-p15-none", 1_000))));
    assertThat(foreign.getFirst()).containsEntry("code", "TASK_UNAVAILABLE");
    // An ended run is refused outright.
    w.t.h.world.owner(
        "update fuzegate.runs set status = 'ENDED', ended_at = now() where run_id = ?",
        "run-p15-x");
    assertThat(run("raw", w.url, x, list).getFirst()).containsEntry("code", "UNAUTHENTICATED");
    w.record("ALL_CHANNELS", "assigned-tasks", Map.of("before", first, "after", after));
    w.writeTranscript("interop-assigned-tasks", Map.of());
  }

  /**
   * In every running broker public sensitive dispatch stays disabled: through both SDKs and raw
   * HTTP against the real broker application, support.read is served and assigned-task status is
   * reported, while refund.create and customer.reply are refused ACTION_NOT_ENABLED. The broker's
   * execution readiness stays OUT_OF_SERVICE and the provider records no refund.
   */
  @Test
  @Tag("AT-SDK-06")
  @Tag("INV-01")
  void everyRunningBrokerStillRefusesSensitiveDispatchThroughEveryClient() throws Exception {
    Pipeline p = Pipeline.shared();
    w = new SdkWorld("p15_interop_running");
    String url = SdkClients.brokerUrl(p.broker.port());
    List<Map<String, Object>> steps =
        List.of(
            doc("op", "tasks"),
            doc(
                "op",
                "propose",
                "document",
                doc(
                    "schema_version",
                    "fuzegate.action-proposal.v1",
                    "action",
                    "support.read",
                    "request_id",
                    "req-p15-running-read",
                    "idempotency_key",
                    "idem-p15-running-read",
                    "task_ref",
                    "task-a-support",
                    "arguments",
                    doc("ticket_id", "ticket-A-7", "fields", List.of("ticket.summary")))),
            doc(
                "op",
                "propose",
                "document",
                refund("idem-p15-running-refund", "task-a-support", "order-A-1", 2_500)),
            doc(
                "op",
                "propose",
                "document",
                doc(
                    "schema_version",
                    "fuzegate.action-proposal.v1",
                    "action",
                    "customer.reply",
                    "request_id",
                    "req-p15-running-reply",
                    "idempotency_key",
                    "idem-p15-running-reply",
                    "task_ref",
                    "task-a-support",
                    "arguments",
                    doc(
                        "ticket_id",
                        "ticket-A-7",
                        "template_id",
                        "status_update.v1",
                        "fields",
                        doc("status_note", "On its way.")))));
    long refundsBefore = p.providerRefunds().size();
    Map<String, String> answers = new LinkedHashMap<>();
    for (String c : CHANNELS) {
      String base = "raw".equals(c) ? p.broker.baseUrl() : url;
      List<Map<String, Object>> got = run(c, base, p.token(DevFixtures.RUN_A), steps);
      // The shared evaluator may need a warm start (fail closed, 503 POLICY_UNAVAILABLE): retry.
      if ("POLICY_UNAVAILABLE".equals(got.get(1).get("code"))) {
        got = run(c, base, p.token(DevFixtures.RUN_A), steps);
      }
      w.record(c.toUpperCase(java.util.Locale.ROOT), "running-broker", got);
      answers.put(c, SdkWorld.canonical(got));
    }
    assertThat(answers.get("typescript")).isEqualTo(answers.get("python"));
    assertThat(answers.get("raw")).isEqualTo(answers.get("python"));
    List<Map<String, Object>> got = SdkWorld.list(answers.get("raw"));
    assertThat(got.get(0).toString()).contains("task-a-support");
    assertThat(got.get(1)).containsEntry("kind", "read");
    assertThat(got.get(2)).containsEntry("code", "ACTION_NOT_ENABLED");
    assertThat(got.get(3)).containsEntry("code", "ACTION_NOT_ENABLED");
    assertThat(p.providerRefunds()).hasSize((int) refundsBefore);
    assertThat(p.broker.get("/actuator/health/execution").statusCode()).isEqualTo(503);
    w.writeTranscript("interop-running-broker", Map.of("broker", "BrokerApplication (real)"));
  }
}
