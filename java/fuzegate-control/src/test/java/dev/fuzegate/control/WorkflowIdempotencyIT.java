package dev.fuzegate.control;

import static dev.fuzegate.control.ControlWorld.ALICE;
import static dev.fuzegate.control.ControlWorld.INITIATOR;
import static dev.fuzegate.control.ControlWorld.OTHER_TENANT;
import static dev.fuzegate.control.ControlWorld.TENANT;
import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
import dev.fuzegate.contracts.model.TaskLifecycleState;
import dev.fuzegate.contracts.model.WorkloadId;
import dev.fuzegate.testing.ServiceUnderTest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * D-G3-09: idempotent trusted-workflow task instantiation on real PostgreSQL, with separate control
 * JVMs where process-local state could hide a duplicate (AT-WFI-01..09). AT-WFI-02 was first run in
 * its red form against the pre-change API (two tasks were created; evidence retained).
 */
class WorkflowIdempotencyIT {
  private static WorkflowHarness h;
  private static ServiceUnderTest local;

  @BeforeAll
  static void start() throws Exception {
    h = new WorkflowHarness("wf_idem");
    // The other tenant needs the same registered workload for its own task contracts.
    h.world.owner(
        "insert into fuzegate.workloads (workload_id, tenant_id, status)"
            + " values ('wl-beta-agent', ?, 'ACTIVE')",
        OTHER_TENANT);
    for (String op : List.of("refund.create", "support.read")) {
      h.world.owner(
          "insert into fuzegate.workload_operation_grants (tenant_id, workload_id, operation)"
              + " values (?, 'wl-beta-agent', ?)",
          OTHER_TENANT,
          op);
    }
    local = h.inProcess();
  }

  @AfterAll
  static void stop() {
    if (local != null) {
      local.close();
    }
    h.close();
  }

  private static JsonObject json(HttpResponse<String> r) {
    return StrictJsonParser.parseObject(
        r.body().getBytes(StandardCharsets.UTF_8), ParseLimits.TRUSTED_RECORD);
  }

  private static String text(JsonObject o, String name) {
    return ((JsonString) o.get(name).orElseThrow()).value();
  }

  private static String taskId(HttpResponse<String> r) {
    return text((JsonObject) json(r).get("draft").orElseThrow(), "task_id");
  }

  private static long records(String tenant, String workflow, String key) throws SQLException {
    return h.world.count(
        "select count(*) from fuzegate.workflow_instantiations where tenant_id = ?"
            + " and workflow_id = ? and idempotency_key = ?",
        tenant,
        workflow,
        key);
  }

  @Test
  @Tag("AT-WFI-01")
  void aNewKeyCreatesAndActivatesOneTask() throws Exception {
    long before = h.tasks(TENANT);
    HttpResponse<String> r =
        h.post(
            local.port(), WorkflowHarness.WF_A, TENANT, h.body("k-create", INITIATOR, "order-A-1"));
    assertThat(r.statusCode()).as(r.body()).isEqualTo(200);
    assertThat(r.body())
        .contains("\"outcome\":\"CREATED\"", "\"activated\":true", "\"activated_at_creation\":true")
        .contains("\"current_lifecycle_state\":\"ACTIVE\"");
    assertThat(h.tasks(TENANT)).isEqualTo(before + 1);
    assertThat(records(TENANT, WorkflowHarness.WF_A, "k-create")).isEqualTo(1);
  }

  @Test
  @Tag("AT-WFI-02")
  void theSameRequestToTwoControlProcessesCreatesOneTask() throws Exception {
    long before = h.tasks(TENANT);
    String body = h.body("k-concurrent", INITIATOR, "order-A-1");
    List<HttpResponse<String>> answers = new ArrayList<>();
    java.util.concurrent.atomic.AtomicInteger unavailable =
        new java.util.concurrent.atomic.AtomicInteger();
    try (WorkflowHarness.Child a = h.child();
        WorkflowHarness.Child b = h.child()) {
      CountDownLatch go = new CountDownLatch(1);
      ExecutorService pool = Executors.newFixedThreadPool(2);
      List<Future<HttpResponse<String>>> futures = new ArrayList<>();
      for (int port : new int[] {a.port(), b.port()}) {
        futures.add(
            pool.submit(
                () -> {
                  go.await();
                  return postRetryingUnavailable(port, body, unavailable);
                }));
      }
      go.countDown();
      for (Future<HttpResponse<String>> f : futures) {
        answers.add(f.get());
      }
      pool.shutdown();
    }
    for (HttpResponse<String> r : answers) {
      assertThat(r.statusCode()).as(r.body()).isEqualTo(200);
    }
    assertThat(h.tasks(TENANT)).as("one logical request, one task").isEqualTo(before + 1);
    assertThat(taskId(answers.get(0))).isEqualTo(taskId(answers.get(1)));
    Set<String> outcomes = new HashSet<>();
    answers.forEach(r -> outcomes.add(text(json(r), "outcome")));
    assertThat(outcomes).containsExactlyInAnyOrder("CREATED", "ALREADY_CREATED");
    assertThat(records(TENANT, WorkflowHarness.WF_A, "k-concurrent")).isEqualTo(1);
    System.out.println("AT-WFI-02 fail-closed 503 answers retried: " + unavailable.get());
  }

  /**
   * A real client's behaviour: a fail-closed 503 (store unavailable, for example a connection that
   * could not be acquired in time under load) is retried with a fresh token, at most three times.
   * Any other answer is returned as is. The idempotency assertions are unchanged.
   */
  private static HttpResponse<String> postRetryingUnavailable(
      int port, String body, java.util.concurrent.atomic.AtomicInteger unavailable)
      throws Exception {
    HttpResponse<String> r = h.post(port, WorkflowHarness.WF_A, TENANT, body);
    for (int attempt = 1; attempt < 3 && r.statusCode() == 503; attempt++) {
      assertThat(r.body()).isEqualTo("{\"error\":\"SERVICE_UNAVAILABLE\"}");
      unavailable.incrementAndGet();
      r = h.post(port, WorkflowHarness.WF_A, TENANT, body);
    }
    return r;
  }

  @Test
  @Tag("AT-WFI-03")
  void aRetryAfterALostResponseReturnsTheOriginalTaskAndTheOldTokenStaysSpent() throws Exception {
    String body = h.body("k-lost", INITIATOR, "order-A-1");
    String token = WorkflowHarness.token(WorkflowHarness.WF_A, TENANT, body);
    HttpResponse<String> lost = h.postWithToken(local.port(), token, body); // response "lost"
    long after = h.tasks(TENANT);
    HttpResponse<String> retry = h.post(local.port(), WorkflowHarness.WF_A, TENANT, body);
    assertThat(retry.statusCode()).as(retry.body()).isEqualTo(200);
    assertThat(retry.body())
        .contains("\"outcome\":\"ALREADY_CREATED\"", "\"activated\":false")
        .contains("\"activated_at_creation\":true", "\"current_lifecycle_state\":\"ACTIVE\"");
    assertThat(taskId(retry)).isEqualTo(taskId(lost));
    assertThat(h.tasks(TENANT)).isEqualTo(after);
    // Idempotency never relaxes single use: the original token is still refused.
    assertThat(h.postWithToken(local.port(), token, body).statusCode()).isEqualTo(401);
  }

  @Test
  @Tag("AT-WFI-04")
  void aRetryAfterTheProcessIsKilledAndReplacedReturnsTheSameTask() throws Exception {
    String body = h.body("k-restart", INITIATOR, "order-A-1");
    String first;
    long after;
    try (WorkflowHarness.Child a = h.child()) {
      HttpResponse<String> r = h.post(a.port(), WorkflowHarness.WF_A, TENANT, body);
      assertThat(r.statusCode()).as(r.body()).isEqualTo(200);
      first = taskId(r);
      after = h.tasks(TENANT);
      a.crash();
    }
    try (WorkflowHarness.Child b = h.child()) {
      HttpResponse<String> retry = h.post(b.port(), WorkflowHarness.WF_A, TENANT, body);
      assertThat(retry.statusCode()).as(retry.body()).isEqualTo(200);
      assertThat(retry.body()).contains("\"outcome\":\"ALREADY_CREATED\"");
      assertThat(taskId(retry)).isEqualTo(first);
    }
    assertThat(h.tasks(TENANT)).isEqualTo(after);
  }

  @Test
  @Tag("AT-WFI-05")
  void theSameKeyForADifferentRequestIsRefusedAndCreatesNothing() throws Exception {
    assertThat(
            h.post(
                    local.port(),
                    WorkflowHarness.WF_A,
                    TENANT,
                    h.body("k-conflict", INITIATOR, "order-A-1"))
                .statusCode())
        .isEqualTo(200);
    long after = h.tasks(TENANT);
    long drafts = h.world.count("select count(*) from fuzegate.task_drafts");
    for (String body :
        List.of(
            h.body("k-conflict", INITIATOR, "order-A-2"),
            h.body("k-conflict", "user-alice", "order-A-1"))) {
      HttpResponse<String> r = h.post(local.port(), WorkflowHarness.WF_A, TENANT, body);
      assertThat(r.statusCode()).as(r.body()).isEqualTo(409);
      assertThat(r.body()).contains("IDEMPOTENCY_KEY_REUSED");
    }
    assertThat(h.tasks(TENANT)).isEqualTo(after);
    assertThat(h.world.count("select count(*) from fuzegate.task_drafts")).isEqualTo(drafts);
    assertThat(records(TENANT, WorkflowHarness.WF_A, "k-conflict")).isEqualTo(1);
  }

  @Test
  @Tag("AT-WFI-06")
  void keysAreScopedToTheVerifiedTenantAndWorkflow() throws Exception {
    String body = h.body("k-shared", INITIATOR, "order-A-1");
    HttpResponse<String> a = h.post(local.port(), WorkflowHarness.WF_A, TENANT, body);
    HttpResponse<String> b = h.post(local.port(), WorkflowHarness.WF_B, TENANT, body);
    assertThat(a.statusCode()).isEqualTo(200);
    assertThat(b.statusCode()).isEqualTo(200);
    assertThat(text(json(b), "outcome")).isEqualTo("CREATED");
    assertThat(taskId(a)).isNotEqualTo(taskId(b));

    String otherBody = otherTenantBody("k-shared");
    long otherBefore = h.tasks(OTHER_TENANT);
    HttpResponse<String> other =
        h.post(local.port(), WorkflowHarness.WF_OTHER, OTHER_TENANT, otherBody);
    assertThat(other.statusCode()).as(other.body()).isEqualTo(200);
    assertThat(text(json(other), "outcome")).isEqualTo("CREATED");
    assertThat(h.tasks(OTHER_TENANT)).isEqualTo(otherBefore + 1);

    // A workflow registered in one tenant cannot act (or look up keys) in another.
    long before = h.tasks(OTHER_TENANT);
    HttpResponse<String> cross =
        h.post(local.port(), WorkflowHarness.WF_A, OTHER_TENANT, otherBody);
    assertThat(cross.statusCode()).isEqualTo(403);
    assertThat(h.tasks(OTHER_TENANT)).isEqualTo(before);
    assertThat(records(OTHER_TENANT, WorkflowHarness.WF_A, "k-shared")).isZero();
  }

  private static String otherTenantBody(String key) {
    // The registered templates of both tenants share id and version (TaskFixture).
    assertThat(h.otherTemplate.id()).isEqualTo(h.template.id());
    return h.body(key, INITIATOR, "order-A-1", new WorkloadId("wl-beta-agent"));
  }

  @Test
  @Tag("AT-WFI-07")
  void aMissingOrMalformedKeyIsRefusedBeforeAnythingIsWritten() throws Exception {
    long before = h.tasks(TENANT);
    long rows = h.world.count("select count(*) from fuzegate.workflow_instantiations");
    String valid = h.body("k-format", INITIATOR, "order-A-1");
    for (String body :
        List.of(
            h.body(null, INITIATOR, "order-A-1"),
            valid.replace("\"k-format\"", "\"bad key!\""),
            valid.replace("\"k-format\"", "\"" + "k".repeat(129) + "\""),
            valid.replace("\"k-format\"", "\"\""),
            valid.replace("\"k-format\"", "42"))) {
      HttpResponse<String> r = h.post(local.port(), WorkflowHarness.WF_A, TENANT, body);
      assertThat(r.statusCode()).as(body).isEqualTo(400);
    }
    assertThat(h.tasks(TENANT)).isEqualTo(before);
    assertThat(h.world.count("select count(*) from fuzegate.workflow_instantiations"))
        .isEqualTo(rows);
  }

  @Test
  @Tag("AT-WFI-08")
  void retriesNeverReviveATerminalTaskAndARetiredWorkflowIsRefused() throws Exception {
    String body = h.body("k-terminal", INITIATOR, "order-A-1");
    HttpResponse<String> created = h.post(local.port(), WorkflowHarness.WF_B, TENANT, body);
    assertThat(created.statusCode()).as(created.body()).isEqualTo(200);
    String task = taskId(created);
    h.world
        .tasks(Duration.ofHours(1))
        .transition(ControlWorld.human(ALICE), task, TaskLifecycleState.REVOKED, "OPERATOR_REVOKE");
    long reviews =
        h.world.count("select count(*) from fuzegate.task_reviews where task_id = ?", task);
    long events =
        h.world.count(
            "select count(*) from fuzegate.task_lifecycle_events where task_id = ?", task);

    HttpResponse<String> retry = h.post(local.port(), WorkflowHarness.WF_B, TENANT, body);
    assertThat(retry.statusCode()).as(retry.body()).isEqualTo(200);
    assertThat(retry.body())
        .contains("\"outcome\":\"ALREADY_CREATED\"", "\"activated\":false")
        .contains("\"activated_at_creation\":true", "\"current_lifecycle_state\":\"REVOKED\"");
    assertThat(
            h.world.count(
                "select count(*) from fuzegate.tasks where task_id = ? and lifecycle_state ="
                    + " 'REVOKED'",
                task))
        .isEqualTo(1);
    assertThat(h.world.count("select count(*) from fuzegate.task_reviews where task_id = ?", task))
        .isEqualTo(reviews);
    assertThat(
            h.world.count(
                "select count(*) from fuzegate.task_lifecycle_events where task_id = ?", task))
        .isEqualTo(events);

    // Retiring the workflow refuses even a retry of a key it used before.
    h.world.owner(
        "update fuzegate.trusted_workflows set status = 'RETIRED' where tenant_id = ?"
            + " and workflow_id = ?",
        TENANT,
        WorkflowHarness.WF_B);
    long before = h.tasks(TENANT);
    assertThat(h.post(local.port(), WorkflowHarness.WF_B, TENANT, body).statusCode())
        .isEqualTo(403);
    assertThat(
            h.post(
                    local.port(),
                    WorkflowHarness.WF_B,
                    TENANT,
                    h.body("k-after-retire", INITIATOR, "order-A-1"))
                .statusCode())
        .isEqualTo(403);
    assertThat(h.tasks(TENANT)).isEqualTo(before);
  }

  @Test
  @Tag("AT-WFI-09")
  void aFailedTransactionLeavesNothingAndTheSameKeyThenSucceedsOnce() throws Exception {
    String workflow = "wf-rollback";
    h.world.workflow(TENANT, workflow, h.template);
    h.world.owner(
        "create function fuzegate.test_fail_review() returns trigger language plpgsql as $$"
            + " begin if new.reviewer_id = 'wf-rollback' then"
            + " raise exception 'injected failure'; end if; return new; end $$");
    h.world.owner(
        "create trigger test_fail_review before insert on fuzegate.task_reviews"
            + " for each row execute function fuzegate.test_fail_review()");
    String body = h.body("k-rollback", INITIATOR, "order-A-1");
    long before = h.tasks(TENANT);
    long drafts =
        h.world.count("select count(*) from fuzegate.task_drafts where author_id = ?", workflow);
    HttpResponse<String> failed = h.post(local.port(), workflow, TENANT, body);
    assertThat(failed.statusCode()).isGreaterThanOrEqualTo(500);
    assertThat(failed.body()).doesNotContain("\"outcome\"");
    assertThat(h.tasks(TENANT)).isEqualTo(before);
    assertThat(records(TENANT, workflow, "k-rollback")).isZero();
    assertThat(
            h.world.count(
                "select count(*) from fuzegate.task_drafts where author_id = ?", workflow))
        .isEqualTo(drafts);

    h.world.owner("drop trigger test_fail_review on fuzegate.task_reviews");
    HttpResponse<String> ok = h.post(local.port(), workflow, TENANT, body);
    assertThat(ok.statusCode()).as(ok.body()).isEqualTo(200);
    assertThat(text(json(ok), "outcome")).isEqualTo("CREATED");
    assertThat(h.tasks(TENANT)).isEqualTo(before + 1);
    assertThat(records(TENANT, workflow, "k-rollback")).isEqualTo(1);
  }
}
