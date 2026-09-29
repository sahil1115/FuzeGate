package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.executor.release.ReleaseStore;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** Real PostgreSQL regression for V14's existing-intent admission fast path. */
@Tag("AT-REL-03")
@Tag("INV-06")
class D1EgressBindingIT {
  private ReplyHarness r;

  @AfterEach
  void close() throws Exception {
    if (r != null) r.close();
  }

  @Test
  void anIntentRetryMustMatchEveryAdmittedFieldAndNeverResetAccounting() throws Exception {
    r = new ReplyHarness("d1_egress_binding");
    r.t.h.world.owner(
        "insert into fuzegate.egress_limits select 'other-tenant', run_bytes, run_releases, run_sensitive_bytes, task_bytes,"
            + " recipient_bytes_hour, recipient_bytes_day, recipient_bytes_30_days, recipient_releases_day, tenant_bytes_day, tenant_bytes_30_days"
            + " from fuzegate.egress_limits where tenant_id = ?",
        B2World.TENANT);
    var original =
        new ReleaseStore.Release(
            new TenantId(B2World.TENANT),
            new RunId("run-d1-egress"),
            new TaskId("task-d1-egress"),
            new TaskId("root-d1-egress"),
            new ActionId("act-d1-egress"),
            "intent-d1-egress",
            ReplyHarness.SINK,
            new Digest("sha256:" + "1".repeat(64)),
            new Digest("sha256:" + "2".repeat(64)),
            123,
            true);
    assertThat(r.releaseStore.admit(original)).isInstanceOf(ReleaseStore.Admitted.class);
    assertThat(r.releaseStore.admit(original)).isInstanceOf(ReleaseStore.Admitted.class);
    for (String field :
        List.of(
            "tenant",
            "run",
            "task",
            "root",
            "action",
            "destination",
            "recipient",
            "content",
            "bytes",
            "sensitive")) {
      var changed =
          new ReleaseStore.Release(
              field.equals("tenant") ? new TenantId("other-tenant") : original.tenant(),
              field.equals("run") ? new RunId("other-run") : original.run(),
              field.equals("task") ? new TaskId("other-task") : original.task(),
              field.equals("root") ? new TaskId("other-root") : original.rootTask(),
              field.equals("action") ? new ActionId("other-action") : original.action(),
              original.intent(),
              field.equals("destination") ? ReplyHarness.SUPPORT : original.destination(),
              field.equals("recipient")
                  ? new Digest("sha256:" + "3".repeat(64))
                  : original.recipient(),
              field.equals("content") ? new Digest("sha256:" + "4".repeat(64)) : original.content(),
              field.equals("bytes") ? 124 : original.bytes(),
              !field.equals("sensitive"));
      assertThat(r.releaseStore.admit(changed))
          .as("Changed %s", field)
          .isInstanceOf(ReleaseStore.BindingMismatch.class);
    }
    assertThat(
            r.t.h.world.query(
                "select bytes, sensitive from fuzegate.egress_releases where intent_id = ?",
                original.intent()))
        .singleElement()
        .satisfies(
            row -> assertThat(row).containsEntry("bytes", 123).containsEntry("sensitive", true));
  }

  @Test
  void concurrentAdmissionsSerializeAtTheLimitAndOnlyTheExecutorCanInsert() throws Exception {
    r = new ReplyHarness("d1_egress_concurrent");
    r.t.h.world.owner(
        "update fuzegate.egress_limits set run_releases = 1 where tenant_id = ?", B2World.TENANT);
    var results = new java.util.concurrent.CopyOnWriteArrayList<ReleaseStore.Admission>();
    var start = new java.util.concurrent.CountDownLatch(1);
    try (var pool = java.util.concurrent.Executors.newFixedThreadPool(2)) {
      var futures = new java.util.ArrayList<java.util.concurrent.Future<?>>();
      for (int i = 0; i < 2; i++) {
        String intent = "intent-d1-concurrent-" + i;
        futures.add(
            pool.submit(
                () -> {
                  start.await();
                  results.add(
                      r.releaseStore.admit(
                          new ReleaseStore.Release(
                              new TenantId(B2World.TENANT),
                              new RunId("run-d1-concurrent"),
                              new TaskId("task-d1-concurrent"),
                              new TaskId("task-d1-concurrent"),
                              new ActionId("act-" + intent),
                              intent,
                              ReplyHarness.SINK,
                              new Digest("sha256:" + "1".repeat(64)),
                              new Digest("sha256:" + "2".repeat(64)),
                              123,
                              true)));
                  return null;
                }));
      }
      start.countDown();
      for (var future : futures) future.get(30, java.util.concurrent.TimeUnit.SECONDS);
    }
    assertThat(results.stream().filter(ReleaseStore.Admitted.class::isInstance)).hasSize(1);
    assertThat(results.stream().filter(ReleaseStore.Exceeded.class::isInstance)).hasSize(1);
    assertThat(
            r.t.h.world.query(
                "select count(*) as entries, sum(bytes) as bytes from fuzegate.egress_releases where run_id = 'run-d1-concurrent'"))
        .singleElement()
        .satisfies(
            row -> assertThat(row).containsEntry("entries", 1L).containsEntry("bytes", 123L));
    assertThat(
            r.t.h.world.query(
                "select has_table_privilege('fuzegate_executor', 'fuzegate.egress_releases', 'INSERT') as executor_insert,"
                    + " has_table_privilege('fuzegate_broker', 'fuzegate.egress_releases', 'INSERT') as broker_insert,"
                    + " has_table_privilege('fuzegate_executor', 'fuzegate.egress_releases', 'UPDATE') as executor_update"))
        .singleElement()
        .satisfies(
            row ->
                assertThat(row)
                    .containsEntry("executor_insert", true)
                    .containsEntry("broker_insert", false)
                    .containsEntry("executor_update", false));
  }
}
