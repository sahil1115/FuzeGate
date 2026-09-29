package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.broker.release.ReleaseRecords;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.ActionState;
import dev.fuzegate.contracts.model.ReleaseStatus;
import dev.fuzegate.contracts.model.SupportField;
import dev.fuzegate.domain.release.CanaryDetector;
import dev.fuzegate.testing.DbRole;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** D1-F3: every returned buffer needs current release checks, independently of effect state. */
@Tag("AT-TASK-28")
@Tag("AT-REL-01")
@Tag("AT-RECON-03")
class D1CurrentReleaseIT {
  private TransactionHarness t;
  private ReplyHarness r;

  private record ReadSetup(
      String run, String ticket, dev.fuzegate.contracts.task.TaskContract task) {}

  private ReadSetup readSetup(String fixture) throws Exception {
    r = new ReplyHarness(fixture);
    String customer = "cust-" + fixture;
    String run = "run-" + fixture;
    String order = r.orders(customer, 1).getFirst();
    String ticket = r.ticket(customer, order, "A harmless support question");
    return new ReadSetup(run, ticket, r.task(run, ticket, List.of(order), customer));
  }

  private static void expireKillLease(DispatchHarness harness) throws Exception {
    harness.leasing(false);
    try (var connection = harness.world.connect(DbRole.SUPERVISOR)) {
      B2World.exec(
          connection,
          "select fuzegate.renew_kill_leases('test-lease-fixture', 5, array[]::text[])");
    }
    Thread.sleep(6_000);
    assertThat(
            harness.world.query(
                "select state, fuzegate.kill_lease_current(tenant_id, generation) as lease_current"
                    + " from fuzegate.kill_switches where tenant_id = ?",
                B2World.TENANT))
        .containsExactly(java.util.Map.of("state", "LIVE", "lease_current", false));
  }

  @Test
  @Tag("AT-KILL-02")
  @Tag("FS-06")
  void aKillLeaseThatExpiresAfterTheReadWithholdsTheBufferedData() throws Exception {
    var s = readSetup("d1_read_lease");
    assertThat(r.read(s.run(), s.ticket(), SupportField.TICKET_MESSAGES).status()).isEqualTo(200);
    r.afterRead =
        () -> {
          try {
            expireKillLease(r.t.h);
          } catch (Exception e) {
            throw new IllegalStateException(e);
          }
        };
    var held = r.read(s.run(), s.ticket(), SupportField.TICKET_MESSAGES);
    assertThat(held.status()).isEqualTo(403);
    assertThat(held.body()).isEmpty();
    r.afterRead = () -> {};
    r.t.h.leasing(true);
    assertThat(r.read(s.run(), s.ticket(), SupportField.TICKET_MESSAGES).status()).isEqualTo(200);
  }

  @Test
  @Tag("AT-KILL-02")
  @Tag("FS-06")
  void anExpiredKillLeaseWithholdsAHistoricalResultWithoutReexecutingItsEffect() throws Exception {
    t = new TransactionHarness("d1_poll_lease");
    String order = t.orders(1, 10_000).getFirst();
    t.task(List.of(order));
    var proposal = TransactionHarness.proposal(order, 1_000, "idem-lease-poll");
    var action = t.transaction.propose(TransactionHarness.run(), proposal).action().orElseThrow();
    assertThat(t.approve(action).statusCode()).isEqualTo(200);
    t.transaction.advance(action);
    t.settlement.settleDue(10);
    t.settlement.releaseDue(10);
    var result = t.status(action).orElseThrow().result().orElseThrow();
    expireKillLease(t.h);
    assertThat(t.currentRelease.withhold(action, result)).contains("KILL_LEASE_EXPIRED");
    var held = t.status(action).orElseThrow();
    assertThat(held.result()).isEmpty();
    assertThat(held.releaseStatus()).isEqualTo(ReleaseStatus.WITHHELD);
    assertThat(held.state()).isEqualTo(ActionState.SUCCEEDED);
    assertThat(t.transaction.propose(TransactionHarness.run(), proposal).action()).contains(action);
    assertThat(t.status(action).orElseThrow().result()).isEmpty();
    assertThat(t.executor.dispatches.get()).isEqualTo(1);
    assertThat(t.providerRefunds(order)).hasSize(1);
    assertThat(t.reservation(action)).isEqualTo("SETTLED");
    assertThat(
            t.h.world.query(
                "select release_status from fuzegate.action_responses where action_id = ?",
                action.value()))
        .containsExactly(java.util.Map.of("release_status", "RELEASED"));
    t.h.leasing(true);
    assertThat(t.status(action).orElseThrow().result()).contains(result);
  }

  @Test
  @Tag("AT-APPR-03")
  void aChangedCompanyPolicyCannotReuseHistoricalApprovalForCurrentResultRelease()
      throws Exception {
    t = new TransactionHarness("d1_poll_policy_revision");
    String order = t.orders(1, 10_000).getFirst();
    t.task(List.of(order));
    var proposal = TransactionHarness.proposal(order, 1_000, "idem-policy-revision-poll");
    var action = t.transaction.propose(TransactionHarness.run(), proposal).action().orElseThrow();
    assertThat(t.approve(action).statusCode()).isEqualTo(200);
    t.transaction.advance(action);
    t.settlement.settleDue(10);
    t.settlement.releaseDue(10);
    var result = t.status(action).orElseThrow().result().orElseThrow();
    var bundle =
        dev.fuzegate.policy.bundle.PilotBaseline.bundle(
            TransactionHarness.run().tenant(),
            dev.fuzegate.contracts.model.Environment.SANDBOX,
            2,
            java.time.Instant.now(),
            java.time.Duration.ofDays(7));
    var directory =
        t.h.world.p.policy.directory(
            "d1-result-policy-revision",
            java.util.Map.of(
                bundle.bundleId() + ".json", t.h.world.p.policy.reviewed(bundle).toBytes()));
    try (var revised = t.h.world.policyRuntime(directory)) {
      revised.refresh();
      assertThat(revised.ready()).isTrue();
      t.currentRelease =
          new dev.fuzegate.broker.release.AgentReleaseChecks(
              t.h.world.dataSource(DbRole.BROKER),
              revised.decisions(),
              java.time.Clock.systemUTC());
      assertThat(t.currentRelease.withhold(action, result))
          .contains("CURRENT_RESPONSE_APPROVAL_CHANGED");
      var held = t.status(action).orElseThrow();
      assertThat(held.result()).isEmpty();
      assertThat(held.releaseStatus()).isEqualTo(ReleaseStatus.WITHHELD);
      assertThat(held.state()).isEqualTo(ActionState.SUCCEEDED);
      assertThat(t.transaction.propose(TransactionHarness.run(), proposal).action())
          .contains(action);
      assertThat(t.status(action).orElseThrow().result()).isEmpty();
      assertThat(t.executor.dispatches.get()).isEqualTo(1);
      assertThat(t.providerRefunds(order)).hasSize(1);
      assertThat(t.reservation(action)).isEqualTo("SETTLED");
      assertThat(
              t.h.world.query(
                  "select release_status from fuzegate.action_responses where action_id = ?",
                  action.value()))
          .containsExactly(java.util.Map.of("release_status", "RELEASED"));
    }
  }

  @Test
  void currentSubjectScopeWithholdsALateForeignCustomerLabel() throws Exception {
    var s = readSetup("d1_read_subject");
    assertThat(r.read(s.run(), s.ticket(), SupportField.TICKET_MESSAGES).status()).isEqualTo(200);
    r.afterRead =
        () -> {
          try {
            r.releaseRecords.raise(
                ReplyHarness.run(s.run()).tenant(),
                ReplyHarness.run(s.run()).run(),
                new dev.fuzegate.domain.release.RunLabel(
                    java.util.Set.of(dev.fuzegate.contracts.model.DataClass.CUSTOMER_PII),
                    java.util.Set.of(
                        new dev.fuzegate.contracts.model.ResourceId("cust-outside-task"))),
                "TEST_FIXTURE",
                "d1-foreign-subject");
          } catch (Exception e) {
            throw new IllegalStateException(e);
          }
        };
    var answer = r.read(s.run(), s.ticket(), SupportField.TICKET_MESSAGES);
    assertThat(answer.status()).isEqualTo(403);
    assertThat(answer.body()).isEmpty();
  }

  @Test
  void policyEvaluatorUnavailabilityAfterTheReadWithholdsTheBuffer() throws Exception {
    var s = readSetup("d1_read_policy");
    r.afterRead = () -> r.t.h.runtime.close();
    var answer = r.read(s.run(), s.ticket(), SupportField.TICKET_MESSAGES);
    assertThat(answer.status()).isEqualTo(503);
    assertThat(answer.code()).contains("RELEASE_HELD");
    assertThat(answer.body()).isEmpty();
  }

  @Test
  void requiredReadDetectorsHoldOnOutageAndRecheckATaskStopAfterAValidSignal() throws Exception {
    var s = readSetup("d1_read_detector");
    assertThat(r.read(s.run(), s.ticket(), SupportField.TICKET_MESSAGES).status()).isEqualTo(200);
    var required =
        new dev.fuzegate.domain.release.Detectors.Policy(
            java.util.Map.of(
                dev.fuzegate.contracts.model.Operation.SUPPORT_READ,
                java.util.Map.of(
                    dev.fuzegate.domain.release.Detectors.Kind.DLP,
                    dev.fuzegate.domain.release.Detectors.Requirement.REQUIRED)));
    r.readDetectors(required, java.util.Optional.empty());
    var held = r.read(s.run(), s.ticket(), SupportField.TICKET_MESSAGES);
    assertThat(held.status()).isEqualTo(503);
    assertThat(held.body()).isEmpty();
    var clear = r.detector(dev.fuzegate.domain.release.Detectors.Level.NONE, "CLEAR");
    var calls = new java.util.concurrent.atomic.AtomicInteger();
    r.readDetectors(
        required,
        java.util.Optional.of(
            (kind, subject) -> {
              calls.incrementAndGet();
              r.t.pause(s.task());
              return clear.ask(kind, subject);
            }));
    var stopped = r.read(s.run(), s.ticket(), SupportField.TICKET_MESSAGES);
    assertThat(calls.get()).isEqualTo(1);
    assertThat(stopped.status()).isEqualTo(403);
    assertThat(stopped.body()).isEmpty();
  }

  @Test
  void aMaximumLengthRequestIdentifierStillPassesTheCurrentReadGate() throws Exception {
    var s = readSetup("d1_read_identifier");
    var request =
        new dev.fuzegate.contracts.action.ActionProposal(
            new dev.fuzegate.contracts.model.RequestId("r".repeat(64)),
            new dev.fuzegate.contracts.model.IdempotencyKey("idem-max-read"),
            java.util.Optional.empty(),
            new dev.fuzegate.contracts.action.SupportReadArguments(
                java.util.Optional.of(new dev.fuzegate.contracts.model.ResourceId(s.ticket())),
                java.util.Optional.empty(),
                List.of(SupportField.TICKET_MESSAGES)),
            java.util.Optional.empty());
    assertThat(r.reads.read(ReplyHarness.run(s.run()), request).status()).isEqualTo(200);
  }

  @Test
  void aTaskStopBeforeInitialResultReleaseWithholdsWithoutUndoingTheEffect() throws Exception {
    t = new TransactionHarness("d1_initial_result");
    String order = t.orders(1, 10_000).getFirst();
    var task = t.task(List.of(order));
    var proposal = TransactionHarness.proposal(order, 1_000, "idem-initial-withhold");
    var action = t.transaction.propose(TransactionHarness.run(), proposal).action().orElseThrow();
    assertThat(t.approve(action).statusCode()).isEqualTo(200);
    t.transaction.advance(action);
    t.settlement.settleDue(10);
    t.pause(task);
    assertThat(t.settlement.releaseDue(10)).isEqualTo(1);
    var view = t.status(action).orElseThrow();
    assertThat(view.state()).isEqualTo(ActionState.SUCCEEDED);
    assertThat(view.releaseStatus()).isEqualTo(ReleaseStatus.WITHHELD);
    assertThat(view.result()).isEmpty();
    assertThat(t.transaction.propose(TransactionHarness.run(), proposal).action()).contains(action);
    assertThat(t.reservation(action)).isEqualTo("SETTLED");
    assertThat(t.executor.dispatches.get()).isEqualTo(1);
    assertThat(t.providerRefunds(order)).hasSize(1);
  }

  @Test
  void aTaskPauseAfterTheProviderReadStillWithholdsTheBufferedData() throws Exception {
    r = new ReplyHarness("d1_read_pause");
    String order = r.orders("cust-d1-read-pause", 1).getFirst();
    String ticket = r.ticket("cust-d1-read-pause", order, "A harmless support question");
    var task = r.task("run-d1-read-pause", ticket, List.of(order), "cust-d1-read-pause");
    r.afterRead = () -> r.t.pause(task);
    var read = r.read("run-d1-read-pause", ticket, SupportField.TICKET_MESSAGES);
    assertThat(read.body()).as("The initial permission predates the task stop").isEmpty();
    assertThat(read.status()).isEqualTo(403);
  }

  @AfterEach
  void close() throws Exception {
    if (r != null) r.close();
    if (t != null) t.close();
  }

  @Test
  void pollingAndRetryWithholdAnAlreadyReleasedResultAfterATripwireWithoutAnotherEffect()
      throws Exception {
    t = new TransactionHarness("d1_poll_release");
    String order = t.orders(1, 10_000).getFirst();
    var task = t.task(List.of(order));
    var proposal = TransactionHarness.proposal(order, 1_000, "idem-current-release");
    ActionId action =
        t.transaction.propose(TransactionHarness.run(), proposal).action().orElseThrow();
    assertThat(t.approve(action).statusCode()).isEqualTo(200);
    t.transaction.advance(action);
    t.settlement.settleDue(10);
    t.settlement.releaseDue(10);
    assertThat(t.status(action).orElseThrow().result()).isPresent();
    t.h.world.owner(
        "insert into fuzegate.release_canaries (canary_id, tenant_id, marker, placement, status)"
            + " values ('canary-current-release', ?, ?, 'TEST_FIXTURE', 'ACTIVE')",
        B2World.TENANT,
        "fgc-" + "a".repeat(24));
    new ReleaseRecords(t.h.world.dataSource(DbRole.BROKER))
        .recordTripwire(
            TransactionHarness.run().tenant(),
            TransactionHarness.run().run(),
            task.taskId(),
            action,
            new CanaryDetector.Trip("canary-current-release", "FULL", "RAW"));
    var poll = t.status(action).orElseThrow();
    assertThat(poll.result()).as("Stored RELEASED is not current permission").isEmpty();
    assertThat(poll.releaseStatus()).isEqualTo(ReleaseStatus.WITHHELD);
    assertThat(poll.state()).isEqualTo(ActionState.SUCCEEDED);
    assertThat(t.transaction.propose(TransactionHarness.run(), proposal).action()).contains(action);
    assertThat(t.status(action).orElseThrow().result()).isEmpty();
    assertThat(t.executor.dispatches.get()).isEqualTo(1);
    assertThat(t.providerRefunds(order)).hasSize(1);
    assertThat(t.reservation(action)).isEqualTo("SETTLED");
  }

  @Test
  void aCanaryInABufferedReadIsWithheldBeforeTheAgentGetsIt() throws Exception {
    r = new ReplyHarness("d1_read_release");
    var canary = r.canary();
    String order = r.orders("cust-d1-read", 1).getFirst();
    String ticket = r.ticket("cust-d1-read", order, "Internal " + canary.marker());
    r.task("run-d1-read", ticket, List.of(order), "cust-d1-read");
    var read = r.read("run-d1-read", ticket, SupportField.TICKET_MESSAGES);
    assertThat(read.body()).as("Canary bytes must not reach the agent").isEmpty();
    assertThat(read.status()).isEqualTo(403);
    assertThat(r.tripwiresFor("run-d1-read")).hasSize(1);
  }

  @Test
  void principalRevocationDuringAReadWithholdsItsPreviouslyAuthorizedBuffer() throws Exception {
    r = new ReplyHarness("d1_read_authority");
    String order = r.orders("cust-d1-authority", 1).getFirst();
    String ticket = r.ticket("cust-d1-authority", order, "A harmless question");
    r.task("run-d1-authority", ticket, List.of(order), "cust-d1-authority");
    r.afterRead =
        () -> {
          try {
            r.t.h.world.owner(
                "delete from fuzegate.principal_operation_grants where tenant_id = ? and operation = 'support.read'",
                B2World.TENANT);
          } catch (Exception e) {
            throw new IllegalStateException(e);
          }
        };
    var answer = r.read("run-d1-authority", ticket, SupportField.TICKET_MESSAGES);
    assertThat(answer.status()).isEqualTo(403);
    assertThat(answer.body()).isEmpty();
  }

  @Test
  void currentAuthorityLabelAndUnavailableChecksWithholdPollingWithoutChangingTheEffect()
      throws Exception {
    t = new TransactionHarness("d1_poll_current");
    String order = t.orders(1, 10_000).getFirst();
    var task = t.task(List.of(order));
    var proposal = TransactionHarness.proposal(order, 1_000, "idem-current-poll");
    var action = t.transaction.propose(TransactionHarness.run(), proposal).action().orElseThrow();
    assertThat(t.approve(action).statusCode()).isEqualTo(200);
    t.transaction.advance(action);
    t.settlement.settleDue(10);
    t.settlement.releaseDue(10);
    assertThat(t.status(action).orElseThrow().result()).isPresent();
    for (String authority : List.of("principal", "workload")) {
      String table = authority + "_operation_grants";
      String column = authority + "_id";
      String id =
          authority.equals("principal")
              ? TransactionHarness.run().principal().value()
              : TransactionHarness.run().workload().value();
      t.h.world.owner(
          "delete from fuzegate."
              + table
              + " where tenant_id = ? and "
              + column
              + " = ? and operation = 'refund.create'",
          B2World.TENANT,
          id);
      assertThat(t.status(action).orElseThrow().result()).as("Revoked %s", authority).isEmpty();
      assertThat(t.transaction.propose(TransactionHarness.run(), proposal).action())
          .contains(action);
      t.h.world.owner(
          "insert into fuzegate."
              + table
              + " (tenant_id, "
              + column
              + ", operation) values (?, ?, 'refund.create')",
          B2World.TENANT,
          id);
      assertThat(t.status(action).orElseThrow().result()).isPresent();
    }
    t.h.world.owner("revoke select on fuzegate.run_labels from fuzegate_broker");
    try {
      assertThat(t.status(action).orElseThrow().result()).as("Unavailable label state").isEmpty();
    } finally {
      t.h.world.owner("grant select on fuzegate.run_labels to fuzegate_broker");
    }
    assertThat(t.status(action).orElseThrow().result()).isPresent();
    new ReleaseRecords(t.h.world.dataSource(DbRole.BROKER))
        .raise(
            TransactionHarness.run().tenant(),
            TransactionHarness.run().run(),
            new dev.fuzegate.domain.release.RunLabel(
                java.util.Set.of(dev.fuzegate.contracts.model.DataClass.SECRET),
                java.util.Set.of()),
            "TEST_FIXTURE",
            "d1-poll-label");
    assertThat(t.status(action).orElseThrow().result()).as("Current SECRET label").isEmpty();
    t.pause(task);
    assertThat(t.status(action).orElseThrow().result()).as("Paused task").isEmpty();
    assertThat(t.executor.dispatches.get()).isEqualTo(1);
    assertThat(t.providerRefunds(order)).hasSize(1);
    assertThat(t.reservation(action)).isEqualTo("SETTLED");
    assertThat(
            t.h.world.query(
                "select release_status from fuzegate.action_responses where action_id = ?",
                action.value()))
        .singleElement()
        .satisfies(row -> assertThat(row.get("release_status")).isEqualTo("RELEASED"));
  }

  @Test
  void requiredDetectorOutageWithholdsInitialResultsAndHistoricalPollsWithoutRetryingTheEffect()
      throws Exception {
    t = new TransactionHarness("d1_result_detector");
    String order = t.orders(1, 10_000).getFirst();
    t.task(List.of(order));
    var proposal = TransactionHarness.proposal(order, 1_000, "idem-detector-poll");
    var action = t.transaction.propose(TransactionHarness.run(), proposal).action().orElseThrow();
    assertThat(t.approve(action).statusCode()).isEqualTo(200);
    t.transaction.advance(action);
    t.settlement.settleDue(10);
    var unavailable =
        new dev.fuzegate.broker.release.AgentReleaseChecks(
            t.h.world.dataSource(DbRole.BROKER),
            t.h.runtime.decisions(),
            new dev.fuzegate.domain.release.Detectors.Policy(
                java.util.Map.of(
                    dev.fuzegate.contracts.model.Operation.REFUND_CREATE,
                    java.util.Map.of(
                        dev.fuzegate.domain.release.Detectors.Kind.INJECTION,
                        dev.fuzegate.domain.release.Detectors.Requirement.REQUIRED))),
            java.util.Optional.empty(),
            (token, now) -> {
              throw new IllegalStateException("detector unavailable");
            },
            java.time.Clock.systemUTC());
    var result =
        new dev.fuzegate.contracts.action.RefundResult(
            new dev.fuzegate.contracts.model.ExternalRef("refund-test"),
            new dev.fuzegate.contracts.model.Money(1_000, "USD"));
    assertThat(unavailable.withhold(action, result)).contains("CLASSIFIER_REQUIRED_UNAVAILABLE");
    t.settlement.releaseDue(10);
    assertThat(t.status(action).orElseThrow().result()).isPresent();
    t.currentRelease = unavailable;
    assertThat(t.status(action).orElseThrow().result()).isEmpty();
    assertThat(t.transaction.propose(TransactionHarness.run(), proposal).action()).contains(action);
    assertThat(t.status(action).orElseThrow().result()).isEmpty();
    assertThat(t.executor.dispatches.get()).isEqualTo(1);
    assertThat(t.providerRefunds(order)).hasSize(1);
  }
}
