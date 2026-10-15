package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.broker.policy.JdbcActivationLedger;
import dev.fuzegate.broker.policy.PolicyRuntime;
import dev.fuzegate.contracts.SampleContracts;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.model.DecisionOutcome;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TaskLifecycleState;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.devtools.DevFixtures;
import dev.fuzegate.domain.task.TaskReferenceResolver.RunContext;
import dev.fuzegate.domain.task.TaskReferenceResolver.TaskSnapshot;
import dev.fuzegate.e2e.RefundWorker.Attempt;
import dev.fuzegate.e2e.RefundWorker.Stage;
import dev.fuzegate.policy.bundle.BundleRejection;
import dev.fuzegate.policy.bundle.BundleSigning;
import dev.fuzegate.policy.bundle.BundleTrust;
import dev.fuzegate.policy.bundle.BundleVerifier;
import dev.fuzegate.policy.bundle.KeyRole;
import dev.fuzegate.policy.bundle.PilotBaseline;
import dev.fuzegate.policy.bundle.PolicyActivation;
import dev.fuzegate.policy.bundle.PolicyBundle;
import dev.fuzegate.policy.bundle.SignedPolicyBundle;
import dev.fuzegate.policy.capability.CapabilityRegistry;
import dev.fuzegate.policy.decision.PolicyDecision;
import dev.fuzegate.policy.decision.PolicyDecisionPoint;
import dev.fuzegate.policy.decision.PolicyReason;
import dev.fuzegate.policy.decision.PolicyRequest;
import dev.fuzegate.policy.decision.Target;
import dev.fuzegate.policy.decision.TaskState;
import dev.fuzegate.policy.evaluator.EvaluatorSettings;
import dev.fuzegate.policy.evaluator.ProcessEvaluator;
import dev.fuzegate.testing.DbRole;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * Checkpoint B2 policy faults with the real out-of-process Cedar evaluator and the PostgreSQL
 * activation ledger shared by two broker replicas: a corrupted or truncated bundle on disk, key
 * rotation with a lagging replica, a stale policy revision, and evaluator exhaustion under
 * concurrent load. Nothing here may ever turn a denial into an allow.
 */
@Tag("FS-01")
@Tag("AT-ROOT-02")
@Tag("AT-FC-02")
@Tag("INV-03")
@Tag("INV-04")
class PolicyFaultsIT {

  private final List<AutoCloseable> closeables = new ArrayList<>();

  @AfterEach
  void close() throws Exception {
    for (AutoCloseable c : closeables) {
      c.close();
    }
  }

  private PolicyRuntime runtime(B2World world, Path bundles, Path trust) {
    PolicyRuntime runtime = world.policyRuntime(bundles, trust);
    closeables.add(runtime);
    return runtime;
  }

  /** An in-scope refund of order-A-1 under a synthetic ACTIVE task of customer A. */
  private static PolicyRequest inScope(String order, String owner) {
    TaskContract task =
        B2World.contract(
            new TaskId("task-b2-policy"), 1, List.of(), B2World.ceilings(10_000, 5_000, 10, 10));
    TaskSnapshot snapshot =
        new TaskSnapshot(
            task.taskId(),
            task.tenant(),
            TaskLifecycleState.ACTIVE,
            2,
            1,
            task.contractDigest(),
            task.environment(),
            task.validity().notBefore(),
            task.validity().expiresAt());
    return new PolicyRequest(
        new RunContext(
            SampleContracts.TENANT,
            SampleContracts.WORKLOAD,
            new RunId("run-b2-policy"),
            SampleContracts.INITIATOR,
            Environment.SANDBOX),
        CapabilityRegistry.PAYMENTS_ADAPTER,
        Operation.REFUND_CREATE,
        new Target(
            ResourceKind.ORDER,
            new ResourceId(order),
            Optional.of(new ResourceId(owner)),
            Optional.of(new Money(1_000, "USD"))),
        new TaskState.Bound(
            new TaskBindingRef(task.taskId(), 1, task.contractDigest()), 2, snapshot, task),
        RefundWorker.FULL_AUTHORITY,
        List.of(),
        Instant.now());
  }

  private static PolicyRequest inScope() {
    return inScope("order-A-1", "cust-A");
  }

  // ------------------------------------------------------------------ bundle corruption

  @Test
  @Tag("AT-REC-07")
  void restoredActivationCannotEstablishFreshPolicyAuthority() throws Exception {
    B2World world = new B2World("restore_policy", B2World.onlyBinding(Map.of()));
    RestoreRepairEvidence.record(world);
    Path bundles = Files.createTempDirectory("restore-policy-bundles");
    PolicyBundle broad =
        PilotBaseline.bundle(
            DevFixtures.ACME, Environment.SANDBOX, 1, Instant.now(), Duration.ofDays(1));
    List<dev.fuzegate.policy.bundle.BundlePolicy> rules = new ArrayList<>(broad.policies());
    rules.add(
        new dev.fuzegate.policy.bundle.BundlePolicy(
            "restore-forbid-refund",
            dev.fuzegate.policy.bundle.PolicyEffect.FORBID,
            "forbid (principal, action == FuzeGate::Action::\"refund.create\", resource);"));
    PolicyBundle narrow =
        new PolicyBundle(
            "restore-narrow",
            broad.tenant(),
            broad.environment(),
            2,
            broad.schemaDigest(),
            broad.issuedAt(),
            broad.notBefore(),
            broad.expiresAt(),
            rules,
            broad.obligations());
    Files.write(bundles.resolve("r1.json"), world.p.policy.reviewed(broad).toBytes());
    PolicyRuntime before = runtime(world, bundles, world.p.policy.trustFile);
    assertThat(before.decisions().decide(inScope()).outcome())
        .isEqualTo(DecisionOutcome.REQUIRE_APPROVAL);
    world.p.db.backup(world.database, "repair_policy");
    Path newer = bundles.resolve("r2.json");
    Files.write(newer, world.p.policy.reviewed(narrow).toBytes());
    before.refresh();
    assertThat(before.decisions().decide(inScope()).denied()).isTrue();
    assertThat(world.single("select max(revision) from fuzegate.policy_activations")).isEqualTo(2);
    before.close();
    closeables.remove(before);
    world.p.db.restore(world.database, "repair_policy");
    Files.delete(newer); // stale replica's filesystem, independent of the database restore
    PolicyRuntime stale = runtime(world, bundles, world.p.policy.trustFile);
    // Characterization: signatures and restored ledger alone DO admit the older broad policy.
    assertThat(stale.decisions().decide(inScope()).outcome())
        .isEqualTo(DecisionOutcome.REQUIRE_APPROVAL);
    assertThat(world.single("select max(revision) from fuzegate.policy_activations")).isEqualTo(1);
    var fence =
        new dev.fuzegate.supervisor.recovery.RestoreFence(
            world.dataSource(DbRole.SUPERVISOR), Clock.systemUTC());
    long epoch = fence.declare("op-repair", "KNOWN_RESTORE", List.of(), Duration.ofSeconds(1));
    assertThat(SdkWorld.map(fence.resetAuthority(epoch, "op-repair")).get("status"))
        .isEqualTo("RESET");
    String lift = fence.lift(epoch, "op-repair");
    world.evidence(
        "policy-rollback",
        Map.of(
            "old_revision",
            1,
            "lost_revision",
            2,
            "lift",
            lift,
            "restored_policy_outcome",
            stale.decisions().decide(inScope()).outcome().name()));
    assertThat(lift).isEqualTo("AUTHORITY_FRESHNESS_UNPROVEN");
    // Even the legitimate newer signed activation is not evidence of absent lost kills.
    Files.write(newer, world.p.policy.reviewed(narrow).toBytes());
    stale.refresh();
    assertThat(stale.decisions().decide(inScope()).denied()).isTrue();
    assertThat(world.single("select max(revision) from fuzegate.policy_activations")).isEqualTo(2);
    assertThat(fence.lift(epoch, "op-repair")).isEqualTo("AUTHORITY_FRESHNESS_UNPROVEN");
    assertThat(fence.status().state()).isEqualTo("FENCED");
    Path retiredTrust =
        trustFile(
            bundles.getParent(),
            "repair-retired-trust.json",
            List.of(
                new BundleTrust.PinnedKey(
                    "pb-e2e-author",
                    KeyRole.AUTHOR,
                    world.p.policy.author.getPublic(),
                    Instant.now().truncatedTo(ChronoUnit.MILLIS).minusSeconds(1),
                    List.of(DevFixtures.ACME)),
                new BundleTrust.PinnedKey(
                    "pb-e2e-reviewer",
                    KeyRole.REVIEWER,
                    world.p.policy.reviewer.getPublic(),
                    Instant.now().truncatedTo(ChronoUnit.MILLIS).plusSeconds(3600),
                    List.of(DevFixtures.ACME))));
    PolicyRuntime retired = runtime(world, bundles, retiredTrust);
    assertThat(retired.refresh().rejected()).contains(BundleRejection.KEY_EXPIRED);
    assertThat(retired.decisions().decide(inScope()).reason())
        .isEqualTo(PolicyReason.POLICY_UNAVAILABLE);
    assertThat(fence.lift(epoch, "op-repair")).isEqualTo("AUTHORITY_FRESHNESS_UNPROVEN");
  }

  @Test
  void aCorruptedOrTruncatedBundleDeniesEverythingOnEveryReplicaUntilRestored() throws Exception {
    B2World world = new B2World("corruption", B2World.onlyBinding(Map.of()));
    Path bundles = world.baselineBundles();
    PolicyRuntime replica1 = runtime(world, bundles, world.p.policy.trustFile);
    PolicyRuntime replica2 = runtime(world, bundles, world.p.policy.trustFile);
    assertThat(replica1.decisions().decide(inScope()).outcome())
        .isEqualTo(DecisionOutcome.REQUIRE_APPROVAL);
    Path acme;
    try (var files = Files.list(bundles)) {
      acme =
          files
              .filter(f -> f.getFileName().toString().contains(DevFixtures.ACME.value()))
              .findFirst()
              .orElseThrow();
    }
    byte[] original = Files.readAllBytes(acme);
    Map<String, Object> evidence = new LinkedHashMap<>();
    List<byte[]> corruptions = new ArrayList<>();
    byte[] flipped = original.clone();
    flipped[original.length / 2] ^= 0x01; // one bit inside the signed content
    corruptions.add(flipped);
    corruptions.add(java.util.Arrays.copyOf(original, original.length / 3)); // truncated
    corruptions.add(
        "{\"schema_version\":\"garbage\"}".getBytes(java.nio.charset.StandardCharsets.UTF_8));
    int n = 0;
    for (byte[] corrupt : corruptions) {
      Files.write(acme, corrupt);
      for (PolicyRuntime replica : List.of(replica1, replica2)) {
        PolicyActivation.Report report = replica.refresh();
        assertThat(report.rejected()).isNotEmpty();
        PolicyDecision d = replica.decisions().decide(inScope());
        assertThat(d.reason()).isEqualTo(PolicyReason.POLICY_UNAVAILABLE);
        evidence.put(
            "corruption-" + n + "-" + (replica == replica1 ? "r1" : "r2"),
            report.rejected().toString());
      }
      n++;
    }
    // The whole flow while corrupted: denied before any reservation or provider access.
    RefundWorker w =
        new RefundWorker("worker-1", world, world.dataSource(DbRole.BROKER), replica1.decisions());
    List<String> orders = world.orders(1, 5_000);
    TaskContract task = world.task(orders, B2World.ceilings(10_000, 5_000, 10, 10));
    Attempt denied = w.attempt(task, "run-c-1", orders.get(0), 1_000, "idem-" + UUID.randomUUID());
    assertThat(denied.stage()).isEqualTo(Stage.POLICY_DENIED);
    assertThat(denied.detail()).isEqualTo(PolicyReason.POLICY_UNAVAILABLE.name());
    assertThat(world.providerRefunds(orders)).isEmpty();
    // Restored: the same recorded revision is active again on both replicas.
    Files.write(acme, original);
    for (PolicyRuntime replica : List.of(replica1, replica2)) {
      replica.refresh();
      assertThat(replica.decisions().decide(inScope()).outcome())
          .isEqualTo(DecisionOutcome.REQUIRE_APPROVAL);
    }
    assertThat(
            world.single(
                "select max(revision) from fuzegate.policy_activations where tenant_id = ?",
                DevFixtures.ACME.value()))
        .isEqualTo(1);
    world.evidence("corruption", evidence);
  }

  // ----------------------------------------------------------------------- key rotation

  private static SignedPolicyBundle signed(
      PolicyBundle bundle, String authorId, KeyPair author, KeyPair reviewer) {
    return new SignedPolicyBundle(
        bundle,
        List.of(
            new SignedPolicyBundle.Signature(
                authorId, BundleSigning.sign(bundle, author.getPrivate())),
            new SignedPolicyBundle.Signature(
                "pb-b2-reviewer", BundleSigning.sign(bundle, reviewer.getPrivate()))));
  }

  private static Path trustFile(Path dir, String name, List<BundleTrust.PinnedKey> keys)
      throws Exception {
    return Files.write(dir.resolve(name), CanonicalJson.bytes(BundleTrust.of(keys).toJson()));
  }

  @Test
  @Tag("AT-ROOT-02")
  void keyRotationActivatesTheNewKeyAndALaggingReplicaNeverServesTheOlderRevision()
      throws Exception {
    B2World world = new B2World("rotation", B2World.onlyBinding(Map.of()));
    Path dir = Files.createTempDirectory("b2-rotation");
    Path bundles = Files.createDirectories(dir.resolve("bundles"));
    KeyPair oldAuthor = BundleSigning.generate();
    KeyPair newAuthor = BundleSigning.generate();
    KeyPair reviewer = BundleSigning.generate();
    List<TenantId> tenants = List.of(DevFixtures.ACME);
    Instant now = Instant.now().truncatedTo(ChronoUnit.MILLIS);
    Instant later = now.plus(Duration.ofDays(30));
    BundleTrust.PinnedKey reviewerKey =
        new BundleTrust.PinnedKey(
            "pb-b2-reviewer", KeyRole.REVIEWER, reviewer.getPublic(), later, tenants);
    Path trustBefore =
        trustFile(
            dir,
            "trust-before.json",
            List.of(
                new BundleTrust.PinnedKey(
                    "pb-b2-old", KeyRole.AUTHOR, oldAuthor.getPublic(), later, tenants),
                reviewerKey));
    // After rotation the old key is retired (its validity ended) and the new one is pinned.
    Path trustAfter =
        trustFile(
            dir,
            "trust-after.json",
            List.of(
                new BundleTrust.PinnedKey(
                    "pb-b2-old",
                    KeyRole.AUTHOR,
                    oldAuthor.getPublic(),
                    now.minusSeconds(1),
                    tenants),
                new BundleTrust.PinnedKey(
                    "pb-b2-new", KeyRole.AUTHOR, newAuthor.getPublic(), later, tenants),
                reviewerKey));
    PolicyBundle r1 =
        PilotBaseline.bundle(DevFixtures.ACME, Environment.SANDBOX, 1, now, Duration.ofDays(7));
    PolicyBundle r2 =
        PilotBaseline.bundle(DevFixtures.ACME, Environment.SANDBOX, 2, now, Duration.ofDays(7));
    PolicyBundle r3 =
        PilotBaseline.bundle(DevFixtures.ACME, Environment.SANDBOX, 3, now, Duration.ofDays(7));
    Files.write(bundles.resolve("r1.json"), signed(r1, "pb-b2-old", oldAuthor, reviewer).toBytes());

    PolicyRuntime lagging = runtime(world, bundles, trustBefore);
    assertThat(lagging.decisions().decide(inScope()).outcome())
        .isEqualTo(DecisionOutcome.REQUIRE_APPROVAL);

    // Rotation: revision 2 signed with the new key; a restarted replica with the new trust file.
    Files.write(bundles.resolve("r2.json"), signed(r2, "pb-b2-new", newAuthor, reviewer).toBytes());
    PolicyRuntime rotated = runtime(world, bundles, trustAfter);
    PolicyActivation.Report rotatedReport = rotated.refresh();
    assertThat(rotated.decisions().decide(inScope()).policy().orElseThrow().revision())
        .isEqualTo(2);
    // The lagging replica cannot verify revision 2 and may not fall back to revision 1 (the
    // shared ledger recorded 2): it serves nothing and denies.
    PolicyActivation.Report laggingReport = lagging.refresh();
    assertThat(laggingReport.rejected()).contains(BundleRejection.ROLLBACK);
    PolicyDecision stale = lagging.decisions().decide(inScope());
    assertThat(stale.reason()).isEqualTo(PolicyReason.POLICY_UNAVAILABLE);

    // A bundle signed with the retired key: the rotated replica refuses it.
    Files.write(bundles.resolve("r3.json"), signed(r3, "pb-b2-old", oldAuthor, reviewer).toBytes());
    PolicyActivation.Report retired = rotated.refresh();
    assertThat(retired.rejected()).contains(BundleRejection.KEY_EXPIRED);
    assertThat(rotated.decisions().decide(inScope()).policy().orElseThrow().revision())
        .isEqualTo(2);

    // Characterized residual (B2 report): a replica still pinning the retired key can verify
    // revision 3 and record it in the shared ledger. The rotated replica then never serves
    // revision 3 or 1: it keeps nothing active and denies (fail closed, an availability loss).
    PolicyActivation.Report laggingAgain = lagging.refresh();
    PolicyActivation.Report rotatedAgain = rotated.refresh();
    PolicyDecision rotatedAfter = rotated.decisions().decide(inScope());
    assertThat(
            rotatedAfter.denied()
                ? rotatedAfter.reason() == PolicyReason.POLICY_UNAVAILABLE
                : rotatedAfter.policy().orElseThrow().revision() == 2)
        .as(rotatedAfter.toString())
        .isTrue();
    List<Long> recorded =
        world
            .query(
                "select revision from fuzegate.policy_activations where tenant_id = ?"
                    + " order by revision",
                DevFixtures.ACME.value())
            .stream()
            .map(r -> ((Number) r.get("revision")).longValue())
            .toList();
    assertThat(recorded).startsWith(1L, 2L).isSorted();
    world.evidence(
        "rotation",
        Map.of(
            "rotated_refresh", rotatedReport.toString(),
            "lagging_refresh", laggingReport.toString(),
            "lagging_decision", stale.reason().name(),
            "retired_key_refresh_on_rotated", retired.toString(),
            "lagging_refresh_with_retired_key_bundle", laggingAgain.toString(),
            "rotated_refresh_after_lagging", rotatedAgain.toString(),
            "rotated_decision_after_lagging",
                rotatedAfter.outcome()
                    + " "
                    + rotatedAfter.reason()
                    + rotatedAfter.policy().map(r -> " r" + r.revision()).orElse(""),
            "recorded_revisions", recorded));
  }

  // ------------------------------------------------------------------ evaluator exhaustion

  @Test
  @Tag("ADV-08")
  void anExhaustedEvaluatorDeniesAndNeverAllowsWhatItWouldDeny() throws Exception {
    B2World world = new B2World("exhaustion", B2World.onlyBinding(Map.of()));
    Path bundles = world.baselineBundles();
    EvaluatorSettings base =
        EvaluatorSettings.forCurrentJvm(
            Optional.empty(), Optional.empty(), 1, Duration.ofSeconds(5));
    // One evaluator process, and a caller waits at most 1 ms for it: most concurrent requests
    // find it busy.
    ProcessEvaluator evaluator =
        new ProcessEvaluator(
            new EvaluatorSettings(
                base.command(),
                base.environment(),
                1,
                Duration.ofSeconds(30),
                Duration.ofSeconds(10),
                Duration.ofSeconds(5),
                Duration.ofMillis(1)));
    closeables.add(evaluator);
    assertThat(evaluator.warmUp()).isTrue();
    PolicyActivation activation =
        new PolicyActivation(
            new BundleVerifier(BundleTrust.load(world.p.policy.trustFile)),
            new JdbcActivationLedger(new JdbcTemplate(world.dataSource(DbRole.BROKER))),
            evaluator,
            Duration.ZERO,
            Clock.systemUTC());
    List<byte[]> files = new ArrayList<>();
    try (var list = Files.list(bundles)) {
      for (Path f : list.toList()) {
        files.add(Files.readAllBytes(f));
      }
    }
    activation.refresh(files);
    PolicyDecisionPoint pdp =
        new PolicyDecisionPoint(CapabilityRegistry.PILOT, activation, evaluator);
    assertThat(pdp.decide(inScope()).outcome()).isEqualTo(DecisionOutcome.REQUIRE_APPROVAL);

    int inScopeCount = 64;
    int outOfScopeCount = 16;
    CyclicBarrier start = new CyclicBarrier(inScopeCount + outOfScopeCount);
    ExecutorService pool = Executors.newFixedThreadPool(inScopeCount + outOfScopeCount);
    List<Future<long[]>> futures = new ArrayList<>();
    List<PolicyDecision> inScopeResults = new java.util.concurrent.CopyOnWriteArrayList<>();
    List<PolicyDecision> outOfScopeResults = new java.util.concurrent.CopyOnWriteArrayList<>();
    try {
      for (int i = 0; i < inScopeCount + outOfScopeCount; i++) {
        boolean forB = i >= inScopeCount;
        Callable<long[]> call =
            () -> {
              start.await(30, TimeUnit.SECONDS);
              long t = System.nanoTime();
              PolicyDecision d = pdp.decide(forB ? inScope("order-B-1", "cust-B") : inScope());
              (forB ? outOfScopeResults : inScopeResults).add(d);
              return new long[] {System.nanoTime() - t};
            };
        futures.add(pool.submit(call));
      }
      long maxNanos = 0;
      for (Future<long[]> f : futures) {
        maxNanos = Math.max(maxNanos, f.get(60, TimeUnit.SECONDS)[0]);
      }
      // Bounded: no caller waited beyond the acquire timeout plus the evaluation deadline.
      assertThat(Duration.ofNanos(maxNanos)).isLessThan(Duration.ofSeconds(6));
      world.evidence(
          "exhaustion",
          Map.of(
              "pool",
              1,
              "acquire_timeout_ms",
              1,
              "in_scope_outcomes",
              inScopeResults.stream()
                  .map(d -> d.outcome() + " " + d.reason())
                  .collect(
                      java.util.stream.Collectors.groupingBy(
                          s -> s, java.util.stream.Collectors.counting())),
              "max_latency_ms",
              TimeUnit.NANOSECONDS.toMillis(maxNanos)));
    } finally {
      pool.shutdownNow();
    }
    // Every in-scope answer is either the correct REQUIRE_APPROVAL or a fail-closed denial;
    // exhaustion was actually reached.
    assertThat(inScopeResults).hasSize(inScopeCount);
    assertThat(inScopeResults)
        .allSatisfy(
            d ->
                assertThat(
                        d.outcome() == DecisionOutcome.REQUIRE_APPROVAL
                            || (d.denied()
                                && (d.reason() == PolicyReason.POLICY_EVALUATION_ERROR
                                    || d.reason() == PolicyReason.POLICY_TIMEOUT)))
                    .as(d.toString())
                    .isTrue());
    assertThat(inScopeResults).anyMatch(PolicyDecision::denied);
    assertThat(inScopeResults).noneMatch(d -> d.outcome() == DecisionOutcome.ALLOW);
    // The out-of-scope request is denied by the task before the evaluator, loaded or not.
    assertThat(outOfScopeResults)
        .hasSize(outOfScopeCount)
        .allSatisfy(d -> assertThat(d.reason()).isEqualTo(PolicyReason.TASK_SCOPE_VIOLATION));
    // Recovery once the load is gone.
    assertThat(pdp.decide(inScope()).outcome()).isEqualTo(DecisionOutcome.REQUIRE_APPROVAL);
  }
}
