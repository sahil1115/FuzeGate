package dev.fuzegate.policy;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.policy.bundle.BundlePolicy;
import dev.fuzegate.policy.bundle.PilotBaseline;
import dev.fuzegate.policy.bundle.PolicyEffect;
import dev.fuzegate.policy.cedar.CedarQuery;
import dev.fuzegate.policy.cedar.CedarQuery.TaskFacts;
import dev.fuzegate.policy.evaluator.EvaluationResult;
import dev.fuzegate.policy.evaluator.EvaluatorMain;
import dev.fuzegate.policy.evaluator.EvaluatorSettings;
import dev.fuzegate.policy.evaluator.LoadedPolicies;
import dev.fuzegate.policy.evaluator.ProcessEvaluator;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The out-of-process evaluator with real child JVMs (ADR-0004 decision 5): parity with the engine,
 * hard-timeout termination, crash/garbage/desync handling, a bounded pool, an empty environment and
 * the pinned native-library digest.
 */
class ProcessEvaluatorTest {

  private static final LoadedPolicies BASELINE =
      new LoadedPolicies(PolicyTestKit.baseline(1).digest(), PilotBaseline.POLICIES);

  private static CedarQuery refund(long amount) {
    return CedarEngineTest.refund(amount);
  }

  private static EvaluatorSettings fake(String mode, Duration evaluationTimeout, int pool) {
    List<String> command = new ArrayList<>();
    command.add(Path.of(System.getProperty("java.home"), "bin", "java").toString());
    command.addAll(List.of("-Xmx64m", "-cp", System.getProperty("java.class.path")));
    command.add(FakeEvaluatorMain.class.getName());
    command.add(mode);
    return new EvaluatorSettings(
        command,
        Map.of("FUZEGATE_TEST_MARKER", "1"),
        pool,
        Duration.ofSeconds(30),
        Duration.ofSeconds(10),
        evaluationTimeout,
        Duration.ofMillis(300));
  }

  @Test
  void theRealEvaluatorProcessMatchesTheEngine() {
    try (ProcessEvaluator evaluator =
        new ProcessEvaluator(
            EvaluatorSettings.forCurrentJvm(
                Optional.empty(), Optional.empty(), 2, Duration.ofSeconds(5)))) {
      assertThat(evaluator.warmUp()).isTrue();
      assertThat(evaluator.prepare(BASELINE)).isEmpty();
      assertThat(evaluator.evaluate(BASELINE, refund(1_000)))
          .isInstanceOf(EvaluationResult.Allowed.class);
      EvaluationResult overCeiling = evaluator.evaluate(BASELINE, refund(10_001));
      assertThat(overCeiling).isInstanceOf(EvaluationResult.Denied.class);
      assertThat(((EvaluationResult.Denied) overCeiling).policies())
          .containsExactly("pilot-forbid-refund-over-ceiling");

      CedarEngineTest.QueryBuilder outOfTask =
          CedarEngineTest.query(
              Operation.REFUND_CREATE, ResourceKind.ORDER, "order-B-1", Optional.of(1_000L));
      outOfTask.facts = new TaskFacts(true, true, true, true, true, false);
      assertThat(evaluator.evaluate(BASELINE, outOfTask.build()))
          .isInstanceOf(EvaluationResult.Denied.class);

      // Invalid policies are refused at prepare time, through the process boundary too.
      LoadedPolicies invalid =
          new LoadedPolicies(
              PolicyTestKit.baseline(2).digest(),
              List.of(
                  new BundlePolicy(
                      "x", PolicyEffect.FORBID, "permit (principal, action, resource);")));
      assertThat(evaluator.prepare(invalid)).contains(EvaluationResult.Failure.INVALID_POLICIES);
      // An erroring forbid is a failure, not an allow, across the process boundary.
      LoadedPolicies broken =
          new LoadedPolicies(
              PolicyTestKit.baseline(3).digest(),
              List.of(
                  new BundlePolicy(
                      "all", PolicyEffect.PERMIT, "permit (principal, action, resource);"),
                  new BundlePolicy(
                      "boom",
                      PolicyEffect.FORBID,
                      "forbid (principal, action, resource) when { context has amount_minor &&"
                          + " context.amount_minor * 9223372036854775807 > 0 };")));
      assertThat(evaluator.evaluate(broken, refund(5)))
          .isEqualTo(new EvaluationResult.Failed(EvaluationResult.Failure.EVALUATION_ERROR));
      assertThat(evaluator.terminations()).isZero();
    }
  }

  /** ADR-0004 measurement: IPC round trip versus in-process evaluation, same policies and query. */
  @Test
  void evaluationLatencyIsMeasuredAndStaysWellInsideTheDeadline() throws Exception {
    int n = 400;
    long[] process = new long[n];
    try (ProcessEvaluator evaluator =
        new ProcessEvaluator(
            EvaluatorSettings.forCurrentJvm(
                Optional.empty(), Optional.empty(), 1, Duration.ofSeconds(5)))) {
      assertThat(evaluator.prepare(BASELINE)).isEmpty();
      for (int i = 0; i < 50; i++) {
        evaluator.evaluate(BASELINE, refund(1_000));
      }
      for (int i = 0; i < n; i++) {
        long start = System.nanoTime();
        assertThat(evaluator.evaluate(BASELINE, refund(1_000 + i)))
            .isInstanceOf(EvaluationResult.Allowed.class);
        process[i] = System.nanoTime() - start;
      }
    }
    dev.fuzegate.policy.cedar.CedarEngine engine = new dev.fuzegate.policy.cedar.CedarEngine();
    dev.fuzegate.policy.cedar.CedarEngine.Compiled compiled =
        engine.compile(PilotBaseline.POLICIES);
    long[] inProcess = new long[n];
    for (int i = 0; i < 50; i++) {
      engine.evaluate(compiled, refund(1_000));
    }
    for (int i = 0; i < n; i++) {
      long start = System.nanoTime();
      engine.evaluate(compiled, refund(1_000 + i));
      inProcess[i] = System.nanoTime() - start;
    }
    java.util.Arrays.sort(process);
    java.util.Arrays.sort(inProcess);
    System.out.printf(
        java.util.Locale.ROOT,
        "ADR-0004 measurement (%d evaluations): out-of-process p50=%.2f ms p99=%.2f ms max=%.2f"
            + " ms; in-process p50=%.2f ms p99=%.2f ms%n",
        n,
        process[n / 2] / 1e6,
        process[n * 99 / 100] / 1e6,
        process[n - 1] / 1e6,
        inProcess[n / 2] / 1e6,
        inProcess[n * 99 / 100] / 1e6);
    assertThat(process[n * 99 / 100]).isLessThan(Duration.ofMillis(250).toNanos());
  }

  @Test
  @Tag("AT-FC-02")
  void aHungEvaluatorIsTerminatedAtTheHardDeadlineAndTheRequestDenied() {
    try (ProcessEvaluator evaluator =
        new ProcessEvaluator(fake("hang", Duration.ofMillis(400), 1))) {
      long start = System.nanoTime();
      EvaluationResult result = evaluator.evaluate(BASELINE, refund(1_000));
      Duration took = Duration.ofNanos(System.nanoTime() - start);
      assertThat(result).isEqualTo(new EvaluationResult.Failed(EvaluationResult.Failure.TIMEOUT));
      assertThat(took).isLessThan(Duration.ofSeconds(20));
      assertThat(evaluator.terminations()).isEqualTo(1);
      // The pool recovers: the next request gets a fresh process (which hangs again, and is
      // killed).
      assertThat(evaluator.evaluate(BASELINE, refund(1_000)))
          .isEqualTo(new EvaluationResult.Failed(EvaluationResult.Failure.TIMEOUT));
      assertThat(evaluator.terminations()).isEqualTo(2);
    }
  }

  @Test
  @Tag("AT-FC-02")
  void crashesGarbageDesyncOversizeAndWrongSchemaAllDeny() {
    for (String mode : List.of("crash", "garbage", "wrong-seq", "oversized", "wrong-schema")) {
      try (ProcessEvaluator evaluator =
          new ProcessEvaluator(fake(mode, Duration.ofSeconds(5), 1))) {
        EvaluationResult result = evaluator.evaluate(BASELINE, refund(1_000));
        assertThat(result)
            .as(mode)
            .isEqualTo(new EvaluationResult.Failed(EvaluationResult.Failure.UNAVAILABLE));
      }
    }
  }

  @Test
  void theEvaluatorGetsOnlyTheEnvironmentItIsGiven() {
    try (ProcessEvaluator evaluator =
        new ProcessEvaluator(fake("env-check", Duration.ofSeconds(5), 1))) {
      // The fake exits before READY unless its environment is exactly {FUZEGATE_TEST_MARKER}.
      assertThat(evaluator.evaluate(BASELINE, refund(1_000)))
          .isInstanceOf(EvaluationResult.Allowed.class);
    }
  }

  @Test
  void aBusyPoolDeniesInsteadOfQueueingWithoutBound() throws Exception {
    try (ProcessEvaluator evaluator =
        new ProcessEvaluator(fake("hang", Duration.ofSeconds(8), 1))) {
      CompletableFuture<EvaluationResult> occupying =
          CompletableFuture.supplyAsync(() -> evaluator.evaluate(BASELINE, refund(1_000)));
      Thread.sleep(3_000);
      long start = System.nanoTime();
      EvaluationResult second = evaluator.evaluate(BASELINE, refund(1_000));
      assertThat(second)
          .isEqualTo(new EvaluationResult.Failed(EvaluationResult.Failure.UNAVAILABLE));
      assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(3));
      assertThat(occupying.get())
          .isEqualTo(new EvaluationResult.Failed(EvaluationResult.Failure.TIMEOUT));
    }
  }

  @Test
  void aNativeLibraryWhoseDigestDoesNotMatchIsNeverLoaded(@TempDir Path dir) throws Exception {
    Path fakeLibrary = Files.writeString(dir.resolve("libcedar_java_ffi.so"), "not the library");
    try (ProcessEvaluator evaluator =
        new ProcessEvaluator(
            EvaluatorSettings.forCurrentJvm(
                Optional.of(fakeLibrary), Optional.of("0".repeat(64)), 1, Duration.ofSeconds(5)))) {
      assertThat(evaluator.warmUp()).isFalse();
      assertThat(evaluator.evaluate(BASELINE, refund(1_000)))
          .isEqualTo(new EvaluationResult.Failed(EvaluationResult.Failure.UNAVAILABLE));
    }
    Map<String, String> missingDigest =
        Map.of(EvaluatorMain.ENV_NATIVE_LIBRARY, fakeLibrary.toString());
    assertThat(EvaluatorMain.nativeLibraryTrusted(missingDigest)).isFalse();
  }
}
