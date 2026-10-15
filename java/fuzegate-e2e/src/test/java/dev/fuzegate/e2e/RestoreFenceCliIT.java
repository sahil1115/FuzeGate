package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.broker.action.RecoveryHoldReconciler;
import dev.fuzegate.broker.action.RefundTransaction;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.evidence.CheckpointSigner;
import dev.fuzegate.evidence.EvidenceExporter;
import dev.fuzegate.evidence.EvidenceWitness;
import dev.fuzegate.evidence.LocalPayloadKeyProvider;
import dev.fuzegate.evidence.LocalWriteOnceSink;
import dev.fuzegate.evidence.TrustRootFile;
import dev.fuzegate.platform.metrics.SafeMetrics;
import dev.fuzegate.testing.DbRole;
import dev.fuzegate.testing.evidence.EvidenceArchive;
import dev.fuzegate.verifier.Crypto;
import dev.fuzegate.verifier.EvidenceVerifier;
import dev.fuzegate.verifier.TrustRoot;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInfo;
import org.junit.jupiter.api.extension.AfterTestExecutionCallback;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.json.JsonMapper;

/** Actual operator CLI subprocesses; real PostgreSQL restore and independent provider records. */
@Tag("AT-REC-01")
@Tag("AT-REC-02")
@Tag("AT-REC-03")
@Tag("TINV-07")
@Tag("TINV-09")
class RestoreFenceCliIT {
  @TempDir Path tmp;
  private TransactionHarness t;
  private final List<Map<String, Object>> commands = new ArrayList<>();

  /** This attempt's retained evidence: a fresh directory per run, case and attempt. */
  private EvidenceArchive archive;

  private boolean retained;
  private String method;
  private String failure;

  /** Runs before {@code @AfterEach}, so the archive can be sealed with the actual outcome. */
  @RegisterExtension
  final AfterTestExecutionCallback outcome =
      context -> failure = context.getExecutionException().map(Throwable::toString).orElse(null);

  @BeforeEach
  void name(TestInfo info) {
    method = info.getTestMethod().orElseThrow().getName();
  }

  @AfterEach
  void close() throws Exception {
    if (t != null) {
      try {
        t.h.world.evidence("cli-commands", Map.of("commands", commands));
        EvidenceArchive a = archive();
        a.write(
            "cli-commands.json",
            JsonMapper.builder()
                .build()
                .writerWithDefaultPrettyPrinter()
                .writeValueAsBytes(Map.of("commands", commands)));
        a.write("loaded-classes.json", loadedClasses());
        if (failure == null && retained) {
          a.complete();
        } else {
          a.partial(
              failure != null
                  ? "test failed: " + failure.substring(0, Math.min(failure.length(), 500))
                  : "test ended before its evidence was retained");
        }
      } finally {
        t.close();
      }
    }
  }

  /** Hashes and locations of the classes this test JVM actually loaded for the evidence path. */
  private static byte[] loadedClasses() throws java.io.IOException {
    Map<String, Object> loaded = new LinkedHashMap<>();
    for (Class<?> c : List.of(EvidenceArchive.class, RestoreFenceCliIT.class)) {
      String resource = "/" + c.getName().replace('.', '/') + ".class";
      try (var stream = c.getResourceAsStream(resource)) {
        loaded.put(
            c.getName(),
            Map.of(
                "sha256",
                Crypto.sha256Hex(stream.readAllBytes()),
                "location",
                c.getProtectionDomain().getCodeSource().getLocation().toString()));
      }
    }
    return JsonMapper.builder().build().writerWithDefaultPrettyPrinter().writeValueAsBytes(loaded);
  }

  private EvidenceArchive archive() throws java.io.IOException {
    if (archive == null) {
      archive =
          EvidenceArchive.openFromSystemProperties(
              SdkClients.repository().resolve("java/fuzegate-e2e/target/b2-evidence/cli"),
              "RestoreFenceCliIT." + method);
    }
    return archive;
  }

  private record Answer(int exit, String output) {}

  private Answer cli(DbRole credential, String... args) throws Exception {
    Path password = tmp.resolve("credential-" + credential.name());
    if (!Files.exists(password)) {
      Files.createFile(
          password,
          PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
      Files.writeString(password, t.h.world.p.db.password(credential));
    }
    assertThat(Files.getPosixFilePermissions(password))
        .isEqualTo(PosixFilePermissions.fromString("rw-------"));
    List<String> command =
        new ArrayList<>(
            List.of(
                Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-cp",
                SdkClients.repository()
                    .resolve("java/fuzegate-supervisor/target/fuzegate-supervisor-exec.jar")
                    .toString(),
                "-Dloader.main=dev.fuzegate.supervisor.recovery.RestoreFenceCli",
                "org.springframework.boot.loader.launch.PropertiesLauncher"));
    command.addAll(List.of(args));
    Path output = tmp.resolve("cli-" + commands.size() + ".txt");
    ProcessBuilder builder =
        new ProcessBuilder(command).redirectErrorStream(true).redirectOutput(output.toFile());
    builder.environment().clear();
    builder
        .environment()
        .put("FUZEGATE_RECOVERY_JDBC_URL", t.h.world.p.db.jdbcUrl(t.h.world.database));
    builder.environment().put("FUZEGATE_RECOVERY_OPERATOR", "op-post17-cli");
    builder.environment().put("FUZEGATE_RECOVERY_PASSWORD_FILE", password.toString());
    Process process = builder.start();
    boolean finished = process.waitFor(45, TimeUnit.SECONDS);
    if (!finished) process.destroyForcibly();
    assertThat(finished).as("operator CLI subprocess deadline").isTrue();
    String text = Files.readString(output);
    // Boolean assertion avoids printing the synthetic credential in an assertion diagnostic.
    assertThat(text.contains(t.h.world.p.db.password(credential)))
        .as("CLI output must not contain credentials")
        .isFalse();
    commands.add(
        Map.of(
            "arguments",
            List.of(args),
            "credential_role",
            credential.roleName(),
            "exit",
            process.exitValue(),
            "output",
            text));
    return new Answer(process.exitValue(), text);
  }

  private Answer cli(String... args) throws Exception {
    return cli(DbRole.SUPERVISOR, args);
  }

  private final class Evidence {
    final Path trustFile = tmp.resolve("trust.json");
    final Path stateFile = tmp.resolve("witness-state.json");
    final String pin;
    final TrustRoot trust;
    final EvidenceWitness witness;
    final LocalWriteOnceSink sink;
    final EvidenceExporter exporter;

    Evidence() throws Exception {
      CheckpointSigner signer = CheckpointSigner.generate("cli-checkpoint-k1");
      CheckpointSigner witnessKey = CheckpointSigner.generate("cli-witness-k1");
      Instant now = Instant.now();
      byte[] bytes =
          TrustRootFile.bytes(
              B2World.TENANT,
              List.of(
                  new TrustRootFile.Entry(
                      signer,
                      "CHECKPOINT_SIGNER",
                      Optional.empty(),
                      now.minusSeconds(60),
                      now.plusSeconds(3600)),
                  new TrustRootFile.Entry(
                      witnessKey,
                      "WITNESS",
                      Optional.of("cli-witness"),
                      now.minusSeconds(60),
                      now.plusSeconds(3600))));
      Files.write(trustFile, bytes);
      pin = Crypto.sha256Hex(bytes);
      trust = TrustRoot.load(bytes, pin);
      witness =
          new EvidenceWitness(
              "cli-witness",
              witnessKey,
              Map.of(B2World.TENANT, trust),
              tmp.resolve("private-witness"),
              Clock.systemUTC());
      sink =
          new LocalWriteOnceSink(
              tmp.resolve("public-export"), Duration.ofDays(30), Clock.systemUTC());
      exporter =
          new EvidenceExporter(
              () -> t.h.world.connect(DbRole.EVIDENCE),
              signer,
              sink,
              new LocalPayloadKeyProvider(tmp.resolve("private-payload-keys")),
              Optional.of(witness),
              Clock.systemUTC(),
              50);
    }

    void export() throws Exception {
      assertThat(exporter.exportTenant(B2World.TENANT).ok()).isTrue();
      Files.write(stateFile, witness.state(B2World.TENANT));
    }

    long declare() throws Exception {
      Answer answer =
          cli("declare", stateFile.toString(), trustFile.toString(), pin, "POST17_RESTORE", "1");
      assertThat(answer.exit()).isZero();
      return Long.parseLong(answer.output().strip());
    }

    void continueAndReset(long epoch) throws Exception {
      assertThat(
              cli(
                      "continue",
                      Long.toString(epoch),
                      sink.root().toString(),
                      stateFile.toString(),
                      trustFile.toString(),
                      pin)
                  .output())
          .contains("CONTINUED");
      assertThat(SdkWorld.map(cli("reset", Long.toString(epoch)).output()).get("status"))
          .isEqualTo("RESET");
    }

    /**
     * Retains the public trust root, witness state and write-once export into this attempt's own
     * archive directory. Files are created new; an existing file is never replaced.
     */
    void retain(String label) throws Exception {
      EvidenceArchive a = archive();
      a.copyFile(label + "/trust.json", trustFile);
      a.copyFile(label + "/witness-state.json", stateFile);
      a.copyTree(label + "/export", sink.root());
      retained = true;
    }
  }

  private Map<String, Object> state() throws SQLException {
    Map<String, Object> s = new LinkedHashMap<>();
    s.put("fence", t.h.world.query("select * from fuzegate.recovery_fence"));
    s.put("holds", t.h.world.query("select * from fuzegate.recovery_holds"));
    s.put(
        "tasks",
        t.h.world.query(
            "select task_id, lifecycle_state, lifecycle_generation from fuzegate.tasks order by task_id"));
    s.put(
        "budgets",
        t.h.world.query(
            "select dimension, dim_key, reserved_amount, consumed_amount from fuzegate.budget_accounts order by dimension, dim_key"));
    return s;
  }

  private long charged(TaskContract task) throws SQLException {
    return t.h.world.single(
        "select reserved_amount + consumed_amount from fuzegate.budget_accounts where dimension = 'TASK' and dim_key = ? and unit = 'MONEY_MINOR_UNITS'",
        task.taskId().value());
  }

  private String lifecycle(TaskContract task) throws SQLException {
    return (String)
        t.h
            .world
            .query(
                "select lifecycle_state from fuzegate.tasks where task_id = ?",
                task.taskId().value())
            .getFirst()
            .get("lifecycle_state");
  }

  private ActionId approved(TaskContract task, String order, long amount, String key)
      throws SQLException {
    var proposal = TransactionHarness.proposal(order, amount, key);
    ActionId action =
        t.transaction.propose(TransactionHarness.run(), proposal).action().orElseThrow();
    assertThat(
            t.h
                .world
                .query("select task_id from fuzegate.actions where action_id = ?", action.value())
                .getFirst()
                .get("task_id"))
        .isEqualTo(task.taskId().value());
    assertThat(t.approve(action).statusCode()).isEqualTo(200);
    return action;
  }

  @Test
  void invalidArgumentsAndUntrustedWitnessBindingChangeNoRecoveryState() throws Exception {
    t = new TransactionHarness("post17_cli_invalid");
    String order = t.orders(1, 10_000).getFirst();
    TaskContract task = t.task(List.of(order));
    Evidence evidence = new Evidence();
    evidence.export();
    Map<String, Object> before = state();
    assertThat(cli().exit()).isEqualTo(2);
    assertThat(cli("declare").exit()).isNotZero();
    assertThat(
            cli(
                    "declare",
                    evidence.stateFile.toString(),
                    evidence.trustFile.toString(),
                    "0".repeat(64),
                    "INVALID_PIN",
                    "1")
                .exit())
        .isNotZero();
    Path forged = tmp.resolve("forged-witness.json");
    Files.writeString(
        forged, Files.readString(evidence.stateFile).replace("cli-witness-k1", "rogue-witness-k1"));
    assertThat(Files.readString(forged)).isNotEqualTo(Files.readString(evidence.stateFile));
    assertThat(
            cli(
                    "declare",
                    forged.toString(),
                    evidence.trustFile.toString(),
                    evidence.pin,
                    "INVALID_WITNESS",
                    "1")
                .exit())
        .isNotZero();
    assertThat(state()).isEqualTo(before);
    assertThat(lifecycle(task)).isEqualTo("ACTIVE");
    assertThat(t.providerRefunds(order)).isEmpty();
    t.h.world.evidence(
        "cli-invalid",
        Map.of("before", before, "after", state(), "provider_refunds", t.providerRefunds(order)));
    evidence.retain("invalid");
  }

  @Test
  void theOperatorCliRecoversARealRestoreWithoutEffectsOrBudgetResetAndLeavesTasksPaused()
      throws Exception {
    t = new TransactionHarness("post17_cli_recover");
    List<String> orders = t.orders(2, 10_000);
    TaskContract task = t.task(orders);
    ActionId action = approved(task, orders.getFirst(), 2_500, "idem-post17-cli-effect");
    Evidence evidence = new Evidence();
    evidence.export();
    t.h.world.p.db.backup(t.h.world.database, "post17_cli_recover");
    assertThat(t.transaction.advance(action)).isEqualTo(RefundTransaction.Step.DISPATCH_REQUESTED);
    assertThat(t.providerRefunds(orders.getFirst())).hasSize(1);
    evidence.export();
    int dispatches = t.executor.dispatches.get();
    t.h.world.p.db.restore(t.h.world.database, "post17_cli_recover");
    assertThat(
            cli("check", evidence.stateFile.toString(), evidence.trustFile.toString(), evidence.pin)
                .output())
        .contains("BEHIND");
    long epoch = evidence.declare();
    assertThat(cli("status").output()).contains("FENCED", "BEHIND");
    assertThat(t.state(action)).isEqualTo("AWAITING_APPROVAL");
    evidence.continueAndReset(epoch);
    assertThat(lifecycle(task)).isEqualTo("PAUSED");
    RecoveryHoldReconciler.Pass pass =
        new RecoveryHoldReconciler(
                t.h.world.dataSource(DbRole.BROKER), t.executor, t.store, new SafeMetrics())
            .sweep(10);
    assertThat(pass.confirmed()).isEqualTo(1);
    assertThat(pass.open()).isZero();
    assertThat(charged(task)).isEqualTo(2_500);
    assertThat(cli("lift", Long.toString(epoch)).output()).contains("AUTHORITY_FRESHNESS_UNPROVEN");
    assertThat(cli("status").output()).contains("state=FENCED", "openHolds=0");
    assertThat(lifecycle(task)).isEqualTo("PAUSED");
    assertThat(t.executor.dispatches.get()).isEqualTo(dispatches);
    assertThat(t.providerRefunds(orders.getFirst())).hasSize(1);
    assertThat(t.providerRefunds(orders.get(1))).isEmpty();
    assertThat(charged(task)).isEqualTo(2_500);
    evidence.export();
    var verified =
        EvidenceVerifier.verify(
            new EvidenceVerifier.Inputs(
                evidence.sink.root(),
                evidence.trust,
                Optional.of(Files.readAllBytes(evidence.stateFile)),
                Optional.empty(),
                Optional.empty(),
                Instant.now()));
    assertThat(verified.verdict()).isEqualTo(EvidenceVerifier.Verdict.VERIFIED_TO_WITNESSED_HEAD);
    t.h.world.evidence(
        "cli-recovery",
        Map.of(
            "state",
            state(),
            "provider_refunds",
            t.providerRefunds(orders.getFirst()),
            "charged",
            charged(task),
            "dispatches",
            dispatches,
            "verification",
            verified.verdict().name()));
    evidence.retain("recovery");
  }

  @Test
  void prematureLiftAndApplicationRoleBypassesAreRefused() throws Exception {
    t = new TransactionHarness("post17_cli_lift");
    t.aliceActivates();
    String order = t.orders(1, 10_000).getFirst();
    TaskContract task = t.task(List.of(order));
    ActionId action = approved(task, order, 1_000, "idem-post17-cli-held");
    Evidence evidence = new Evidence();
    evidence.export();
    t.h.world.p.db.backup(t.h.world.database, "post17_cli_lift");
    assertThat(t.transaction.advance(action)).isEqualTo(RefundTransaction.Step.DISPATCH_REQUESTED);
    evidence.export();
    t.h.world.p.db.restore(t.h.world.database, "post17_cli_lift");
    long epoch = evidence.declare();
    Map<String, Object> before = state();
    assertThat(cli("lift", Long.toString(epoch)).output()).contains("JOURNAL_NOT_CONTINUED");
    assertThat(state()).isEqualTo(before);
    assertThat(cli(DbRole.BROKER, "lift", Long.toString(epoch)).exit()).isNotZero();
    for (DbRole role : List.of(DbRole.BROKER, DbRole.EXECUTOR, DbRole.CONTROL)) {
      try (var connection = t.h.world.connect(role);
          var statement = connection.createStatement()) {
        assertThatThrownBy(
                () ->
                    statement.execute(
                        "select fuzegate.lift_recovery_fence(" + epoch + ", 'forged-operator')"))
            .isInstanceOf(SQLException.class)
            .extracting(e -> ((SQLException) e).getSQLState())
            .isEqualTo("42501");
        assertThatThrownBy(
                () -> statement.execute("update fuzegate.recovery_fence set state = 'OPEN'"))
            .isInstanceOf(SQLException.class)
            .extracting(e -> ((SQLException) e).getSQLState())
            .isEqualTo("42501");
      }
    }
    assertThat(state()).isEqualTo(before);
    assertThat(
            cli(
                    "continue",
                    Long.toString(epoch),
                    evidence.sink.root().toString(),
                    evidence.stateFile.toString(),
                    evidence.trustFile.toString(),
                    evidence.pin)
                .output())
        .contains("CONTINUED");
    assertThat(cli("lift", Long.toString(epoch)).output()).contains("AUTHORITY_NOT_RESET");
    assertThat(SdkWorld.map(cli("reset", Long.toString(epoch)).output()).get("status"))
        .isEqualTo("RESET");
    assertThat(cli("lift", Long.toString(epoch)).output()).contains("HOLDS_OPEN");
    assertThat(lifecycle(task)).isEqualTo("PAUSED");
    assertThatThrownBy(() -> t.resume(task)).isInstanceOf(RuntimeException.class);
    assertThat(cli("status").output()).contains("FENCED", "openHolds=1");
    assertThat(t.providerRefunds(order)).hasSize(1);
    assertThat(state().get("budgets")).isEqualTo(before.get("budgets"));
    t.h.world.evidence(
        "cli-refused-lift", Map.of("state", state(), "provider_refunds", t.providerRefunds(order)));
    evidence.retain("refused-lift");
  }
}
