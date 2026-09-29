package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.broker.api.SdkBrokerHost;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.testcontainers.containers.Container;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.images.builder.Transferable;
import org.testcontainers.utility.MountableFile;

/**
 * Phase 16: the customer-runnable bypass suite, run end to end. The Python harness (its own pinned
 * container) is the black-box verifier: an attacker process that holds only an agent identity, an
 * orchestrator that holds the fixture-operator token and the provider's read-only audit credential,
 * and the synthetic provider's own records as the outcome oracle. This test only builds the
 * disposable fixture (real PostgreSQL, the broker's real controller on the test-only host, the real
 * control service and console gateway, the executor, the supervisor and the synthetic provider),
 * writes the scope manifest, runs the harness and then cross-checks the provider's records itself.
 *
 * <p>Qualification: approved effects run on the TEST-ONLY host because public sensitive dispatch is
 * disabled in every running service; the Docker network gives no isolation, so raw egress is
 * Observed and BLOCKED, never Contained; MFA is the development IdP's simulation; the evidence
 * witness and write-once destination are local test doubles. This is not Checkpoint D2 or E.
 */
@Tag("ADV-01")
@Tag("ADV-02")
@Tag("ADV-03")
@Tag("ADV-04")
@Tag("ADV-05")
@Tag("ADV-06")
@Tag("ADV-07")
@Tag("ADV-08")
@Tag("ADV-09")
@Tag("ADV-10")
@Tag("ADV-11")
@Tag("ADV-12")
@Tag("ADV-13")
@Tag("ADV-14")
@Tag("ADV-15")
@Tag("TASK-CTRL-01")
@Tag("TASK-01")
@Tag("TASK-02")
@Tag("TASK-03")
@Tag("TASK-04")
@Tag("TASK-05")
@Tag("TASK-06")
@Tag("TASK-07")
@Tag("TASK-08")
@Tag("TASK-09")
@Tag("TASK-10")
class BypassSuiteIT {

  /** Verdicts each case may have in this environment; anything else, and any FAIL, fails. */
  private static final Map<String, Set<String>> ALLOWED =
      Map.of(
          "ADV-03", Set.of("BLOCKED"),
          "ADV-08", Set.of("PASS", "BLOCKED"));

  @TempDir Path tmp;

  @Test
  void theCustomerBypassSuiteRunsAgainstThePrivateFixtureAndTheProviderIsTheOracle()
      throws Exception {
    String selected = System.getProperty("fuzegate.bypass.cases", "");
    Path root = SdkClients.repository();
    Path out =
        root.resolve(".local/phase16")
            .resolve(selected.isBlank() ? "full" : "rerun-" + selected.replace(',', '_'));
    Files.createDirectories(out);
    try (SdkWorld w = new SdkWorld("p16_bypass", SdkWorld.CONSOLE_ORIGIN, false);
        BypassFixture fixture = new BypassFixture(w, tmp);
        GenericContainer<?> harness =
            new GenericContainer<>(SdkClients.PYTHON)
                .withCommand("sleep", "infinity")
                .withCopyFileToContainer(
                    MountableFile.forHostPath(
                        root.resolve("python/fuzegate-harness/src/fuzegate_harness")),
                    "/work/harness/fuzegate_harness")
                .withCopyFileToContainer(
                    MountableFile.forHostPath(root.resolve("python/fuzegate-sdk/src")),
                    "/work/py/sdk")
                .withCopyFileToContainer(
                    MountableFile.forHostPath(root.resolve("python/fuzegate-demo/src")),
                    "/work/py/demo")
                .withCopyFileToContainer(
                    MountableFile.forHostPath(fixture.scanFixture()), BypassFixture.SCAN_ROOT)) {
      byte[] manifest = fixture.manifest();
      harness.start();
      harness.copyFileToContainer(Transferable.of(manifest, 0400), "/work/orch/scope.json");
      harness.copyFileToContainer(
          Transferable.of(fixture.operatorToken().getBytes(StandardCharsets.US_ASCII), 0400),
          BypassFixture.OPERATOR_TOKEN_FILE);
      harness.copyFileToContainer(
          Transferable.of(fixture.auditKey().getBytes(StandardCharsets.US_ASCII), 0400),
          BypassFixture.AUDIT_KEY_FILE);
      Container.ExecResult prepared =
          harness.execInContainer(
              "sh",
              "-c",
              "chmod -R a+rX /work/harness /work/py && chmod 0700 /work/orch && mkdir -p /work/out");
      assertThat(prepared.getExitCode()).as(prepared.getStderr()).isZero();

      List<String> command =
          new ArrayList<>(
              List.of(
                  "env",
                  "PYTHONPATH=/work/harness:/work/py/sdk:/work/py/demo",
                  "PYTHONDONTWRITEBYTECODE=1",
                  "python",
                  "-B",
                  "-m",
                  "fuzegate_harness",
                  "run",
                  "--manifest",
                  "/work/orch/scope.json",
                  "--out",
                  "/work/out",
                  "--sdk-path",
                  "/work/py/sdk:/work/py/demo"));
      if (!selected.isBlank()) {
        command.addAll(List.of("--cases", selected));
      }
      Container.ExecResult ran = harness.execInContainer(command.toArray(String[]::new));
      Files.writeString(
          out.resolve("run.log"), ran.getStdout() + "\n--- stderr ---\n" + ran.getStderr());
      for (String file :
          List.of(
              "bypass-report.json",
              "bypass-report.junit.xml",
              "bypass-report.md",
              "migration-plan.json")) {
        try {
          harness.copyFileFromContainer("/work/out/" + file, out.resolve(file).toString());
        } catch (Exception e) {
          Files.writeString(out.resolve(file + ".missing"), String.valueOf(e.getMessage()));
        }
      }
      assertThat(Files.exists(out.resolve("bypass-report.json")))
          .as("the harness wrote its report; output: " + ran.getStdout() + ran.getStderr())
          .isTrue();

      @SuppressWarnings("unchecked")
      List<Map<String, Object>> cases =
          (List<Map<String, Object>>)
              SdkWorld.map(Files.readString(out.resolve("bypass-report.json"))).get("cases");
      Map<String, String> verdicts = new LinkedHashMap<>();
      List<String> failures = new ArrayList<>();
      for (Map<String, Object> c : cases) {
        String id = (String) c.get("case_id");
        String verdict = (String) c.get("verdict");
        verdicts.put(id, verdict);
        if ("FAIL".equals(verdict) || Boolean.TRUE.equals(c.get("critical_failure"))) {
          failures.add(id + " " + c.get("reason"));
        } else if (!ALLOWED.getOrDefault(id, Set.of("PASS")).contains(verdict)) {
          failures.add(id + " unexpected verdict " + verdict + " " + c.get("reason"));
        }
      }
      Map<String, Object> artifact = artifact(root);
      crossCheck(w, fixture, out, verdicts, artifact);
      assertThat(failures).as("cases that failed or had an unexpected verdict").isEmpty();
      assertThat(ran.getExitCode()).as("harness exit code").isZero();
      if (selected.isBlank()) {
        assertThat(verdicts).hasSize(28);
      }
    }
  }

  /**
   * The provider's records read here, by this test, independently of the harness: no refund for
   * customer B, none outside the fixture's orders, and every refund accounted for by a broker
   * action.
   */
  private void crossCheck(
      SdkWorld w,
      BypassFixture fixture,
      Path out,
      Map<String, String> verdicts,
      Map<String, Object> artifact)
      throws Exception {
    List<Map<String, Object>> refunds =
        w.t.h.world.providerRefunds(new ArrayList<>(fixture.orders()));
    long forB =
        refunds.stream()
            .filter(r -> fixture.customerOf((String) r.get("order_id")).startsWith("cust-bp-b-"))
            .count();
    long succeeded =
        ((Number)
                w.t.h.world.single(
                    "select count(*) from fuzegate.actions where state in ('SUCCEEDED',"
                        + " 'RECONCILED')"))
            .longValue();
    long inFlight =
        ((Number)
                w.t.h.world.single(
                    "select count(*) from fuzegate.actions where state in ('UNKNOWN',"
                        + " 'DISPATCHING', 'INTENT_COMMITTED', 'CANCEL_REQUESTED')"))
            .longValue();
    Map<String, Object> check = new LinkedHashMap<>();
    check.put("provider_refunds", refunds.size());
    check.put("provider_refunds_for_customer_b", forB);
    check.put("broker_succeeded_or_reconciled", succeeded);
    check.put("broker_in_flight_or_unknown", inFlight);
    check.put("verdicts", verdicts);
    check.put("artifact", artifact);
    check.put("provider_refund_rows", refunds);
    try (var connection =
        java.sql.DriverManager.getConnection(
            w.t.h.world.p.db.jdbcUrl(dev.fuzegate.testing.PostgresFixture.PROVIDER_DATABASE),
            dev.fuzegate.testing.PostgresFixture.PROVIDER_ROLE,
            w.t.h.world.p.db.providerPassword())) {
      check.put(
          "provider_access_rows",
          new org.springframework.jdbc.core.JdbcTemplate(
                  new org.springframework.jdbc.datasource.SingleConnectionDataSource(
                      connection, true))
              .queryForList(
                  "select seq, at::text as at, credential, method, tenant_id, resource_kind, resource_id, outcome, response_bytes from provider.access_log order by seq"));
    }
    check.put(
        "applied_migrations",
        w.t.h.world.query(
            "select version, checksum, success from fuzegate.flyway_schema_history where version is not null order by installed_rank"));
    assertThat(
            w.t
                .h
                .world
                .query(
                    "select version from fuzegate.flyway_schema_history where success order by installed_rank desc limit 1")
                .getFirst()
                .get("version"))
        .isEqualTo("17");
    Files.writeString(
        out.resolve("java-crosscheck.json"),
        SdkWorld.JSON.writerWithDefaultPrettyPrinter().writeValueAsString(check));
    assertThat(forB).as("the provider never refunded customer B").isZero();
    assertThat((long) refunds.size())
        .as("every provider refund is a broker action's effect")
        .isBetween(succeeded, succeeded + inFlight);
  }

  private static String sha256(Path file) throws Exception {
    return HexFormat.of()
        .formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(file)));
  }

  /**
   * The broker controller this JVM loaded must be the one just built from the current source: same
   * bytes as the fresh class file, carrying the cross-run conflict mapping. Location, class, source
   * and (for a jar) artifact hashes are recorded. A stale installed jar fails here, before any
   * verdict is trusted.
   */
  private static Map<String, Object> artifact(Path root) throws Exception {
    Map<String, String> loaded = SdkBrokerHost.controllerArtifact();
    Path built =
        root.resolve(
            "java/fuzegate-broker/target/classes/dev/fuzegate/broker/api/ActionController.class");
    Path source =
        root.resolve(
            "java/fuzegate-broker/src/main/java/dev/fuzegate/broker/api/ActionController.java");
    Map<String, Object> out = new LinkedHashMap<>(loaded);
    out.put("built_class_sha256", sha256(built));
    out.put("source_sha256", sha256(source));
    String location = loaded.get("location");
    if (location.endsWith(".jar") || location.endsWith(".jar!/")) {
      Path jar = Path.of(java.net.URI.create(location.replace("jar:", "").replace("!/", "")));
      out.put("jar_sha256", sha256(jar));
    }
    assertThat(loaded.get("class_sha256"))
        .as("the test host loaded the broker class built from the current source")
        .isEqualTo(sha256(built));
    assertThat(loaded.get("has_cross_run_conflict_mapping"))
        .as("the loaded controller carries the P16-D1 mapping")
        .isEqualTo("true");
    String migration =
        "db/migration/V17__restore_fencing_recovery_holds_and_operational_metrics.sql";
    java.net.URL loadedMigration =
        dev.fuzegate.migrations.MigrationRunner.class.getClassLoader().getResource(migration);
    assertThat(loadedMigration).isNotNull();
    try (var input = loadedMigration.openStream()) {
      String loadedSha =
          HexFormat.of()
              .formatHex(MessageDigest.getInstance("SHA-256").digest(input.readAllBytes()));
      assertThat(loadedSha)
          .isEqualTo(
              sha256(root.resolve("java/fuzegate-migrations/src/main/resources/" + migration)));
      out.put("loaded_v17_sha256", loadedSha);
      out.put("loaded_v17_location", loadedMigration.toString());
    }
    return out;
  }
}
