package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.devtools.DevFixtures;
import java.io.IOException;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Checkpoint B2: the component tests, barriers and fault hooks that drive refunds are test-only and
 * expose no public sensitive execution. The running broker still refuses refund proposals, every
 * running service reports execution as OUT_OF_SERVICE, and none of the B2 test machinery exists in
 * any production source tree or compiled service class directory.
 */
@Tag("AT-MED-03")
@Tag("AT-FC-03")
@Tag("INV-01")
class NoPublicSensitiveExecutionIT {

  private final Pipeline p = Pipeline.shared();

  /** Test-only names that must never appear in production code. */
  private static final List<String> TEST_ONLY =
      List.of(
          "FaultingDataSource",
          "RefundWorker",
          "B2World",
          "ProviderProxy",
          "CrashChild",
          "pg_terminate_backend",
          "fuzegate.mutation.never",
          "TransactionHarness",
          "InProcessExecutor",
          "settleProviderJob");

  @Test
  void theRunningBrokerStillRefusesRefundsAndNoServiceIsExecutionReady() {
    int refundsBefore = p.providerRefunds().size();
    String refund =
        "{\"schema_version\":\"fuzegate.action-proposal.v1\",\"action\":\"refund.create\","
            + "\"request_id\":\"req-b2-refund\",\"idempotency_key\":\"idem-b2-refund\","
            + "\"task_ref\":\"task-a-support\",\"arguments\":{\"order_id\":\"order-A-1\","
            + "\"amount\":{\"minor_units\":1000,\"currency\":\"USD\"},\"reason_code\":\"DAMAGED\"}}";
    HttpResponse<String> response = p.propose(p.token(DevFixtures.RUN_A), refund);
    assertThat(response.statusCode()).as(response.body()).isEqualTo(403);
    assertThat(p.parse(response.body())).containsEntry("error_code", "ACTION_NOT_ENABLED");
    assertThat(p.providerRefunds()).hasSize(refundsBefore);
    // Phase 10: status polling exists, reads only, and discloses nothing about unknown actions.
    HttpResponse<String> status =
        p.broker.get(
            "/v1/actions/act-" + java.util.UUID.randomUUID(),
            java.util.Map.of("Authorization", "Bearer " + p.token(DevFixtures.RUN_A)));
    assertThat(status.statusCode()).as(status.body()).isEqualTo(404);
    assertThat(p.broker.get("/v1/actions/act-" + java.util.UUID.randomUUID()).statusCode())
        .isEqualTo(401);
    for (var service : List.of(p.broker, p.executor)) {
      HttpResponse<String> execution = service.get("/actuator/health/execution");
      assertThat(execution.body()).contains("OUT_OF_SERVICE");
    }
  }

  @Test
  void theB2TestMachineryExistsOnlyInTestSources() throws IOException {
    Path java = Path.of("..").toAbsolutePath().normalize();
    List<String> found = new ArrayList<>();
    try (Stream<Path> modules = Files.list(java)) {
      for (Path module : modules.filter(Files::isDirectory).toList()) {
        for (Path root : List.of(module.resolve("src/main"), module.resolve("target/classes"))) {
          if (!Files.isDirectory(root)) {
            continue;
          }
          try (Stream<Path> files = Files.walk(root)) {
            for (Path file : files.filter(Files::isRegularFile).toList()) {
              String name = file.getFileName().toString();
              String content =
                  name.endsWith(".java") || name.endsWith(".sql") || name.endsWith(".yaml")
                      ? Files.readString(file, StandardCharsets.UTF_8)
                      : name;
              for (String marker : TEST_ONLY) {
                if (content.contains(marker)) {
                  found.add(java.relativize(file) + " contains " + marker);
                }
              }
            }
          }
        }
      }
    }
    assertThat(found).isEmpty();
    // Sanity: the scan did look at the services' production trees.
    assertThat(java.resolve("fuzegate-broker/src/main/java")).isDirectory();
    assertThat(java.resolve("fuzegate-e2e/src/test/java/dev/fuzegate/e2e/FaultingDataSource.java"))
        .isRegularFile();
  }
}
