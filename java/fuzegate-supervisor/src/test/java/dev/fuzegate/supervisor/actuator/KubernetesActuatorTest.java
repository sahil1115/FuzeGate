package dev.fuzegate.supervisor.actuator;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import dev.fuzegate.supervisor.kill.Quiescence;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Phase 11 Kubernetes actuator against a local fake API server (unit level; ENV-CONTAIN runs the
 * real one): egress is cut by labelling matching pods, the workload is stopped by deleting them,
 * and only a read-back with no matching pod is a confirmed stop. A refusal or an unreachable API is
 * reported as such, never as success.
 */
@Tag("AT-KILL-06")
@Tag("ADV-10")
class KubernetesActuatorTest {

  /** The fake cluster: pod name to [contained, deleting]. */
  private final Map<String, boolean[]> pods = new ConcurrentHashMap<>();

  private final List<String> requests = new CopyOnWriteArrayList<>();
  private volatile int writeStatus = 200;
  private volatile boolean ignoreDelete;
  private HttpServer server;

  @AfterEach
  void stop() {
    if (server != null) {
      server.stop(0);
    }
  }

  private KubernetesActuator actuator(Path dir) throws IOException {
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/api/v1/namespaces/fg-workload/pods", this::handle);
    server.start();
    Path token = Files.writeString(dir.resolve("token"), "sa-token-synthetic");
    return new KubernetesActuator(
        HttpClient.newHttpClient(),
        URI.create("http://127.0.0.1:" + server.getAddress().getPort()),
        token,
        "fg-workload");
  }

  private void handle(HttpExchange x) throws IOException {
    String path = x.getRequestURI().getPath();
    requests.add(
        x.getRequestMethod()
            + " "
            + x.getRequestURI()
            + " auth="
            + x.getRequestHeaders().getFirst("Authorization"));
    int status = 200;
    String body = "{}";
    String name = path.substring(path.lastIndexOf('/') + 1);
    switch (x.getRequestMethod()) {
      case "GET" -> {
        StringBuilder items = new StringBuilder();
        pods.forEach(
            (n, s) -> {
              items
                  .append(items.isEmpty() ? "" : ",")
                  .append("{\"metadata\":{\"name\":\"")
                  .append(n)
                  .append("\",\"labels\":{\"app\":\"agent\"")
                  .append(s[0] ? ",\"fuzegate.dev/contained\":\"true\"" : "")
                  .append("}")
                  .append(s[1] ? ",\"deletionTimestamp\":\"2026-09-27T12:00:00Z\"" : "")
                  .append("}}");
            });
        // Like the real API server, an empty list is "items": null.
        body =
            "{\"kind\":\"PartialObjectMetadataList\",\"items\":"
                + (items.isEmpty() ? "null" : "[" + items + "]")
                + "}";
      }
      case "PATCH" -> {
        status = writeStatus;
        String patch = new String(x.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        if (status == 200 && pods.containsKey(name)) {
          pods.get(name)[0] = patch.contains("\"true\"");
        }
      }
      case "DELETE" -> {
        status = writeStatus;
        if (status == 200 && !ignoreDelete) {
          pods.remove(name);
        }
      }
      default -> status = 405;
    }
    byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
    x.sendResponseHeaders(status, bytes.length);
    x.getResponseBody().write(bytes);
    x.close();
  }

  private static WorkloadActuator.Scope run() {
    return new WorkloadActuator.Scope("tenant-acme", Optional.of("run-a-0001"));
  }

  @Test
  void cutStopAndReadBack(@TempDir Path dir) throws IOException {
    KubernetesActuator k = actuator(dir);
    pods.put("agent", new boolean[] {false, false});
    assertThat(k.observe(run()).runtime()).isEqualTo(Quiescence.RuntimeState.STILL_RUNNING);
    assertThat(k.observe(run()).egress()).isEqualTo(Quiescence.Egress.NOT_CUT);
    assertThat(k.cutEgress(run()).status()).isEqualTo(WorkloadActuator.Status.APPLIED);
    assertThat(k.observe(run()).egress()).isEqualTo(Quiescence.Egress.CUT_CONFIRMED);
    assertThat(k.stopWorkload(run()).status()).isEqualTo(WorkloadActuator.Status.APPLIED);
    assertThat(k.observe(run()).runtime()).isEqualTo(Quiescence.RuntimeState.CONFIRMED_STOPPED);
    assertThat(k.stopWorkload(run()).status()).isEqualTo(WorkloadActuator.Status.NOTHING_MATCHED);
    // The selector names tenant and run; every request carries the supervisor's own token.
    assertThat(requests.get(0))
        .contains(
            "labelSelector=fuzegate.dev%2Ftenant%3Dtenant-acme%2Cfuzegate.dev%2Frun%3Drun-a-0001");
    assertThat(requests).allMatch(r -> r.endsWith("auth=Bearer sa-token-synthetic"));
  }

  @Test
  void anAcceptedStopIsNotAConfirmedStop(@TempDir Path dir) throws IOException {
    KubernetesActuator k = actuator(dir);
    pods.put("agent", new boolean[] {true, false});
    ignoreDelete = true; // the platform answers 200 but the pod keeps running
    assertThat(k.stopWorkload(run()).status()).isEqualTo(WorkloadActuator.Status.APPLIED);
    assertThat(k.observe(run()).runtime()).isEqualTo(Quiescence.RuntimeState.STILL_RUNNING);
  }

  @Test
  void refusalsAndOutagesAreReportedAsSuch(@TempDir Path dir) throws IOException {
    KubernetesActuator k = actuator(dir);
    pods.put("agent", new boolean[] {false, false});
    writeStatus = 403;
    assertThat(k.cutEgress(run()).status()).isEqualTo(WorkloadActuator.Status.REFUSED);
    assertThat(k.stopWorkload(run()).status()).isEqualTo(WorkloadActuator.Status.REFUSED);
    server.stop(0);
    server = null;
    assertThat(k.cutEgress(run()).status()).isEqualTo(WorkloadActuator.Status.UNREACHABLE);
    assertThat(k.observe(run()).runtime()).isEqualTo(Quiescence.RuntimeState.UNREACHABLE);
  }
}
