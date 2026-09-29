package dev.fuzegate.e2e;

import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.testcontainers.Testcontainers;
import org.testcontainers.containers.Container;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.images.builder.Transferable;
import org.testcontainers.utility.DockerImageName;
import org.testcontainers.utility.MountableFile;

/**
 * TEST-ONLY Phase 15: the Python and TypeScript agent SDKs as separate, untrusted processes, each
 * in its own container from a pinned image (the Python probe image of ADR-0001 and the console's
 * Node image of ADR-0019), holding only the SDK sources, the demo agent and a broker URL. A
 * workload token reaches them as a file (mode 0400), never as an argument or environment value, and
 * is replaced before it expires. The containers reach only the broker port they are given.
 */
final class SdkClients implements AutoCloseable {

  static final DockerImageName PYTHON =
      DockerImageName.parse(
          "python:3.12.12-slim-bookworm@sha256:593bd06efe90efa80dc4eee3948be7c0fde4134606dd40d8dd8dbcade98e669c");
  static final DockerImageName NODE =
      DockerImageName.parse(
              "mcr.microsoft.com/playwright:v1.63.0-noble@sha256:eff16c30e6f3f4af0a03fa4b706120d5e9b0891c344a27d64559aff5900a4a27")
          .asCompatibleSubstituteFor("node");

  /**
   * One command's outcome in a client container.
   *
   * @param exit exit code
   * @param stdout standard output (the JSON answer)
   * @param stderr standard error (diagnostics only)
   */
  record Run(int exit, String stdout, String stderr) {}

  private final GenericContainer<?> python;
  private final GenericContainer<?> node;
  private final AtomicInteger files = new AtomicInteger();

  private SdkClients(GenericContainer<?> python, GenericContainer<?> node) {
    this.python = python;
    this.node = node;
  }

  static Path repository() {
    Path dir = Path.of("").toAbsolutePath();
    while (dir != null && !Files.isDirectory(dir.resolve("contracts"))) {
      dir = dir.getParent();
    }
    if (dir == null) {
      throw new IllegalStateException("repository root not found");
    }
    return dir;
  }

  @SuppressWarnings("resource") // closed in close()
  static SdkClients start() {
    Path root = repository();
    GenericContainer<?> python =
        new GenericContainer<>(PYTHON)
            .withCommand("sleep", "infinity")
            .withCopyFileToContainer(
                MountableFile.forHostPath(root.resolve("python/fuzegate-sdk/src")), "/work/py/sdk")
            .withCopyFileToContainer(
                MountableFile.forHostPath(root.resolve("python/fuzegate-demo/src")),
                "/work/py/demo");
    GenericContainer<?> node =
        new GenericContainer<>(NODE)
            .withCommand("sleep", "infinity")
            .withCopyFileToContainer(
                MountableFile.forHostPath(root.resolve("typescript/sdk/src")), "/work/ts/src")
            .withCopyFileToContainer(
                MountableFile.forHostPath(root.resolve("typescript/sdk/interop")),
                "/work/ts/interop")
            .withCopyFileToContainer(
                MountableFile.forHostPath(root.resolve("typescript/sdk/package.json")),
                "/work/ts/package.json");
    python.start();
    node.start();
    return new SdkClients(python, node);
  }

  /**
   * The broker URL as the client containers see it: this JVM's own address on the shared Docker
   * network when the JVM itself runs in a container (the pinned Maven image), otherwise the host
   * port Testcontainers exposes to them.
   */
  static String brokerUrl(int port) {
    if (Files.exists(Path.of("/.dockerenv"))) {
      return "http://" + ownAddress() + ":" + port;
    }
    Testcontainers.exposeHostPorts(port);
    return "http://host.testcontainers.internal:" + port;
  }

  private static String ownAddress() {
    try {
      for (NetworkInterface nic : Collections.list(NetworkInterface.getNetworkInterfaces())) {
        if (nic.isLoopback() || !nic.isUp()) {
          continue;
        }
        for (InetAddress a : Collections.list(nic.getInetAddresses())) {
          if (a instanceof Inet4Address && !a.isLoopbackAddress()) {
            return a.getHostAddress();
          }
        }
      }
    } catch (SocketException e) {
      throw new IllegalStateException(e);
    }
    throw new IllegalStateException("no container network address");
  }

  private String tokenFile(GenericContainer<?> container, String token) {
    String path = "/work/token-" + files.incrementAndGet();
    container.copyFileToContainer(
        Transferable.of(token.getBytes(StandardCharsets.US_ASCII), 0400), path);
    return path;
  }

  private static Run exec(GenericContainer<?> container, List<String> command) {
    try {
      Container.ExecResult r = container.execInContainer(command.toArray(String[]::new));
      return new Run(r.getExitCode(), r.getStdout().strip(), r.getStderr());
    } catch (IOException e) {
      throw new IllegalStateException(e);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException(e);
    }
  }

  private static List<String> env(String url, String tokenFile, String pythonPath) {
    List<String> command =
        new ArrayList<>(List.of("env", "-i", "PATH=/usr/local/bin:/usr/bin:/bin"));
    command.add("FUZEGATE_BROKER_URL=" + url);
    command.add("FUZEGATE_TOKEN_FILE=" + tokenFile);
    command.add("FUZEGATE_ALLOW_HTTP=1");
    if (pythonPath != null) {
      command.add("PYTHONPATH=" + pythonPath);
      command.add("PYTHONDONTWRITEBYTECODE=1");
    }
    return command;
  }

  /** A demo agent step ({@code python -m fuzegate_demo <step> ...}) with a fresh token. */
  Run agent(String url, String token, String state, String... args) {
    List<String> command = env(url, tokenFile(python, token), "/work/py/sdk:/work/py/demo");
    command.addAll(List.of("python", "-m", "fuzegate_demo"));
    command.addAll(List.of(args));
    command.addAll(List.of("--state", "/work/" + state + ".json"));
    return exec(python, command);
  }

  /** The interop steps through the Python SDK. */
  Run pythonSteps(String url, String token, String stepsJson) {
    String steps = "/work/steps-" + files.incrementAndGet() + ".json";
    python.copyFileToContainer(
        Transferable.of(stepsJson.getBytes(StandardCharsets.UTF_8), 0444), steps);
    List<String> command = env(url, tokenFile(python, token), "/work/py/sdk:/work/py/demo");
    command.addAll(List.of("sh", "-c", "python -m fuzegate_demo.interop < " + steps));
    return exec(python, command);
  }

  /** The interop steps through the TypeScript SDK (Node runs the TypeScript sources directly). */
  Run typescriptSteps(String url, String token, String stepsJson) {
    String steps = "/work/steps-" + files.incrementAndGet() + ".json";
    node.copyFileToContainer(
        Transferable.of(stepsJson.getBytes(StandardCharsets.UTF_8), 0444), steps);
    List<String> command = env(url, tokenFile(node, token), null);
    command.addAll(
        List.of(
            "sh",
            "-c",
            "node --disable-warning=ExperimentalWarning /work/ts/interop/driver.ts < " + steps));
    return exec(node, command);
  }

  @Override
  public void close() {
    python.close();
    node.close();
  }
}
