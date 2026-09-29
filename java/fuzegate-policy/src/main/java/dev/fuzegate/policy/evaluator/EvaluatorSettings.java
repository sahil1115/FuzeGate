package dev.fuzegate.policy.evaluator;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.jar.JarFile;

/**
 * How the broker starts and bounds evaluator processes. The command and environment come only from
 * trusted deployment configuration, never from a request.
 *
 * @param command the evaluator process command line
 * @param environment the evaluator's entire environment (the broker's own is not inherited)
 * @param poolSize maximum concurrent evaluator processes
 * @param startTimeout deadline for a new process to report READY
 * @param loadTimeout deadline to compile and validate a bundle's policies
 * @param evaluationTimeout hard wall-clock deadline for one evaluation, including IPC
 * @param acquireTimeout how long a request may wait for a free evaluator before being denied
 */
public record EvaluatorSettings(
    List<String> command,
    Map<String, String> environment,
    int poolSize,
    Duration startTimeout,
    Duration loadTimeout,
    Duration evaluationTimeout,
    Duration acquireTimeout) {

  /** JVM bounds for the evaluator: small heap, one CPU, exit on OOM, native access for Cedar. */
  public static final List<String> JVM_BOUNDS =
      List.of(
          "-Xms16m",
          "-Xmx128m",
          "-XX:MaxMetaspaceSize=64m",
          "-Xss512k",
          "-XX:+UseSerialGC",
          "-XX:ActiveProcessorCount=1",
          "-XX:+ExitOnOutOfMemoryError",
          "-XX:TieredStopAtLevel=1",
          "-Dcedar.cache.maxPolicySets=4",
          "-Dcedar.cache.maxSchemas=2",
          "--enable-native-access=ALL-UNNAMED");

  static final String MAIN = "dev.fuzegate.policy.evaluator.EvaluatorMain";
  static final String BOOT_LAUNCHER = "org.springframework.boot.loader.launch.PropertiesLauncher";

  public EvaluatorSettings {
    command = List.copyOf(command);
    environment = Map.copyOf(environment);
    if (command.isEmpty() || poolSize < 1 || poolSize > 16) {
      throw new IllegalArgumentException("evaluator command and pool size (1..16) are required");
    }
    for (Duration d : List.of(startTimeout, loadTimeout, evaluationTimeout, acquireTimeout)) {
      if (d.isNegative() || d.isZero()) {
        throw new IllegalArgumentException("evaluator timeouts must be positive");
      }
    }
  }

  /**
   * Settings that start the evaluator from this JVM's own runtime and classpath. For a Spring Boot
   * executable jar, the Boot launcher starts {@code EvaluatorMain} from inside the same jar.
   *
   * @param nativeLibrary pinned Cedar native library path (required outside DEV/CI)
   * @param nativeSha256 its lowercase hex SHA-256
   */
  public static EvaluatorSettings forCurrentJvm(
      Optional<Path> nativeLibrary,
      Optional<String> nativeSha256,
      int poolSize,
      Duration evaluationTimeout) {
    List<String> command = new ArrayList<>();
    command.add(javaExecutable());
    command.addAll(JVM_BOUNDS);
    String classpath = System.getProperty("java.class.path");
    if (isBootJar(classpath)) {
      command.addAll(List.of("-cp", classpath, "-Dloader.main=" + MAIN, BOOT_LAUNCHER));
    } else {
      command.addAll(List.of("-cp", classpath, MAIN));
    }
    Map<String, String> env = new HashMap<>();
    nativeLibrary.ifPresent(p -> env.put(EvaluatorMain.ENV_NATIVE_LIBRARY, p.toString()));
    nativeSha256.ifPresent(s -> env.put(EvaluatorMain.ENV_NATIVE_SHA256, s));
    return new EvaluatorSettings(
        command,
        env,
        poolSize,
        Duration.ofSeconds(30),
        Duration.ofSeconds(10),
        evaluationTimeout,
        Duration.ofSeconds(2));
  }

  static String javaExecutable() {
    return ProcessHandle.current()
        .info()
        .command()
        .orElseGet(() -> Path.of(System.getProperty("java.home"), "bin", "java").toString());
  }

  private static boolean isBootJar(String classpath) {
    if (classpath == null || classpath.contains(java.io.File.pathSeparator)) {
      return false;
    }
    Path jar = Path.of(classpath);
    if (!classpath.endsWith(".jar") || !Files.isRegularFile(jar)) {
      return false;
    }
    try (JarFile file = new JarFile(jar.toFile())) {
      return file.getEntry(BOOT_LAUNCHER.replace('.', '/') + ".class") != null;
    } catch (IOException e) {
      throw new UncheckedIOException("cannot inspect the service jar", e);
    }
  }
}
