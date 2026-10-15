package dev.fuzegate.e2e;

import dev.fuzegate.supervisor.actuator.WorkloadActuator;
import dev.fuzegate.supervisor.kill.Quiescence;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;

/**
 * TEST-ONLY synthetic workload platform for a supervisor running in its own JVM: every call is
 * appended (synchronously flushed) to an independent log file the test reads as its oracle, so what
 * the platform was asked to do is known without trusting the supervisor's own report. It never uses
 * the database. The log path comes from {@link #LOG_ENV}. With {@link #UNREACHABLE_ENV} set to
 * {@code true} the platform is unavailable: each cut and stop is still logged ({@code
 * cut-unreachable}, {@code stop-unreachable}) and answered UNREACHABLE, never applied.
 */
final class SyntheticActuator implements WorkloadActuator {

  static final String LOG_ENV = "FG_TEST_ACTUATOR_LOG";
  static final String UNREACHABLE_ENV = "FG_TEST_ACTUATOR_UNREACHABLE";

  /** Registers the synthetic actuator in place of the (unconfigured) platform actuator. */
  @Configuration(proxyBeanMethods = false)
  static class Wiring {
    @Bean
    @Primary
    WorkloadActuator syntheticActuator() {
      return new SyntheticActuator(
          Path.of(System.getenv(LOG_ENV)), "true".equals(System.getenv(UNREACHABLE_ENV)));
    }
  }

  private final Path log;
  private final boolean unreachable;
  private volatile boolean cut;
  private volatile boolean running = true;

  SyntheticActuator(Path log, boolean unreachable) {
    this.log = log;
    this.unreachable = unreachable;
  }

  private synchronized void append(String op, Scope scope) {
    String line =
        System.currentTimeMillis()
            + " "
            + op
            + " "
            + scope.tenant()
            + " "
            + scope.run().orElse("-")
            + "\n";
    try {
      Files.writeString(
          log,
          line,
          StandardCharsets.US_ASCII,
          StandardOpenOption.CREATE,
          StandardOpenOption.APPEND,
          StandardOpenOption.WRITE,
          StandardOpenOption.SYNC);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  @Override
  public Result cutEgress(Scope scope) {
    if (unreachable) {
      append("cut-unreachable", scope);
      return new Result(Status.UNREACHABLE, 0, "API_UNREACHABLE");
    }
    append("cut", scope);
    cut = true;
    return new Result(Status.APPLIED, 1, "APPLIED");
  }

  @Override
  public Result stopWorkload(Scope scope) {
    if (unreachable) {
      append("stop-unreachable", scope);
      return new Result(Status.UNREACHABLE, 0, "API_UNREACHABLE");
    }
    append("stop", scope);
    running = false;
    return new Result(Status.APPLIED, 1, "APPLIED");
  }

  @Override
  public Result restoreEgress(Scope scope) {
    append("restore", scope);
    cut = false;
    return new Result(Status.NOTHING_MATCHED, 0, "NO_MATCHING_WORKLOAD");
  }

  @Override
  public Observation observe(Scope scope) {
    return running
        ? new Observation(
            Quiescence.RuntimeState.STILL_RUNNING,
            cut ? Quiescence.Egress.CUT_CONFIRMED : Quiescence.Egress.NOT_CUT,
            1)
        : new Observation(
            Quiescence.RuntimeState.CONFIRMED_STOPPED, Quiescence.Egress.CUT_CONFIRMED, 0);
  }

  /** The operations recorded in a log file ({@code "cut tenant-x"}, ...), oldest first. */
  static List<String> read(Path log) throws IOException {
    List<String> ops = new ArrayList<>();
    if (!Files.exists(log)) {
      return ops;
    }
    for (String line : Files.readAllLines(log, StandardCharsets.US_ASCII)) {
      String[] f = line.split(" ", -1);
      if (f.length == 4) {
        ops.add(f[1] + " " + f[2]);
      }
    }
    return ops;
  }
}
