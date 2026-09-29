package dev.fuzegate.broker.api;

import dev.fuzegate.broker.action.ActionStatuses;
import dev.fuzegate.broker.action.BrokerWorkers;
import dev.fuzegate.broker.action.RefundTransaction;
import dev.fuzegate.broker.action.ReplyTransaction;
import dev.fuzegate.broker.identity.WorkloadAuthenticator;
import dev.fuzegate.broker.policy.AdmissionLimiter;
import dev.fuzegate.broker.policy.PolicyRuntime;
import dev.fuzegate.broker.read.AccessRecords;
import dev.fuzegate.broker.read.SupportReadService;
import dev.fuzegate.broker.task.TaskStatuses;
import dev.fuzegate.e2e.sdkhost.SdkHostApp;
import dev.fuzegate.platform.capacity.Bulkhead;
import dev.fuzegate.platform.metrics.SafeMetrics;
import java.util.Map;
import java.util.Optional;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.support.GenericApplicationContext;

/**
 * TEST-ONLY Phase 15 host: the broker's real agent-facing controller ({@link ActionController}, the
 * same class every running broker serves), on a real HTTP port, wired to a component test's private
 * harness parts. It exists because public sensitive dispatch is disabled: every running broker
 * answers refund.create and customer.reply with ACTION_NOT_ENABLED, so SDK-driven approved effects
 * can only be shown against this host, whose refund and reply transactions run under the harness's
 * own test permit. It adds no route, no identity shortcut and no bypass: requests are authenticated
 * with a verified workload token and decided by the same transaction, policy, task and release code
 * as in the broker. It is never packaged and never part of a deployable.
 */
public final class SdkBrokerHost implements AutoCloseable {

  /**
   * The harness parts the controller is wired to.
   *
   * @param authenticator workload authentication (a pinned test issuer and the registry)
   * @param reads the support.read pipeline
   * @param records access records
   * @param admission per-workload admission
   * @param policy the policy runtime (owned by the harness; not closed here)
   * @param statuses action status with the current release checks
   * @param tasks assigned-task status
   * @param refunds the refund transaction (harness permit)
   * @param replies the reply transaction (harness permit), if any
   * @param workers the background steps (ticked by the test, never scheduled here)
   */
  public record Parts(
      WorkloadAuthenticator authenticator,
      SupportReadService reads,
      AccessRecords records,
      AdmissionLimiter admission,
      PolicyRuntime policy,
      ActionStatuses statuses,
      TaskStatuses tasks,
      RefundTransaction refunds,
      Optional<ReplyTransaction> replies,
      BrokerWorkers workers) {}

  private final ConfigurableApplicationContext context;
  private final int port;

  private SdkBrokerHost(ConfigurableApplicationContext context) {
    this.context = context;
    this.port = Integer.parseInt(context.getEnvironment().getRequiredProperty("local.server.port"));
  }

  /**
   * Starts the host. {@code datasource} properties satisfy auto-configuration only; the controller
   * uses the harness parts, which hold their own role-scoped connections.
   */
  public static SdkBrokerHost start(Parts parts, Map<String, String> datasource) {
    return start(parts, datasource, BrokerApi.defaultCapacity(), new SafeMetrics());
  }

  /**
   * A separately declared test listener using the same security pipeline and a small load limit.
   */
  public static SdkBrokerHost admissionProbe(
      SdkBrokerHost original, AdmissionLimiter admission, Map<String, String> datasource) {
    BrokerApi.Enabled e =
        original.context.getBean("sdkHostBrokerApi", BrokerApi.class).enabled().orElseThrow();
    BrokerApi.Actions a = e.actions().orElseThrow();
    return start(
        new Parts(
            e.authenticator(),
            e.reads(),
            e.records(),
            admission,
            e.policy(),
            e.statuses(),
            e.tasks(),
            a.transaction(),
            a.replies(),
            a.workers()),
        datasource);
  }

  /**
   * As above with an explicit agent capacity partition and metrics registry (Phase 17: admission
   * and saturation tests configure small limits; telemetry tests read the registry).
   */
  public static SdkBrokerHost start(
      Parts parts, Map<String, String> datasource, Bulkhead capacity, SafeMetrics metrics) {
    BrokerApi api =
        new BrokerApi(
            Optional.of(
                new BrokerApi.Enabled(
                    parts.authenticator(),
                    parts.reads(),
                    parts.records(),
                    parts.admission(),
                    parts.policy(),
                    parts.statuses(),
                    parts.tasks(),
                    Optional.of(
                        new BrokerApi.Actions(parts.refunds(), parts.replies(), parts.workers())),
                    capacity,
                    metrics)));
    Map<String, String> properties = new java.util.LinkedHashMap<>(datasource);
    properties.putAll(
        Map.of(
            "server.port", "0",
            "spring.main.banner-mode", "off",
            "spring.jmx.enabled", "false",
            "server.error.include-stacktrace", "never",
            "server.error.include-message", "never",
            "server.error.whitelabel.enabled", "false",
            "spring.config.name", "fuzegate-sdk-host"));
    String[] args =
        properties.entrySet().stream()
            .map(e -> "--" + e.getKey() + "=" + e.getValue())
            .toArray(String[]::new);
    ConfigurableApplicationContext context =
        new SpringApplicationBuilder(SdkHostApp.class)
            .initializers(
                c -> {
                  // Only the real controller and this API: nothing of the broker is scanned.
                  c.getBeanFactory().registerSingleton("sdkHostBrokerApi", api);
                  ((GenericApplicationContext) c).registerBean(ActionController.class);
                })
            .run(args);
    return new SdkBrokerHost(context);
  }

  /**
   * The broker controller class this JVM actually loaded: where it came from and its bytes'
   * SHA-256, so a run can prove it exercised the rebuilt broker and not a stale installed artifact.
   */
  public static Map<String, String> controllerArtifact() {
    try {
      Class<?> type = ActionController.class;
      String location = String.valueOf(type.getProtectionDomain().getCodeSource().getLocation());
      byte[] bytes;
      try (java.io.InputStream in = type.getResourceAsStream("ActionController.class")) {
        bytes = in.readAllBytes();
      }
      Map<String, String> out = new java.util.LinkedHashMap<>();
      out.put("location", location);
      out.put(
          "class_sha256",
          java.util.HexFormat.of()
              .formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(bytes)));
      out.put(
          "has_cross_run_conflict_mapping",
          Boolean.toString(
              new String(bytes, java.nio.charset.StandardCharsets.ISO_8859_1)
                  .contains("IDEMPOTENCY_CONFLICT")));
      return out;
    } catch (java.io.IOException | java.security.NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  /** The host's Spring context (Phase 16: the route inventory reads its handler mappings). */
  public ConfigurableApplicationContext context() {
    return context;
  }

  public int port() {
    return port;
  }

  public String localUrl() {
    return "http://127.0.0.1:" + port;
  }

  @Override
  public void close() {
    context.close();
  }
}
