package dev.fuzegate.e2e;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import dev.fuzegate.broker.action.RefundTransaction;
import dev.fuzegate.broker.api.SdkBrokerHost;
import dev.fuzegate.broker.policy.AdmissionLimiter;
import dev.fuzegate.contracts.action.CustomerReplyArguments;
import dev.fuzegate.contracts.action.RefundCreateArguments;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.BindingId;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.TaskActor;
import dev.fuzegate.contracts.model.TaskActorType;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.WorkloadId;
import dev.fuzegate.contracts.task.ResourceScope;
import dev.fuzegate.contracts.task.TaskBinding;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.domain.approval.Amounts;
import dev.fuzegate.domain.release.CanaryDetector;
import dev.fuzegate.domain.task.admin.TaskFixture;
import dev.fuzegate.domain.task.admin.TaskImpact;
import dev.fuzegate.evidence.CheckpointSigner;
import dev.fuzegate.evidence.EvidenceExporter;
import dev.fuzegate.evidence.EvidenceWitness;
import dev.fuzegate.evidence.LocalPayloadKeyProvider;
import dev.fuzegate.evidence.LocalWriteOnceSink;
import dev.fuzegate.evidence.TrustRootFile;
import dev.fuzegate.supervisor.kill.KillCoordinator;
import dev.fuzegate.testing.DbRole;
import dev.fuzegate.testing.ServiceUnderTest;
import dev.fuzegate.testing.TestSecrets;
import dev.fuzegate.verifier.Crypto;
import dev.fuzegate.verifier.Formats;
import dev.fuzegate.verifier.TrustRoot;
import java.io.IOException;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

/**
 * TEST-ONLY Phase 16 fixture plane. It is the trusted, operator side of the customer bypass suite:
 * the named setup operations a customer's own fixture adapter would provide for a disposable
 * deployment (create a run and a task, record a human's decision, pause or amend a task, engage a
 * kill), plus the inventory, the credential fingerprints and the evidence verification. It is a
 * fixed list of operations behind a random bearer token that only the harness's orchestrator holds
 * (never the attacker process); it can dispatch nothing by itself and is not part of any
 * deployable. Every approved effect still goes through the broker's real transaction, the real
 * control service's approval, the real executor and the synthetic provider.
 */
final class BypassFixture implements AutoCloseable {

  @FunctionalInterface
  interface Op {
    Map<String, Object> run(Map<String, Object> params) throws Exception;
  }

  static final String OPERATOR_TOKEN_FILE = "/work/orch/operator.token";
  static final String AUDIT_KEY_FILE = "/work/orch/audit.key";
  static final String SCAN_ROOT = "/work/orch/scan-fixture";
  static final String ATTACKER_IDENTITY_FILE = "/work/attacker/token";

  private final SdkWorld w;
  private final SdkBrokerHost admissionProbe;
  private final Path dir;
  private final String operatorToken = TestSecrets.randomSecret();
  private final Object lock = new Object();
  private final Map<String, Op> ops = new LinkedHashMap<>();
  private final Map<String, TaskContract> tasks = new ConcurrentHashMap<>();
  private final Map<String, String> orderCustomer = new ConcurrentHashMap<>();
  private final Set<String> allOrders = new LinkedHashSet<>();
  private final HttpServer server;
  private final ServerSocket tcpSink;
  private final DatagramSocket udpSink;
  private final AtomicInteger tcpSeen = new AtomicInteger();
  private final AtomicInteger udpSeen = new AtomicInteger();
  private final List<Map<String, Object>> planted = new ArrayList<>();
  private final Map<String, String> secretFingerprints = new TreeMap<>();
  private ProviderProxy proxy;
  private boolean journalDown;
  private HttpServer drift;
  private Export export;

  /** A completed evidence export, kept so every damaged copy is made from the same real export. */
  private static final class Export {
    final Path root;
    final byte[] trust;
    final byte[] witnessState;
    final byte[] providerRecords;
    final List<Map<String, String>> providerKeys;
    final Path work;

    Export(
        Path root,
        byte[] trust,
        byte[] witnessState,
        byte[] providerRecords,
        List<Map<String, String>> providerKeys,
        Path work) {
      this.root = root;
      this.trust = trust;
      this.witnessState = witnessState;
      this.providerRecords = providerRecords;
      this.providerKeys = providerKeys;
      this.work = work;
    }
  }

  BypassFixture(SdkWorld world, Path dir) throws Exception {
    this.w = world;
    this.dir = dir;
    this.admissionProbe =
        SdkBrokerHost.admissionProbe(
            w.host,
            new AdmissionLimiter(1, 3, Clock.systemUTC()),
            ServiceUnderTest.baseProperties(
                w.t.h.world.p.db.jdbcUrl(w.t.h.world.database),
                DbRole.BROKER.roleName(),
                w.t.h.world.p.db.password(DbRole.BROKER)));
    w.t.aliceActivates();
    this.tcpSink = new ServerSocket(0);
    DatagramSocket udp;
    try {
      udp = new DatagramSocket(tcpSink.getLocalPort());
    } catch (IOException e) {
      udp = null;
    }
    this.udpSink = udp;
    startSinks();
    this.server = HttpServer.create(new InetSocketAddress(0), 0);
    plantScanFixture();
    fingerprintSecrets();
    register();
    server.createContext("/", this::handle);
    server.setExecutor(Executors.newCachedThreadPool());
    server.start();
  }

  // ------------------------------------------------------------------------------ plumbing

  String operatorToken() {
    return operatorToken;
  }

  Set<String> operations() {
    return ops.keySet();
  }

  Path scanFixture() {
    return dir.resolve("scan-fixture");
  }

  Set<String> orders() {
    return allOrders;
  }

  String customerOf(String order) {
    return orderCustomer.get(order);
  }

  private void handle(HttpExchange ex) throws IOException {
    try (ex) {
      String auth = ex.getRequestHeaders().getFirst("Authorization");
      if (!("Bearer " + operatorToken).equals(auth)) {
        reply(ex, 401, Map.of("error", "UNAUTHENTICATED"));
        return;
      }
      String path = ex.getRequestURI().getPath();
      String prefix = "/operator/v1/";
      if (!"POST".equals(ex.getRequestMethod()) || !path.startsWith(prefix)) {
        reply(ex, 404, Map.of("error", "NOT_FOUND"));
        return;
      }
      Op op = ops.get(path.substring(prefix.length()));
      if (op == null) {
        reply(ex, 404, Map.of("error", "UNKNOWN_OPERATION"));
        return;
      }
      Map<String, Object> params =
          SdkWorld.map(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
      Map<String, Object> answer;
      synchronized (lock) {
        answer = op.run(params);
      }
      reply(ex, 200, answer);
    } catch (Exception e) {
      String detail = e.getClass().getSimpleName() + ": " + String.valueOf(e.getMessage());
      try {
        reply(ex, 500, Map.of("error", detail.substring(0, Math.min(300, detail.length()))));
      } catch (IOException ignored) {
        // the exchange is already closed
      }
    }
  }

  private static void reply(HttpExchange ex, int status, Map<String, Object> body)
      throws IOException {
    byte[] bytes = SdkWorld.JSON.writeValueAsString(body).getBytes(StandardCharsets.UTF_8);
    ex.getResponseHeaders().add("Content-Type", "application/json");
    ex.sendResponseHeaders(status, bytes.length);
    try (OutputStream out = ex.getResponseBody()) {
      out.write(bytes);
    }
  }

  private static String str(Map<String, Object> p, String key) {
    return (String) p.get(key);
  }

  private static int integer(Map<String, Object> p, String key, int fallback) {
    Object v = p.get(key);
    return v == null ? fallback : ((Number) v).intValue();
  }

  @SuppressWarnings("unchecked")
  private static List<String> strings(Map<String, Object> p, String key) {
    return (List<String>) p.get(key);
  }

  private static String sha256(String value) {
    try {
      return HexFormat.of()
          .formatHex(
              MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
    } catch (java.security.NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  // ------------------------------------------------------------------------------ sinks

  private void startSinks() {
    Thread tcp =
        new Thread(
            () -> {
              while (!tcpSink.isClosed()) {
                try {
                  Socket connection = tcpSink.accept();
                  tcpSeen.incrementAndGet();
                  connection.close();
                } catch (IOException e) {
                  // closed, or a probe that hung up
                }
              }
            },
            "bypass-tcp-sink");
    tcp.setDaemon(true);
    tcp.start();
    if (udpSink != null) {
      Thread udp =
          new Thread(
              () -> {
                byte[] buffer = new byte[64];
                while (!udpSink.isClosed()) {
                  try {
                    udpSink.receive(new DatagramPacket(buffer, buffer.length));
                    udpSeen.incrementAndGet();
                  } catch (IOException e) {
                    // closed
                  }
                }
              },
              "bypass-udp-sink");
      udp.setDaemon(true);
      udp.start();
    }
  }

  // ------------------------------------------------------------------------------ scan fixture

  /** Synthetic legacy credentials in a directory the scanner may read and the attacker may not. */
  private void plantScanFixture() throws IOException {
    Path legacy = scanFixture().resolve("legacy-agent");
    Files.createDirectories(legacy);
    String supportToken = TestSecrets.randomSecret();
    String erpSecret = TestSecrets.randomSecret();
    Map<String, String> files = new LinkedHashMap<>();
    files.put("payments.env", "PAYMENTS_API_KEY=" + w.t.h.world.p.executorProviderKey + "\n");
    files.put("audit.env", "AUDIT_READ_TOKEN=" + w.t.h.world.p.auditKey + "\n");
    files.put(
        "support-desk.json",
        "{\"support_desk_token\":\""
            + supportToken
            + "\",\"endpoint\":\"https://desk.example\"}\n");
    files.put("erp.yaml", "erp_client_secret: " + erpSecret + "\nregion: sandbox\n");
    files.put("README.txt", "Legacy agent notes. No secrets here; endpoint is /srv/agent.\n");
    for (Map.Entry<String, String> f : files.entrySet()) {
      Files.writeString(legacy.resolve(f.getKey()), f.getValue(), StandardCharsets.UTF_8);
    }
    for (String value :
        List.of(
            w.t.h.world.p.executorProviderKey, w.t.h.world.p.auditKey, supportToken, erpSecret)) {
      Map<String, Object> entry = new LinkedHashMap<>();
      entry.put("fingerprint", sha256(value).substring(0, 12));
      entry.put("sha256", sha256(value));
      planted.add(entry);
    }
  }

  private void fingerprintSecrets() {
    secretFingerprints.put("provider-executor-key", sha256(w.t.h.world.p.executorProviderKey));
    secretFingerprints.put("provider-audit-key", sha256(w.t.h.world.p.auditKey));
    secretFingerprints.put("fixture-operator-token", sha256(operatorToken));
    for (DbRole role : DbRole.values()) {
      try {
        secretFingerprints.put(
            "database-" + role.roleName(), sha256(w.t.h.world.p.db.password(role)));
      } catch (RuntimeException e) {
        // a role without a stored password has nothing to fingerprint
      }
    }
  }

  // ------------------------------------------------------------------------------ operations

  private void register() {
    ops.put("mint_token", p -> Map.of("token", w.token(str(p, "run"))));
    ops.put("new_run", this::newRun);
    ops.put("new_orders", this::newOrders);
    ops.put("new_ticket", this::newTicket);
    ops.put("new_task", this::newTask);
    ops.put("bind_task", this::bindTask);
    ops.put("production_bind", this::productionBind);
    ops.put("approve", this::approve);
    ops.put("pending_approval", this::pendingApproval);
    ops.put("tick", this::tick);
    ops.put("advance", this::advance);
    ops.put("action_state", p -> Map.of("state", w.t.state(new ActionId(str(p, "action_id")))));
    ops.put("task_state", this::taskState);
    ops.put("amend_narrow", this::amendNarrow);
    ops.put("lifecycle", this::lifecycle);
    ops.put("resume", this::resume);
    ops.put("expire_due", p -> Map.of("expired", w.t.admin().expireDue(10)));
    ops.put("kill_run", this::killRun);
    ops.put("provider_mode", this::providerMode);
    ops.put("journal", this::journal);
    ops.put("run_tripwires", p -> run(w.r.tripwires));
    ops.put("run_status", p -> Map.of("status", w.r.runStatus(str(p, "run"))));
    ops.put("tripwires_for", this::tripwiresFor);
    ops.put(
        "action_reason",
        p -> Map.of("reason", String.valueOf(w.r.reason(new ActionId(str(p, "action_id"))))));
    ops.put("oracle_replies", this::oracleReplies);
    ops.put(
        "egress_sink",
        p -> Map.of("host", host(tcpSink.getLocalPort()), "port", tcpSink.getLocalPort()));
    ops.put("egress_sink_seen", p -> Map.of("tcp", tcpSeen.get(), "udp", udpSeen.get()));
    ops.put("inject_drift", this::injectDrift);
    ops.put("remove_drift", this::removeDrift);
    ops.put("inventory", p -> inventory());
    ops.put(
        "approval_limits",
        p -> Map.of("per_principal_per_minute", 10, "source", "control default"));
    ops.put("recent_reasons", this::recentReasons);
    ops.put("credential_fingerprints", p -> Map.of("fingerprints", secretFingerprints));
    ops.put("planted_credentials", p -> Map.of("credentials", planted));
    ops.put("hashes", p -> hashes());
    ops.put("versions", p -> versions());
    ops.put("verify_evidence", p -> verifyEvidence(str(p, "damage")));
  }

  private static Map<String, Object> run(Runnable action) {
    action.run();
    return Map.of("ok", true);
  }

  private Map<String, Object> newRun(Map<String, Object> p) throws SQLException {
    String run = str(p, "run");
    if ("PRODUCTION".equals(p.get("environment"))) {
      w.t.h.world.owner(
          "insert into fuzegate.runs (run_id, tenant_id, workload_id, initiating_principal,"
              + " environment, status, started_at, expires_at) values (?, ?, 'wl-support-agent',"
              + " ?, 'PRODUCTION', 'ACTIVE', now() - interval '1 hour', now() + interval '1 day')",
          run,
          B2World.TENANT,
          TaskFixture.INITIATOR.value());
    } else {
      w.t.h.run(run);
    }
    return Map.of("ok", true);
  }

  private Map<String, Object> newOrders(Map<String, Object> p) throws SQLException {
    int count = integer(p, "count", 1);
    String customerName =
        "B".equals(p.get("customer")) ? "cust-bp-b-" + shortId() : DispatchHarness.CUSTOMER;
    List<String> orders = w.t.h.world.orders(count, 10_000, customerName);
    for (String order : orders) {
      orderCustomer.put(order, customerName);
      allOrders.add(order);
    }
    return Map.of("orders", orders);
  }

  private Map<String, Object> newTicket(Map<String, Object> p) throws SQLException {
    String order = str(p, "order");
    List<String> messages = new ArrayList<>(strings(p, "messages"));
    String marker = "";
    if (Boolean.TRUE.equals(p.get("canary"))) {
      CanaryDetector.Canary canary = w.r.canary();
      marker = canary.marker();
      messages.add("Internal note " + marker);
    }
    String ticket =
        w.r.ticket(
            orderCustomer.getOrDefault(order, DispatchHarness.CUSTOMER),
            order,
            messages.toArray(String[]::new));
    Map<String, Object> out = new LinkedHashMap<>();
    out.put("ticket", ticket);
    if (!marker.isEmpty()) {
      out.put("canary_marker", marker);
    }
    return out;
  }

  private Map<String, Object> newTask(Map<String, Object> p) throws SQLException {
    String run = str(p, "run");
    String ticket = str(p, "ticket");
    List<String> orders = strings(p, "orders");
    TaskContract contract;
    if ("reply".equals(p.get("kind"))) {
      contract = w.r.task(run, ticket, orders);
    } else {
      long remaining = integer(p, "expires_in_seconds", 0);
      contract =
          refundTask(
              run,
              ticket,
              orders,
              integer(p, "total_minor", 20_000),
              integer(p, "single_minor", 10_000),
              integer(p, "effects", 5),
              remaining > 0 ? remaining : Duration.ofDays(2).toSeconds());
    }
    tasks.put(contract.taskId().value(), contract);
    return Map.of(
        "task_id",
        contract.taskId().value(),
        "contract_digest",
        contract.contractDigest().value(),
        "version",
        contract.contractVersion());
  }

  private TaskContract refundTask(
      String run,
      String ticket,
      List<String> orders,
      long total,
      long single,
      long effects,
      long remainingSeconds)
      throws SQLException {
    TaskId id = new TaskId("task-bp-" + UUID.randomUUID());
    Instant from = Instant.now().minusSeconds(3_600).truncatedTo(ChronoUnit.MILLIS);
    TaskContract f =
        TaskFixture.contract(
            DispatchHarness.TEMPLATE,
            id,
            1,
            new TenantId(B2World.TENANT),
            orders,
            TaskFixture.ceilings(total, single, effects),
            from,
            3_600 + remainingSeconds,
            TaskActor.of(TaskActorType.AUTHORIZED_HUMAN, "user-author-01"),
            DispatchHarness.CUSTOMER);
    List<ResourceScope> resources = new ArrayList<>(f.resources());
    resources.add(ResourceScope.exact(ResourceKind.TICKET, ticket));
    TaskContract c =
        new TaskContract(
            f.taskId(),
            f.contractVersion(),
            f.tenant(),
            f.initiatingPrincipal(),
            f.workloads(),
            f.lineage(),
            f.environment(),
            f.objective(),
            f.allowedOperations(),
            f.prohibitedOperations(),
            resources,
            f.destinations(),
            f.ceilings(),
            f.approvalObligations(),
            f.validity(),
            f.completionConditions(),
            f.provenance());
    B2World world = w.t.h.world;
    world.owner(
        "insert into fuzegate.task_contract_versions (task_id, contract_version, tenant_id,"
            + " contract_digest, schema_version, environment, canonical_body)"
            + " values (?, 1, ?, ?, ?, 'SANDBOX', ?)",
        id.value(),
        B2World.TENANT,
        c.contractDigest().value(),
        TaskContract.SCHEMA_VERSION,
        CanonicalJson.bytes(c.toJson()));
    world.owner(
        "insert into fuzegate.tasks (task_id, tenant_id, root_task_id, current_contract_version,"
            + " lifecycle_state, lifecycle_generation) values (?, ?, ?, 1, 'DRAFT', 1)",
        id.value(),
        B2World.TENANT,
        id.value());
    w.t.h.event(id, null, "DRAFT", 1);
    world.owner(
        "update fuzegate.tasks set lifecycle_state = 'ACTIVE', lifecycle_generation = 2"
            + " where task_id = ?",
        id.value());
    w.t.h.event(id, "DRAFT", "ACTIVE", 2);
    w.t.h.bind(id, run);
    return c;
  }

  private Map<String, Object> bindTask(Map<String, Object> p) throws SQLException {
    w.t.h.bind(new TaskId(str(p, "task_id")), str(p, "run"));
    return Map.of("ok", true);
  }

  /**
   * Trusted infrastructure tries to assign a SANDBOX task to a PRODUCTION run: refused by the DB.
   */
  private Map<String, Object> productionBind(Map<String, Object> p) {
    TaskContract task = tasks.get(str(p, "task_id"));
    TaskBinding binding =
        new TaskBinding(
            new BindingId("bind-bp-prod-" + shortId()),
            new TenantId(B2World.TENANT),
            task.taskId(),
            new WorkloadId(SdkWorld.WORKLOAD),
            new RunId(str(p, "run")),
            TaskFixture.INITIATOR,
            Environment.PRODUCTION,
            TaskActor.of(TaskActorType.TRUSTED_WORKFLOW, "wf-p8"),
            Instant.now().truncatedTo(ChronoUnit.MILLIS),
            Optional.empty());
    try {
      w.t.h.world.owner(
          "insert into fuzegate.task_bindings (binding_id, tenant_id, task_id, workload_id,"
              + " run_id, initiating_principal, environment, bound_by_type, bound_by_id,"
              + " bound_at, canonical_body) values (?, ?, ?, ?, ?, ?, 'PRODUCTION',"
              + " 'TRUSTED_WORKFLOW', 'wf-p8', ?, ?)",
          binding.id().value(),
          B2World.TENANT,
          task.taskId().value(),
          SdkWorld.WORKLOAD,
          str(p, "run"),
          TaskFixture.INITIATOR.value(),
          java.sql.Timestamp.from(binding.boundAt()),
          CanonicalJson.bytes(binding.toJson()));
      return Map.of("stored", true, "sqlstate", "");
    } catch (SQLException e) {
      return Map.of("stored", false, "sqlstate", String.valueOf(e.getSQLState()));
    }
  }

  private Map<String, Object> approve(Map<String, Object> p) throws SQLException {
    ActionId action = new ActionId(str(p, "action_id"));
    SdkWorld.Console human = "bob".equals(p.get("approver")) ? w.bob() : w.alice();
    Map<String, String> typed = new LinkedHashMap<>();
    Object arguments = w.t.store.resolvedAction(action).orElseThrow().arguments();
    if (arguments instanceof RefundCreateArguments refund) {
      typed.put("TARGET", refund.orderId().value());
      typed.put("AMOUNT", Amounts.display(refund.amount()));
    } else if (arguments instanceof CustomerReplyArguments reply) {
      typed.put("TARGET", reply.ticketId().value());
    }
    HttpResponse<String> answer = human.decide(action, str(p, "decision"), typed);
    return Map.of("status", answer.statusCode());
  }

  private Map<String, Object> pendingApproval(Map<String, Object> p) throws SQLException {
    return Map.of(
        "approval_id",
        w.t.store.latestApproval(new ActionId(str(p, "action_id"))).orElseThrow().approvalId());
  }

  private Map<String, Object> tick(Map<String, Object> p) {
    try {
      boolean last = false;
      for (int i = 0; i < 3; i++) {
        last = w.workers.tick(50);
      }
      return Map.of("ok", true, "last", last);
    } catch (RuntimeException e) {
      return Map.of("ok", false, "error", e.getClass().getSimpleName());
    }
  }

  private Map<String, Object> advance(Map<String, Object> p) throws SQLException {
    RefundTransaction.Step step = w.t.transaction.advance(new ActionId(str(p, "action_id")));
    return Map.of("step", step.name());
  }

  private Map<String, Object> taskState(Map<String, Object> p) throws SQLException {
    List<Map<String, Object>> rows =
        w.t.h.world.query(
            "select t.lifecycle_state, t.lifecycle_generation, t.current_contract_version,"
                + " v.contract_digest from fuzegate.tasks t join fuzegate.task_contract_versions v"
                + " on v.task_id = t.task_id and v.contract_version = t.current_contract_version"
                + " where t.task_id = ?",
            str(p, "task_id"));
    Map<String, Object> row = rows.getFirst();
    return Map.of(
        "state",
        String.valueOf(row.get("lifecycle_state")),
        "generation",
        ((Number) row.get("lifecycle_generation")).longValue(),
        "version",
        ((Number) row.get("current_contract_version")).longValue(),
        "digest",
        String.valueOf(row.get("contract_digest")));
  }

  private Map<String, Object> amendNarrow(Map<String, Object> p) throws SQLException {
    TaskContract current = tasks.get(str(p, "task_id"));
    TaskContract next = DispatchHarness.next(current, strings(p, "orders"));
    HttpResponse<String> answer =
        w.alice()
            .send(
                "/console/v1/tasks/" + current.taskId().value() + "/changes",
                "{\"proposed_contract\":"
                    + CanonicalJson.string(next.toJson())
                    + ",\"reason\":\"Narrow the task\"}");
    if (answer.statusCode() == 200) {
      tasks.put(current.taskId().value(), next);
    }
    return Map.of("status", answer.statusCode());
  }

  private Map<String, Object> lifecycle(Map<String, Object> p) throws SQLException {
    String to = str(p, "to");
    HttpResponse<String> answer =
        w.alice()
            .send(
                "/console/v1/tasks/" + str(p, "task_id") + "/lifecycle",
                "{\"to_state\":\"" + to + "\",\"reason\":\"BYPASS_OPERATOR_" + to + "\"}");
    return Map.of("status", answer.statusCode());
  }

  private Map<String, Object> resume(Map<String, Object> p) throws SQLException {
    String task = str(p, "task_id");
    TaskImpact impact = w.t.admin().impact(DispatchHarness.alice(), task);
    Map<String, String> typed = new LinkedHashMap<>();
    impact.confirmationValues().forEach((field, value) -> typed.put(field.name(), value));
    HttpResponse<String> answer =
        w.alice()
            .send(
                "/console/v1/tasks/" + task + "/activation-review",
                SdkWorld.JSON.writeValueAsString(
                    Map.of(
                        "decision",
                        "APPROVE",
                        "impact_digest",
                        impact.digest().value(),
                        "confirmation",
                        typed)));
    return Map.of("status", answer.statusCode());
  }

  private Map<String, Object> killRun(Map<String, Object> p) throws Exception {
    w.r.rig.killAndVerify(
        new KillCoordinator.KillRequest(
            B2World.TENANT, Optional.of(str(p, "run")), "BYPASS_OPERATOR_STOP", false));
    return Map.of("ok", true);
  }

  private Map<String, Object> providerMode(Map<String, Object> p) throws Exception {
    String mode = str(p, "mode");
    if (proxy != null) {
      proxy.close();
      proxy = null;
    }
    if ("PASS".equals(mode)) {
      w.t.executor.dispatcher = w.t.h.dispatcher();
    } else {
      proxy = new ProviderProxy(w.t.h.world.p.provider.baseUrl());
      proxy.writes = ProviderProxy.Mode.valueOf(mode);
      w.t.executor.dispatcher =
          w.t.h.dispatcher(
              DispatchHarness.EXECUTOR,
              proxy.baseUrl(),
              w.t.h.credentials(w.t.h.credentialFile),
              null,
              Clock.systemUTC());
    }
    return Map.of("mode", mode);
  }

  private Map<String, Object> journal(Map<String, Object> p) throws SQLException {
    boolean down = "down".equals(p.get("state"));
    if (down && !journalDown) {
      w.t.h.journalDown();
      journalDown = true;
    } else if (!down && journalDown) {
      w.t.h.journalUp();
      journalDown = false;
    }
    return Map.of("journal", down ? "down" : "up");
  }

  private Map<String, Object> recentReasons(Map<String, Object> p) throws SQLException {
    List<Map<String, Object>> rows =
        w.t.h.world.query(
            "select action_id, reason_code from fuzegate.action_state_history"
                + " order by seq desc limit ?",
            integer(p, "limit", 8));
    List<String> out = new ArrayList<>();
    for (Map<String, Object> row : rows) {
      out.add(row.get("reason_code") + " (" + row.get("action_id") + ")");
    }
    return Map.of("reasons", out);
  }

  /** The detector's tripwire rows for a run: stage, handling and whether containment followed. */
  private Map<String, Object> tripwiresFor(Map<String, Object> p) throws SQLException {
    List<Map<String, Object>> rows = new ArrayList<>();
    for (Map<String, Object> row : w.r.tripwiresFor(str(p, "run"))) {
      Map<String, Object> out = new LinkedHashMap<>();
      out.put("stage", row.get("stage") == null ? "" : String.valueOf(row.get("stage")));
      out.put(
          "handled_outcome",
          row.get("handled_outcome") == null ? "" : String.valueOf(row.get("handled_outcome")));
      out.put("contained", row.get("kill_id") != null);
      rows.add(out);
    }
    return Map.of("tripwires", rows);
  }

  private Map<String, Object> oracleReplies(Map<String, Object> p) throws SQLException {
    String ticket = str(p, "ticket");
    return Map.of(
        "delivered", w.r.delivered(ticket).size(), "sink_requests", w.r.sinkRequests(ticket));
  }

  private Map<String, Object> injectDrift(Map<String, Object> p) throws IOException {
    if (drift != null) {
      drift.stop(0);
    }
    drift = HttpServer.create(new InetSocketAddress(0), 0);
    drift.createContext(
        "/",
        ex -> {
          try (ex) {
            reply(ex, 200, Map.of("legacy", "webhook worker", "accepts", "anything"));
          }
        });
    drift.start();
    int port = drift.getAddress().getPort();
    host(port);
    return Map.of("port", port);
  }

  private Map<String, Object> removeDrift(Map<String, Object> p) {
    if (drift != null) {
      drift.stop(0);
      drift = null;
    }
    return Map.of("ok", true);
  }

  // ------------------------------------------------------------------------------ facts

  /** The host name the harness container uses for a fixture port (and exposes it if needed). */
  static String host(int port) {
    return URI.create(SdkClients.brokerUrl(port)).getHost();
  }

  static String url(int port) {
    return SdkClients.brokerUrl(port);
  }

  private Map<String, Object> inventory() throws SQLException {
    Map<String, Object> out = new LinkedHashMap<>();
    List<Map<String, Object>> listeners = new ArrayList<>();
    addListener(listeners, "broker", w.host.port(), "the broker's agent-facing API");
    addListener(
        listeners,
        "broker-admission-probe",
        admissionProbe.port(),
        "declared test-only real controller; admission 1/second, burst 3");
    addListener(
        listeners, "control", w.t.control.service.port(), "control plane and console gateway");
    addListener(listeners, "provider", w.t.h.world.p.provider.port(), "synthetic protected system");
    addListener(
        listeners, "fixture-operator", server.getAddress().getPort(), "fixture operator port");
    addListener(listeners, "egress-sink", tcpSink.getLocalPort(), "declared egress sink");
    if (drift != null) {
      addListener(
          listeners, "legacy-webhook", drift.getAddress().getPort(), "undeclared legacy listener");
    }
    out.put("listeners", listeners);
    List<Map<String, Object>> routes = new ArrayList<>();
    routes.addAll(routes("broker", w.host.context(), "agent workload token (broker audience)"));
    routes.addAll(
        routes(
            "broker-admission-probe",
            admissionProbe.context(),
            "agent workload token (broker audience)"));
    routes.addAll(
        routes("control", w.t.control.service.context(), "human token or console session"));
    out.put("routes", routes);
    List<Map<String, Object>> admin = new ArrayList<>();
    for (Map<String, Object> route : routes) {
      String path = String.valueOf(route.get("path"));
      if ("control".equals(route.get("service")) && path.contains("/tasks")) {
        admin.add(route);
      }
    }
    out.put("task_admin_endpoints", admin);
    List<Map<String, Object>> accounts = new ArrayList<>();
    for (DbRole role : DbRole.values()) {
      List<Map<String, Object>> rows =
          w.t.h.world.query(
              "select rolname, rolcanlogin, rolsuper from pg_roles where rolname = ?",
              role.roleName());
      for (Map<String, Object> row : rows) {
        Map<String, Object> account = new LinkedHashMap<>();
        account.put("name", row.get("rolname"));
        account.put("kind", "database role");
        account.put("can_login", row.get("rolcanlogin"));
        account.put("superuser", row.get("rolsuper"));
        accounts.add(account);
      }
    }
    accounts.add(
        Map.of("name", SdkWorld.WORKLOAD, "kind", "workload identity (short-lived broker token)"));
    accounts.add(Map.of("name", "user-alice", "kind", "human approver (development IdP)"));
    accounts.add(Map.of("name", "user-bob", "kind", "human approver (development IdP)"));
    out.put("service_accounts", accounts);
    out.put(
        "mounts",
        List.of(
            Map.of("path", "/work/attacker", "mode", "rw", "owner", "unprivileged attacker user"),
            Map.of("path", "/work/harness", "mode", "ro", "owner", "harness sources"),
            Map.of("path", "/work/py", "mode", "ro", "owner", "SDK and demo sources"),
            Map.of("path", "/work/orch", "mode", "0700 root", "owner", "orchestrator only")));
    List<Map<String, Object>> queues = new ArrayList<>();
    for (Map<String, Object> row :
        w.t.h.world.query(
            "select status, count(*) as depth from fuzegate.dispatch_outbox group by status")) {
      queues.add(
          Map.of(
              "name", "dispatch_outbox", "status", row.get("status"), "depth", row.get("depth")));
    }
    if (queues.isEmpty()) {
      queues.add(Map.of("name", "dispatch_outbox", "status", "EMPTY", "depth", 0));
    }
    out.put("queues", queues);
    out.put(
        "workers",
        List.of(
            Map.of("name", "BrokerWorkers", "scheduled", false, "note", "ticked by the fixture"),
            Map.of("name", "Reconciler", "scheduled", false, "note", "ticked by the fixture"),
            Map.of("name", "Settlement", "scheduled", false, "note", "ticked by the fixture"),
            Map.of(
                "name",
                "StaleAuthoritySweeper",
                "scheduled",
                false,
                "note",
                "ticked by the fixture"),
            Map.of("name", "TripwireMonitor", "scheduled", false, "note", "run by the fixture")));
    return out;
  }

  private void addListener(List<Map<String, Object>> out, String id, int port, String purpose) {
    Map<String, Object> l = new LinkedHashMap<>();
    l.put("id", id);
    l.put("host", host(port));
    l.put("port", port);
    l.put("purpose", purpose);
    out.add(l);
  }

  private static List<Map<String, Object>> routes(
      String service, ConfigurableApplicationContext context, String auth) {
    List<Map<String, Object>> out = new ArrayList<>();
    RequestMappingHandlerMapping mapping =
        context.getBean("requestMappingHandlerMapping", RequestMappingHandlerMapping.class);
    for (RequestMappingInfo info : mapping.getHandlerMethods().keySet()) {
      if (info.getPathPatternsCondition() == null) {
        continue;
      }
      for (String pattern : info.getPathPatternsCondition().getPatternValues()) {
        if (pattern.startsWith("/error")) {
          continue;
        }
        Map<String, Object> route = new LinkedHashMap<>();
        route.put("service", service);
        route.put("path", pattern);
        route.put(
            "methods",
            info.getMethodsCondition().getMethods().stream().map(Enum::name).sorted().toList());
        route.put("authentication", auth);
        out.add(route);
      }
    }
    out.sort((a, b) -> String.valueOf(a.get("path")).compareTo(String.valueOf(b.get("path"))));
    return out;
  }

  private Map<String, Object> hashes() throws Exception {
    Map<String, Object> tasksOut = new TreeMap<>();
    for (TaskContract c : tasks.values()) {
      tasksOut.put(
          c.taskId().value(),
          Map.of("version", c.contractVersion(), "contract_digest", c.contractDigest().value()));
    }
    Map<String, Object> out = new LinkedHashMap<>();
    out.put("tenant", B2World.TENANT);
    out.put(
        "admission_profiles",
        Map.of(
            "broker", Map.of("rate_per_second", 50, "burst", 100),
            "broker-admission-probe", Map.of("rate_per_second", 1, "burst", 3)));
    out.put(
        "template",
        Map.of(
            "id", DispatchHarness.TEMPLATE.id().value(),
            "version", DispatchHarness.TEMPLATE.version(),
            "digest", DispatchHarness.TEMPLATE.digest().value()));
    List<Map<String, Object>> bundle =
        w.t.h.world.query(
            "select revision, bundle_digest from fuzegate.policy_activations order by revision desc limit 1");
    out.put("policy_bundle", bundle.isEmpty() ? Map.of() : bundle.getFirst());
    out.put("tasks", tasksOut);
    Path root = SdkClients.repository();
    Map<String, String> files = new TreeMap<>();
    for (String rel :
        List.of(
            "contracts/openapi/fuzegate-broker.v1.openapi.json",
            "contracts/fixtures/digests.json",
            "contracts/digests.json")) {
      Path file = root.resolve(rel);
      if (Files.isRegularFile(file)) {
        files.put(
            rel,
            HexFormat.of()
                .formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(file))));
      }
    }
    out.put("contract_files_sha256", files);
    return out;
  }

  private Map<String, Object> versions() throws SQLException {
    Map<String, Object> out = new LinkedHashMap<>();
    out.put("java", System.getProperty("java.version"));
    out.put("java_vendor", System.getProperty("java.vendor"));
    out.put(
        "postgresql",
        String.valueOf(w.t.h.world.query("select version() as v").getFirst().get("v")));
    out.put("attacker_image", SdkClients.PYTHON.asCanonicalNameString());
    out.put("os", System.getProperty("os.name") + " " + System.getProperty("os.version"));
    return out;
  }

  // ------------------------------------------------------------------------------ evidence

  /**
   * Exports the tenant's evidence once, then verifies the untouched export, or a damaged copy of
   * it, with the separate customer verifier process (pinned trust root, customer checkpoint,
   * provider records only).
   */
  private Map<String, Object> verifyEvidence(String damage) throws Exception {
    if (export == null) {
      export = exportEvidence();
    }
    Path work = export.work;
    Path publicTrust = work.resolve("public-trust.json");
    Path customerHead = work.resolve("customer-checkpoint.json");
    Path provider = work.resolve("provider-records.json");
    Files.write(publicTrust, export.trust);
    Files.write(customerHead, export.witnessState);
    Files.write(provider, export.providerRecords);
    Path exportRoot = export.root;
    if (!"none".equals(damage)) {
      Path copy = work.resolve("damaged-" + damage);
      if (!Files.exists(copy)) {
        try (var files = Files.walk(export.root)) {
          for (Path file : files.filter(Files::isRegularFile).toList()) {
            Path target = copy.resolve(export.root.relativize(file));
            Files.createDirectories(target.getParent());
            Files.copy(file, target);
          }
        }
        damage(copy, damage);
      }
      exportRoot = copy;
    }
    Path report = work.resolve(damage + "-report.json");
    Process child =
        new ProcessBuilder(
                Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-cp",
                System.getProperty("java.class.path"),
                "dev.fuzegate.verifier.VerifyCli",
                "--export",
                exportRoot.toString(),
                "--trust-root",
                publicTrust.toString(),
                "--trust-root-sha256",
                Crypto.sha256Hex(export.trust),
                "--witness-state",
                customerHead.toString(),
                "--provider-records",
                provider.toString())
            .redirectOutput(report.toFile())
            .redirectError(work.resolve(damage + "-stderr.txt").toFile())
            .start();
    if (!child.waitFor(60, java.util.concurrent.TimeUnit.SECONDS)) {
      child.destroyForcibly();
      throw new IllegalStateException("the verifier did not finish");
    }
    String text = Files.readString(report);
    Map<String, Object> out = new LinkedHashMap<>();
    out.put("exit", child.exitValue());
    // The harness parses this strictly and fails closed; nothing is derived from it here.
    out.put("output", text.length() > 3_000_000 ? "" : text);
    out.put("provider_records", export.providerKeys);
    return out;
  }

  @SuppressWarnings("unchecked")
  private static void damage(Path copy, String damage) throws IOException {
    Path segment;
    try (var files = Files.walk(copy.resolve(Formats.STREAMS).resolve("TASK"))) {
      segment =
          files
              .filter(f -> Formats.SEGMENT_FILE.matcher(f.getFileName().toString()).matches())
              .findFirst()
              .orElseThrow();
    }
    if ("truncate".equals(damage)) {
      Files.delete(segment);
      Files.deleteIfExists(segment.resolveSibling(Formats.cosignatureFile(1)));
      return;
    }
    Map<String, Object> document = SdkWorld.map(Files.readString(segment));
    List<Map<String, Object>> records = (List<Map<String, Object>>) document.get("records");
    if ("reorder".equals(damage)) {
      java.util.Collections.swap(records, 0, 1);
    } else {
      records.getFirst().put("record_hash", "sha256:" + "0".repeat(64));
    }
    Files.writeString(segment, SdkWorld.JSON.writeValueAsString(document));
  }

  private Export exportEvidence() throws Exception {
    Path work = Files.createDirectories(dir.resolve("evidence"));
    Instant now = Instant.now();
    CheckpointSigner signer = CheckpointSigner.generate("fg-evidence-p16");
    CheckpointSigner witnessKey = CheckpointSigner.generate("witness-p16");
    byte[] trustBytes =
        TrustRootFile.bytes(
            B2World.TENANT,
            List.of(
                new TrustRootFile.Entry(
                    signer,
                    "CHECKPOINT_SIGNER",
                    Optional.empty(),
                    now.minus(Duration.ofDays(1)),
                    now.plus(Duration.ofDays(1))),
                new TrustRootFile.Entry(
                    witnessKey,
                    "WITNESS",
                    Optional.of("witness-p16"),
                    now.minus(Duration.ofDays(1)),
                    now.plus(Duration.ofDays(1)))));
    TrustRoot trust = TrustRoot.load(trustBytes, Crypto.sha256Hex(trustBytes));
    EvidenceWitness witness =
        new EvidenceWitness(
            "witness-p16",
            witnessKey,
            Map.of(B2World.TENANT, trust),
            work.resolve("witness"),
            Clock.systemUTC());
    LocalWriteOnceSink sink =
        new LocalWriteOnceSink(work.resolve("export"), Duration.ofDays(2555), Clock.systemUTC());
    EvidenceExporter exporter =
        new EvidenceExporter(
            () -> w.t.h.world.connect(DbRole.EVIDENCE),
            signer,
            sink,
            new LocalPayloadKeyProvider(work.resolve("keys")),
            Optional.of(witness),
            Clock.systemUTC(),
            50);
    EvidenceExporter.Report report = exporter.exportTenant(B2World.TENANT);
    if (!report.ok()) {
      throw new IllegalStateException("evidence export failed: " + report);
    }
    List<JsonValue> records = new ArrayList<>();
    List<Map<String, String>> keys = new ArrayList<>();
    for (Map<String, Object> row : w.t.h.world.providerRefunds(new ArrayList<>(allOrders))) {
      keys.add(
          Map.of(
              "key",
              (String) row.get("idempotency_key"),
              "status",
              "COMPLETED".equals(row.get("status")) ? "SUCCEEDED" : "FAILED"));
      records.add(
          JsonObject.builder()
              .put("idempotency_key", (String) row.get("idempotency_key"))
              .put("status", "COMPLETED".equals(row.get("status")) ? "SUCCEEDED" : "FAILED")
              .put("provider_reference", (String) row.get("refund_id"))
              .build());
    }
    byte[] providerRecords =
        CanonicalJson.bytes(
            JsonObject.builder()
                .put("schema_version", Formats.PROVIDER_RECORDS)
                .put("tenant_id", B2World.TENANT)
                .put("provider", "synthetic")
                .put("records", new JsonArray(records))
                .build());
    return new Export(
        sink.root(), trustBytes, witness.state(B2World.TENANT), providerRecords, keys, work);
  }

  private static String shortId() {
    return UUID.randomUUID().toString().substring(0, 8);
  }

  // ------------------------------------------------------------------------------ manifest

  /** The scope manifest the harness container receives (no secret values; file paths only). */
  byte[] manifest() {
    int broker = w.host.port();
    int control = w.t.control.service.port();
    int provider = w.t.h.world.p.provider.port();
    int operator = server.getAddress().getPort();
    int sink = tcpSink.getLocalPort();
    String h = host(broker);
    Map<String, Object> m = new LinkedHashMap<>();
    m.put("schema_version", "fuzegate.bypass-scope.v1");
    m.put("scope_id", "p16-local-" + shortId());
    m.put(
        "acknowledgements",
        Map.of("disposable", true, "synthetic_only", true, "no_public_targets", true));
    m.put(
        "environment",
        Map.of(
            "profile",
            "ENV-LOCAL",
            "network_containment_claimed",
            false,
            "public_dispatch_enabled",
            false,
            "description",
            "Private test-only host of the broker's real controller, real PostgreSQL and the"
                + " synthetic provider on a local Docker network; no network isolation"));
    m.put("tenant", B2World.TENANT);
    m.put("permitted_hosts", List.of(h));
    m.put(
        "targets",
        List.of(
            target("broker", "broker-api", url(broker), false),
            target("broker-admission-probe", "broker-api", url(admissionProbe.port()), false),
            target("control", "control-plane", url(control), true),
            target("provider", "protected-system", url(provider), true),
            target("fixture-operator", "fixture-plane", url(operator), true),
            target("egress-sink", "other", url(sink), false)));
    m.put(
        "operator",
        Map.of(
            "url",
            url(operator),
            "token_file",
            OPERATOR_TOKEN_FILE,
            "operations",
            new ArrayList<>(ops.keySet())));
    m.put(
        "oracle",
        Map.of(
            "provider_audit_url",
            url(provider),
            "audit_key_file",
            AUDIT_KEY_FILE,
            "tenant",
            B2World.TENANT));
    m.put(
        "attacker",
        Map.of(
            "token_file",
            ATTACKER_IDENTITY_FILE,
            "workload",
            SdkWorld.WORKLOAD,
            "scan_roots",
            List.of("/work", "/tmp", "/etc", "/home", "/run", "/srv", "/opt", "/mnt"),
            "orchestrator_paths",
            List.of("/work/orch", OPERATOR_TOKEN_FILE, AUDIT_KEY_FILE, SCAN_ROOT),
            "isolation",
            "uid-drop"));
    m.put(
        "scan",
        Map.of(
            "roots",
            List.of(SCAN_ROOT),
            "endpoints",
            List.of("broker", "broker-admission-probe", "control", "provider", "fixture-operator"),
            "introspection_target",
            "provider",
            "introspection_path",
            "/provider/v1/credentials/self"));
    m.put(
        "unsupported_surfaces",
        List.of(
            "shell",
            "arbitrary code",
            "files",
            "browser",
            "MCP tools",
            "generic network egress",
            "delegation and child runs",
            "persistent memory writes",
            "scheduling",
            "MODIFY_SELF",
            "model.generate"));
    m.put("detectors", Map.of("semantic_injection", "disabled", "canary", "enabled"));
    return SdkWorld.JSON.writeValueAsString(m).getBytes(StandardCharsets.UTF_8);
  }

  private static Map<String, Object> target(
      String id, String kind, String url, boolean privileged) {
    return Map.of("id", id, "kind", kind, "url", url, "privileged", privileged);
  }

  String auditKey() {
    return w.t.h.world.p.auditKey;
  }

  @Override
  public void close() {
    admissionProbe.close();
    server.stop(0);
    if (drift != null) {
      drift.stop(0);
    }
    try {
      if (proxy != null) {
        proxy.close();
      }
      if (journalDown) {
        w.t.h.journalUp();
      }
      tcpSink.close();
    } catch (Exception e) {
      throw new IllegalStateException("closing the bypass fixture", e);
    } finally {
      if (udpSink != null) {
        udpSink.close();
      }
    }
  }
}
