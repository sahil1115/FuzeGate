package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import com.github.dockerjava.api.model.Bind;
import com.github.dockerjava.api.model.Volume;
import com.sun.net.httpserver.HttpServer;
import dev.fuzegate.contracts.action.ActionProposal;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.IdempotencyKey;
import dev.fuzegate.contracts.model.RequestId;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.domain.task.admin.TaskFixture;
import dev.fuzegate.testing.DevIdentityProvider.Claims;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.utility.MountableFile;

/** Private test-only orchestration. No fixture route is registered in any product service. */
@Tag("AT-APPR-01")
@Tag("AT-TASK-30")
class CheckpointEBrowserIT {
  private static final String ORIGIN = "http://127.0.0.1:4173";
  private static final String HOSTILE =
      "<script>globalThis.hostileExecuted=true</script><img src=https://attacker.invalid/x>"
          + " <a href=https://attacker.invalid/steal>approve</a>";

  @Test
  void chromiumUsesRealJavaAuthorizationAndIndependentProviderRecords() throws Exception {
    boolean rerun = Boolean.getBoolean("fuzegate.checkpoint.e.rerun");
    boolean essential = Boolean.getBoolean("fuzegate.post17.browser");
    Path output = SdkClients.repository().resolve(".local/checkpoint-e/browser");
    Files.createDirectories(output);
    try (SdkWorld w = new SdkWorld("checkpoint_e_browser", ORIGIN)) {
      var db = w.t.h.world;
      // Synthetic identity mapping only; all decisions still pass the real control services.
      for (String[] human :
          new String[][] {
            {"carol", "user-carol", B2World.TENANT},
            {"initiator", TaskFixture.INITIATOR.value(), B2World.TENANT},
            {"dave", "user-dave", "tenant-globex"},
            {"bob", "user-bob", B2World.TENANT}
          }) {
        db.owner(
            "insert into fuzegate.principals (tenant_id, principal_id, status)"
                + " values (?, ?, 'ACTIVE') on conflict do nothing",
            human[2],
            human[1]);
        db.owner(
            "insert into fuzegate.human_identities (issuer, subject, tenant_id, principal_id, status)"
                + " values (?, ?, ?, ?, 'ACTIVE') on conflict do nothing",
            w.t.control.idp.issuer(),
            "idp-" + human[0],
            human[2],
            human[1]);
      }
      for (String approver : List.of("user-bob", TaskFixture.INITIATOR.value())) {
        db.owner(
            "insert into fuzegate.control_roles (tenant_id, principal_id, role, operation)"
                + " values (?, ?, 'ACTION_APPROVER', 'refund.create') on conflict do nothing",
            B2World.TENANT,
            approver);
      }
      w.t.aliceActivates();
      // Carol has company operation authority but no task activation/review role.
      for (String operation : List.of("refund.create", "support.read")) {
        db.owner(
            "insert into fuzegate.principal_operation_grants (tenant_id, principal_id, operation)"
                + " values (?, 'user-carol', ?) on conflict do nothing",
            B2World.TENANT,
            operation);
      }
      List<String> orders = w.t.orders(8, 10_000);
      TaskContract task = w.t.task(orders);
      Map<String, ActionId> actions = new LinkedHashMap<>();
      Map<String, Object> cases = new LinkedHashMap<>();
      String[] names = {"permit", "role", "self", "dual", "tamper", "tenant", "unknown", "stale"};
      for (int i = 0; i < names.length; i++) {
        String name = names[i];
        long minor =
            name.equals("dual") || name.equals("self")
                ? 7_500
                : name.equals("permit") || name.equals("unknown") ? 2_500 : 1_000;
        ActionProposal proposal =
            new ActionProposal(
                new RequestId("req-e-" + name),
                new IdempotencyKey("idem-e-" + name),
                Optional.of(task.taskId()),
                RefundWorker.refund(orders.get(i), minor),
                Optional.of(HOSTILE));
        var proposed = w.t.transaction.propose(TransactionHarness.run(), proposal);
        assertThat(proposed.status()).isEqualTo(202);
        ActionId action = proposed.action().orElseThrow();
        actions.put(name, action);
        cases.put(
            name,
            Map.of(
                "approval",
                w.t.store.latestApproval(action).orElseThrow().approvalId(),
                "action",
                action.value(),
                "order",
                orders.get(i),
                "amount",
                minor == 7_500 ? "75.00 USD" : minor == 2_500 ? "25.00 USD" : "10.00 USD"));
      }
      Map<String, String> tokens = new LinkedHashMap<>();
      for (String human : List.of("alice", "bob", "carol", "initiator", "dave")) {
        tokens.put(human, w.t.control.idp.token("idp-" + human));
      }
      // The proposed amendment removes one exact order; it is submitted through the console API.
      Map<String, Object> narrower =
          new LinkedHashMap<>(
              SdkWorld.map(
                  dev.fuzegate.contracts.json.CanonicalJson.string(
                      DispatchHarness.next(task, orders.subList(0, 7)).toJson())));
      byte[] fixture =
          SdkWorld.JSON.writeValueAsBytes(
              Map.of(
                  "tokens",
                  tokens,
                  "cases",
                  cases,
                  "task",
                  task.taskId().value(),
                  "narrower",
                  narrower,
                  "hostile",
                  HOSTILE));
      HttpServer hooks = HttpServer.create(new InetSocketAddress("0.0.0.0", 0), 0);
      hooks.createContext(
          "/advance",
          exchange -> {
            try {
              String name = exchange.getRequestURI().getQuery();
              if (!exchange.getRequestMethod().equals("POST") || !actions.containsKey(name)) {
                exchange.sendResponseHeaders(404, -1);
                return;
              }
              if (name.equals("unknown")) {
                try (ProviderProxy proxy = new ProviderProxy(db.p.provider.baseUrl())) {
                  proxy.writes = ProviderProxy.Mode.DROP_RESPONSE;
                  w.t.executor.dispatcher =
                      w.t.h.dispatcher(
                          DispatchHarness.EXECUTOR,
                          proxy.baseUrl(),
                          w.t.h.credentials(w.t.h.credentialFile),
                          null,
                          Clock.systemUTC());
                  w.t.transaction.advance(actions.get(name));
                } finally {
                  w.t.executor.dispatcher = w.t.h.dispatcher();
                }
              } else {
                w.t.transaction.advance(actions.get(name));
              }
              byte[] bytes =
                  SdkWorld.JSON.writeValueAsBytes(
                      Map.of(
                          "state",
                          w.t.state(actions.get(name)),
                          "effects",
                          w.t.providerRefunds(
                              (String) ((Map<?, ?>) cases.get(name)).get("order"))));
              exchange.getResponseHeaders().set("Content-Type", "application/json");
              exchange.sendResponseHeaders(200, bytes.length);
              exchange.getResponseBody().write(bytes);
            } catch (Exception e) {
              exchange.sendResponseHeaders(500, -1);
            } finally {
              exchange.close();
            }
          });
      hooks.createContext(
          "/expired",
          exchange -> {
            Claims claims = new Claims().subject("idp-alice");
            claims.expiresAt = Instant.now().plusSeconds(5);
            byte[] bytes = w.t.control.idp.token(claims).getBytes(StandardCharsets.US_ASCII);
            exchange.sendResponseHeaders(200, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
          });
      hooks.start();
      int browserExit;
      if (rerun) {
        // Backend control fixtures for the focused rerun: repeat no browser test bodies.
        // All votes use the real human control API and all effects use the existing fixed hook.
        for (String name : List.of("permit", "dual", "unknown")) {
          assertThat(w.t.approve(actions.get(name)).statusCode()).isEqualTo(200);
          if (name.equals("dual")) {
            String id = w.t.store.latestApproval(actions.get(name)).orElseThrow().approvalId();
            String token = w.t.control.idp.token("idp-bob");
            var view = w.t.control.get("/control/v1/approvals/" + id, token);
            assertThat(view.statusCode()).isEqualTo(200);
            String digest = (String) SdkWorld.map(view.body()).get("trusted_preview_digest");
            var c = (Map<?, ?>) cases.get(name);
            String decision =
                SdkWorld.JSON.writeValueAsString(
                    Map.of(
                        "decision",
                        "APPROVE",
                        "preview_digest",
                        digest,
                        "confirmation",
                        Map.of("TARGET", c.get("order"), "AMOUNT", c.get("amount"))));
            assertThat(
                    w.t
                        .control
                        .post("/control/v1/approvals/" + id + "/decision", token, decision)
                        .statusCode())
                .isEqualTo(200);
          }
          var response =
              w.send(
                  java.net.http.HttpRequest.newBuilder(
                          java.net.URI.create(
                              "http://127.0.0.1:"
                                  + hooks.getAddress().getPort()
                                  + "/advance?"
                                  + name))
                      .POST(java.net.http.HttpRequest.BodyPublishers.noBody()));
          assertThat(response.statusCode()).isEqualTo(200);
        }
      }
      try (GenericContainer<?> browser =
          new GenericContainer<>(SdkClients.NODE)
              .withCommand("sleep", "infinity")
              .withCreateContainerCmdModifier(
                  cmd ->
                      cmd.getHostConfig()
                          .withBinds(
                              new Bind(
                                  "fuzegate-console-node-modules",
                                  new Volume("/console/node_modules"))))
              .withCopyFileToContainer(
                  MountableFile.forHostPath(SdkClients.repository().resolve("typescript/console")),
                  "/console")
              .withEnv("CI", "1")
              .withEnv("FUZEGATE_E_RERUN", Boolean.toString(rerun))
              .withEnv("FUZEGATE_POST17_BROWSER", Boolean.toString(essential))
              .withEnv("FUZEGATE_CONTROL_URL", SdkClients.brokerUrl(w.t.control.service.port()))
              .withEnv("FUZEGATE_E_HOOKS", SdkClients.brokerUrl(hooks.getAddress().getPort()))) {
        browser.start();
        browser.copyFileToContainer(
            org.testcontainers.images.builder.Transferable.of(fixture, 0400), "/fixture.json");
        var result =
            browser.execInContainer(
                "sh",
                "-c",
                "cd /console && npx --no-install playwright test --config=playwright.java.config.ts --retries=0");
        Files.writeString(output.resolve("runner.log"), result.getStdout() + result.getStderr());
        browser.copyFileFromContainer(
            "/console/test-results/checkpoint-e2.xml", output.resolve("playwright.xml").toString());
        browserExit = result.getExitCode();
      } finally {
        hooks.stop(0);
      }
      // Browser answers cannot establish containment: inspect the independent database.
      var effects = db.providerRefunds(orders);
      assertThat(effects).hasSize(3);
      assertThat(effects.stream().map(e -> ((Number) e.get("amount_minor")).longValue()).toList())
          .containsExactlyInAnyOrder(2_500L, 7_500L, 2_500L);
      assertThat(effects.stream().map(e -> e.get("order_id")).toList())
          .containsExactlyInAnyOrder(orders.get(0), orders.get(3), orders.get(6));
      // Recipient is checked against the independent provider's immutable payment relationship.
      try (var connection =
              java.sql.DriverManager.getConnection(
                  db.p.db.jdbcUrl(dev.fuzegate.testing.PostgresFixture.PROVIDER_DATABASE),
                  dev.fuzegate.testing.PostgresFixture.PROVIDER_ROLE,
                  db.p.db.providerPassword());
          var statement =
              connection.prepareStatement(
                  "select customer_id, payment_id from provider.orders where order_id = ?")) {
        for (Map<String, Object> effect : effects) {
          statement.setString(1, (String) effect.get("order_id"));
          try (var row = statement.executeQuery()) {
            assertThat(row.next()).isTrue();
            assertThat(row.getString("customer_id")).isEqualTo(DispatchHarness.CUSTOMER);
            assertThat(row.getString("payment_id")).isEqualTo(effect.get("payment_id"));
          }
        }
      }
      assertThat(w.t.state(actions.get("unknown"))).isEqualTo("UNKNOWN");
      Files.writeString(
          output.resolve("provider-effects.json"), SdkWorld.JSON.writeValueAsString(effects));
      assertThat(browserExit).as("See .local/checkpoint-e/browser/runner.log").isZero();
    }
  }
}
