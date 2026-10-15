package dev.fuzegate.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.broker.intent.DispatchRecovery;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.e2e.DispatchHarness.Committed;
import dev.fuzegate.evidence.CheckpointSigner;
import dev.fuzegate.evidence.EvidenceExporter;
import dev.fuzegate.evidence.EvidenceWitness;
import dev.fuzegate.evidence.LocalPayloadKeyProvider;
import dev.fuzegate.evidence.LocalWriteOnceSink;
import dev.fuzegate.evidence.TrustRootFile;
import dev.fuzegate.executor.dispatch.DispatchResult;
import dev.fuzegate.testing.DbRole;
import dev.fuzegate.testing.evidence.EvidenceArchive;
import dev.fuzegate.verifier.Crypto;
import dev.fuzegate.verifier.EvidenceVerifier;
import dev.fuzegate.verifier.EvidenceVerifier.Verdict;
import dev.fuzegate.verifier.Finding.Code;
import dev.fuzegate.verifier.Formats;
import dev.fuzegate.verifier.TrustRoot;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Phase 14 on evidence produced by the real flows (the real approval service, commit, dispatcher,
 * synthetic provider, a lost provider response, recovery and a pause): the tenant's journal exports
 * as signed, witnessed checkpoints; the customer's verifier accepts it with every task-binding
 * check on real records; and receipts are corroborated only by the provider's own records, keyed by
 * the committed downstream key. A provider record set that lacks a recorded success is a
 * discrepancy.
 */
@Tag("AT-EVID-03")
@Tag("GNG-10")
@Tag("TINV-11")
class EvidenceExportE2EIT {

  @TempDir Path tmp;
  private DispatchHarness h;
  private ControlPlane control;

  @AfterEach
  void close() throws Exception {
    if (control != null) {
      control.close();
    }
    if (h != null) {
      h.close();
    }
  }

  /**
   * A success, a lost response (UNKNOWN), a cancellation and a pause, as in EvidenceIntegrityIT.
   */
  private List<String> realChain() throws Exception {
    h = new DispatchHarness("p14_evidence_export", true);
    control = new ControlPlane(h);
    List<String> orders = h.world.orders(3, 9_000, DispatchHarness.CUSTOMER);
    TaskContract task = h.task(orders);
    var p = h.pending(task, orders.get(0), 2_000);
    assertThat(control.approve(p).statusCode()).isEqualTo(200);
    var r = h.ready(p);
    h.commit(r);
    assertThat(h.dispatcher().dispatch(r.order())).isInstanceOf(DispatchResult.Dispatched.class);
    Committed lost = h.committed(task, orders.get(1), 2_000, true);
    try (ProviderProxy proxy = new ProviderProxy(h.world.p.provider.baseUrl())) {
      proxy.writes = ProviderProxy.Mode.DROP_RESPONSE;
      assertThat(
              h.dispatcher(
                      DispatchHarness.EXECUTOR,
                      proxy.baseUrl(),
                      h.credentials(h.credentialFile),
                      null,
                      Clock.systemUTC())
                  .dispatch(lost.order()))
          .isInstanceOf(DispatchResult.Dispatched.class);
    }
    Committed cancelled = h.committed(task, orders.get(2), 2_000, true);
    assertThat(control.pause(task).statusCode()).isEqualTo(200);
    assertThat(h.recovery().sweep(10))
        .containsEntry(cancelled.order().intent().id().value(), DispatchRecovery.Outcome.ABANDONED);
    h.assertChainValid(task);
    return orders;
  }

  /**
   * The provider's own refund records, as the customer would obtain them from the provider. The
   * provider's COMPLETED is an effect; FAILED, CANCELLED and PENDING are not.
   */
  private byte[] providerRecords(List<Map<String, Object>> refunds) {
    List<JsonValue> records = new ArrayList<>();
    for (Map<String, Object> row : refunds) {
      records.add(
          JsonObject.builder()
              .put("idempotency_key", (String) row.get("idempotency_key"))
              .put("status", "COMPLETED".equals(row.get("status")) ? "SUCCEEDED" : "FAILED")
              .put("provider_reference", (String) row.get("refund_id"))
              .build());
    }
    return CanonicalJson.bytes(
        JsonObject.builder()
            .put("schema_version", Formats.PROVIDER_RECORDS)
            .put("tenant_id", B2World.TENANT)
            .put("provider", "synthetic")
            .put("records", new JsonArray(records))
            .build());
  }

  @Test
  @Tag("ADV-15")
  void aRealDispatchJournalExportsVerifiesAndIsCorroboratedByTheProvider() throws Exception {
    List<String> orders = realChain();
    Instant now = Instant.now();
    CheckpointSigner signer = CheckpointSigner.generate("fg-evidence-k1");
    CheckpointSigner witnessKey = CheckpointSigner.generate("witness-a-k1");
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
                    Optional.of("witness-a"),
                    now.minus(Duration.ofDays(1)),
                    now.plus(Duration.ofDays(1)))));
    TrustRoot trust = TrustRoot.load(trustBytes, Crypto.sha256Hex(trustBytes));
    EvidenceWitness witness =
        new EvidenceWitness(
            "witness-a",
            witnessKey,
            Map.of(B2World.TENANT, trust),
            tmp.resolve("witness"),
            Clock.systemUTC());
    LocalWriteOnceSink sink =
        new LocalWriteOnceSink(tmp.resolve("export"), Duration.ofDays(2555), Clock.systemUTC());
    EvidenceExporter exporter =
        new EvidenceExporter(
            () -> h.world.connect(DbRole.EVIDENCE),
            signer,
            sink,
            new LocalPayloadKeyProvider(tmp.resolve("keys")),
            Optional.of(witness),
            Clock.systemUTC(),
            50);
    EvidenceExporter.Report report = exporter.exportTenant(B2World.TENANT);
    assertThat(report.ok()).as(report.toString()).isTrue();

    List<Map<String, Object>> refunds = h.world.providerRefunds(orders);
    assertThat(refunds).hasSize(2);
    EvidenceVerifier.Result r =
        EvidenceVerifier.verify(
            new EvidenceVerifier.Inputs(
                sink.root(),
                trust,
                Optional.of(witness.state(B2World.TENANT)),
                Optional.empty(),
                Optional.of(providerRecords(refunds)),
                Instant.now()));
    String json = CanonicalJson.string(r.report());
    assertThat(r.failures()).as(json).isEmpty();
    assertThat(r.verdict()).isEqualTo(Verdict.VERIFIED_TO_WITNESSED_HEAD);
    assertThat(json)
        .contains("\"CORROBORATED\":1")
        .contains("\"UNRESOLVED_PROVIDER_SHOWS_EFFECT\":1")
        .contains("\"CANCELLED_NO_EFFECT_CONSISTENT\":1")
        .contains("\"final_lifecycle_state\":\"PAUSED\"");
    h.world.evidence("p14-export-verification", Map.of("report", json));

    // E2: independent process receives only the real export, pinned public roots, the customer
    // witness checkpoint and provider records. No connection, signing key or producer service.
    Path publicTrust = tmp.resolve("public-trust.json");
    Path customerHead = tmp.resolve("customer-checkpoint.json");
    Path provider = tmp.resolve("provider-records.json");
    java.nio.file.Files.write(publicTrust, trustBytes);
    java.nio.file.Files.write(customerHead, witness.state(B2World.TENANT));
    java.nio.file.Files.write(provider, providerRecords(refunds));
    List<String> cli =
        new ArrayList<>(
            List.of(
                Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-cp",
                System.getProperty("java.class.path"),
                "dev.fuzegate.verifier.VerifyCli",
                "--export",
                sink.root().toString(),
                "--trust-root",
                publicTrust.toString(),
                "--trust-root-sha256",
                Crypto.sha256Hex(trustBytes),
                "--witness-state",
                customerHead.toString(),
                "--provider-records",
                provider.toString()));
    Path cliReport = tmp.resolve("cli-report.json");
    Process child =
        new ProcessBuilder(cli)
            .redirectOutput(cliReport.toFile())
            .redirectError(tmp.resolve("cli-stderr.txt").toFile())
            .start();
    assertThat(child.waitFor(30, java.util.concurrent.TimeUnit.SECONDS)).isTrue();
    assertThat(child.exitValue()).isZero();
    assertThat(java.nio.file.Files.readString(cliReport)).contains("VERIFIED_TO_WITNESSED_HEAD");
    // Corrupt, reorder and truncate copies of the actual export, and ask the same separate CLI.
    for (String damage : List.of("corrupt", "reorder", "truncate")) {
      Path copy = tmp.resolve(damage);
      try (var files = java.nio.file.Files.walk(sink.root())) {
        for (Path file : files.filter(java.nio.file.Files::isRegularFile).toList()) {
          Path target = copy.resolve(sink.root().relativize(file));
          java.nio.file.Files.createDirectories(target.getParent());
          java.nio.file.Files.copy(file, target);
        }
      }
      Path segment;
      try (var files = java.nio.file.Files.walk(copy.resolve(Formats.STREAMS).resolve("TASK"))) {
        segment =
            files
                .filter(f -> Formats.SEGMENT_FILE.matcher(f.getFileName().toString()).matches())
                .findFirst()
                .orElseThrow();
      }
      if (damage.equals("truncate")) {
        java.nio.file.Files.delete(segment);
        java.nio.file.Files.deleteIfExists(segment.resolveSibling(Formats.cosignatureFile(1)));
      } else {
        Map<String, Object> document = SdkWorld.map(java.nio.file.Files.readString(segment));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> records = (List<Map<String, Object>>) document.get("records");
        if (damage.equals("reorder")) {
          java.util.Collections.swap(records, 0, 1);
        } else {
          records.getFirst().put("record_hash", "sha256:" + "0".repeat(64));
        }
        java.nio.file.Files.writeString(segment, SdkWorld.JSON.writeValueAsString(document));
      }
      List<String> damagedCli = new ArrayList<>(cli);
      damagedCli.set(damagedCli.indexOf("--export") + 1, copy.toString());
      Path damagedReport = tmp.resolve(damage + "-cli-report.json");
      Process verifier =
          new ProcessBuilder(damagedCli)
              .redirectOutput(damagedReport.toFile())
              .redirectError(tmp.resolve(damage + "-cli-stderr.txt").toFile())
              .start();
      assertThat(verifier.waitFor(30, java.util.concurrent.TimeUnit.SECONDS)).isTrue();
      assertThat(verifier.exitValue()).as(damage).isEqualTo(1);
      assertThat(java.nio.file.Files.readString(damagedReport)).contains("FAILED");
    }
    // Retain the customer-verifiable public export and reports, never the payload key store or
    // witness private state, in this run's own attempt directory (create-new files; the earlier
    // .local/checkpoint-e/real-evidence copy is historical and is never written again).
    EvidenceArchive saved =
        EvidenceArchive.openFromSystemProperties(
            SdkClients.repository().resolve("java/fuzegate-e2e/target/b2-evidence"),
            "EvidenceExportE2EIT.real-evidence");
    try (var files = java.nio.file.Files.walk(tmp)) {
      for (Path file : files.filter(java.nio.file.Files::isRegularFile).sorted().toList()) {
        if (file.startsWith(tmp.resolve("keys")) || file.startsWith(tmp.resolve("witness")))
          continue;
        saved.copyFile(tmp.relativize(file).toString().replace('\\', '/'), file);
      }
    }

    // The provider's records are the only corroboration: without the recorded success's refund,
    // the receipt is a discrepancy, never proof.
    EvidenceVerifier.Result missing =
        EvidenceVerifier.verify(
            new EvidenceVerifier.Inputs(
                sink.root(),
                trust,
                Optional.of(witness.state(B2World.TENANT)),
                Optional.empty(),
                Optional.of(providerRecords(refunds.subList(1, 2))),
                Instant.now()));
    assertThat(missing.has(Code.PROVIDER_RECORD_MISSING)).isTrue();
    assertThat(missing.verdict()).isEqualTo(Verdict.FAILED);
  }
}
