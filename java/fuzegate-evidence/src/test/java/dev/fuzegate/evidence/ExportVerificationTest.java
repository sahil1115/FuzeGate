package dev.fuzegate.evidence;

import static dev.fuzegate.evidence.Chains.map;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
import dev.fuzegate.verifier.Crypto;
import dev.fuzegate.verifier.EvidenceVerifier;
import dev.fuzegate.verifier.EvidenceVerifier.Verdict;
import dev.fuzegate.verifier.Finding.Code;
import dev.fuzegate.verifier.Formats;
import dev.fuzegate.verifier.TrustRoot;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The customer's independent verifier against exports produced by the Phase 14 producer (signed
 * checkpoints, the witness, sealed payloads) over synthetic streams: legitimate exports verify, and
 * every corruption, forgery, truncation and task-binding inconsistency is reported as a failure,
 * while the limits (valid prefix, witness lag, exporter-attested scope) are reported honestly.
 */
@Tag("AT-EVID-03")
@Tag("GNG-10")
class ExportVerificationTest {

  @TempDir Path tmp;
  private Rig rig;
  private final Chains.Stream task = Chains.standardTask();
  private final Chains.Stream tenant = Chains.tenantStream();

  @BeforeEach
  void setUp() {
    rig = new Rig(tmp);
  }

  private Path legitimate(String dir) {
    rig.export(dir, task, Rig.ALL, 5, 11);
    return rig.export(dir, tenant, Rig.ALL, 1);
  }

  private static JsonValue record(Chains.Stream s, long seq) {
    return s.records.get((int) seq - 1).toExport();
  }

  @Test
  @Tag("TINV-11")
  void aLegitimateWitnessedExportVerifiesToTheWitnessedHead() {
    Path export = legitimate("ok");
    EvidenceVerifier.Result r = rig.verify(export, Optional.of(rig.witnessState()));
    assertThat(r.failures()).isEmpty();
    assertThat(r.verdict()).isEqualTo(Verdict.VERIFIED_TO_WITNESSED_HEAD);
    assertThat(r.verdict().exitCode()).isZero();
    String report = CanonicalJson.string(r.report());
    assertThat(report)
        .contains("\"final_lifecycle_state\":\"PAUSED\"")
        .contains("\"effect_records\":4")
        .contains("\"scope_sources\":[\"EXPORTER_ATTESTED\"]")
        .contains("not matched to the contract digest")
        .contains("\"provider_records\":\"NOT_SUPPLIED\"")
        .contains("RECORDED_SUCCESS_NOT_CORROBORATED")
        .contains("\"lag_checkpoints\":0")
        .contains("anything never recorded is not covered");
    // The report carries digests and codes, never the sensitive objective.
    assertThat(report).doesNotContain(Chains.CONTRACT.objective());
  }

  @Test
  void aModifiedRecordIsDetected() {
    Path export = legitimate("modified");
    Rig.edit(
        export,
        task,
        1,
        seg ->
            Rig.records(
                seg,
                rs -> {
                  JsonObject r = (JsonObject) rs.get(2);
                  String body = ((JsonString) r.get("body").orElseThrow()).value();
                  rs.set(
                      2,
                      Rig.with(
                          r, "body", new JsonString(body.replace("\"ACTIVE\"", "\"PAUSED\""))));
                  return rs;
                }));
    EvidenceVerifier.Result r = rig.verify(export, Optional.of(rig.witnessState()));
    assertThat(r.verdict()).isEqualTo(Verdict.FAILED);
    assertThat(r.has(Code.HASH_MISMATCH)).isTrue();
  }

  @Test
  @Tag("ADV-15")
  void aConsistentRewriteWithRecomputedHashesBreaksTheSignedBatch() {
    Path export = legitimate("rewrite");
    Chains.Stream forged = task.rewritten(5, map("provider_idempotency_key", "fg-key-evil"));
    Rig.edit(
        export,
        task,
        1,
        seg ->
            Rig.records(
                seg,
                rs ->
                    new ArrayList<>(
                        List.of(
                            record(forged, 1),
                            record(forged, 2),
                            record(forged, 3),
                            record(forged, 4),
                            record(forged, 5)))));
    EvidenceVerifier.Result r = rig.verify(export, Optional.of(rig.witnessState()));
    // The chain alone would verify; the signed batch digest does not.
    assertThat(r.has(Code.RECORDS_DIGEST_MISMATCH)).isTrue();
    assertThat(r.verdict()).isEqualTo(Verdict.FAILED);
  }

  @Test
  @Tag("ADV-15")
  void reorderedMissingAndDuplicatedRecordsAreDetected() {
    Path base = legitimate("base");
    Path reordered = rig.copy(base, "reordered");
    Rig.edit(
        reordered,
        task,
        1,
        seg ->
            Rig.records(
                seg,
                rs -> {
                  JsonValue a = rs.get(1);
                  rs.set(1, rs.get(2));
                  rs.set(2, a);
                  return rs;
                }));
    assertThat(rig.verify(reordered, Optional.of(rig.witnessState())).has(Code.REORDERED)).isTrue();

    Path gap = rig.copy(base, "gap");
    Rig.edit(
        gap,
        task,
        1,
        seg ->
            Rig.records(
                seg,
                rs -> {
                  rs.remove(2);
                  return rs;
                }));
    assertThat(rig.verify(gap, Optional.of(rig.witnessState())).has(Code.SEQUENCE_GAP)).isTrue();

    Path duplicate = rig.copy(base, "duplicate");
    Rig.edit(
        duplicate,
        task,
        1,
        seg ->
            Rig.records(
                seg,
                rs -> {
                  rs.add(2, rs.get(1));
                  return rs;
                }));
    assertThat(rig.verify(duplicate, Optional.of(rig.witnessState())).has(Code.DUPLICATE_SEQUENCE))
        .isTrue();
  }

  @Test
  void anInvalidSignatureIsDetected() {
    Path export = legitimate("signature");
    Rig.edit(
        export,
        task,
        1,
        seg -> {
          JsonObject cp = (JsonObject) seg.get("checkpoint").orElseThrow();
          return Rig.with(
              seg, "checkpoint", Rig.with(cp, "issued_at", new JsonString("2026-09-29T09:59:00Z")));
        });
    EvidenceVerifier.Result r = rig.verify(export, Optional.of(rig.witnessState()));
    assertThat(r.has(Code.SIGNATURE_INVALID)).isTrue();
  }

  @Test
  void anotherTenantsExportIsRejected() {
    Path export = legitimate("tenant");
    byte[] other =
        TrustRootFile.bytes(
            "tenant-other",
            List.of(
                new TrustRootFile.Entry(
                    rig.k1, "CHECKPOINT_SIGNER", Optional.empty(), Rig.KEY_FROM, Rig.KEY_UNTIL),
                new TrustRootFile.Entry(
                    rig.w1, "WITNESS", Optional.of("witness-a"), Rig.KEY_FROM, Rig.KEY_UNTIL)));
    EvidenceVerifier.Result r =
        EvidenceVerifier.verify(
            new EvidenceVerifier.Inputs(
                export,
                TrustRoot.load(other, Crypto.sha256Hex(other)),
                Optional.empty(),
                Optional.empty(),
                Optional.empty(),
                Rig.T0));
    assertThat(r.has(Code.WRONG_TENANT)).isTrue();
    assertThat(r.verdict()).isEqualTo(Verdict.FAILED);
  }

  @Test
  @Tag("INV-03")
  void aKeyOrTrustRootSuppliedByTheExportIsNeverTrusted() {
    // An intruder rewrites history, signs it with its own key and ships that key as a trust root.
    CheckpointSigner attacker = CheckpointSigner.generate("attacker-k1");
    Chains.Stream forged = task.rewritten(5, map("provider_idempotency_key", "fg-key-evil"));
    Path export = rig.export("attacker", forged, 0, s -> attacker, 5, 11);
    byte[] ownTrust =
        TrustRootFile.bytes(
            Chains.TENANT,
            List.of(
                new TrustRootFile.Entry(
                    attacker, "CHECKPOINT_SIGNER", Optional.empty(), Rig.KEY_FROM, Rig.KEY_UNTIL)));
    Rig.write(export.resolve("trust-root.json"), ownTrust);
    Rig.write(
        export
            .resolve(Formats.STREAMS)
            .resolve("TASK")
            .resolve(Chains.TASK)
            .resolve("trust-root.json"),
        ownTrust);
    EvidenceVerifier.Result r = rig.verify(export, Optional.of(rig.witnessState()));
    assertThat(r.has(Code.SIGNING_KEY_UNTRUSTED)).isTrue();
    assertThat(CanonicalJson.string(r.report()))
        .contains("ignored unrecognized file trust-root.json");

    // Reusing the pinned key id with another key does not help either.
    CheckpointSigner impostor =
        new CheckpointSigner("fg-evidence-k1", attacker.privateKey(), attacker.publicKey());
    Path export2 = rig.export("impostor", forged, 0, s -> impostor, 5, 11);
    assertThat(rig.verify(export2, Optional.empty()).has(Code.SIGNATURE_INVALID)).isTrue();
  }

  @Test
  void anUnauthorizedKeyChangeIsRejectedAndAPinnedRotationIsAccepted() {
    CheckpointSigner k2 = CheckpointSigner.generate("fg-evidence-k2");
    // K2 is pinned, but only from October: a checkpoint signed with it in September is not valid.
    Rig early =
        new Rig(
            tmp.resolve("early"),
            List.of(
                new TrustRootFile.Entry(
                    k2,
                    "CHECKPOINT_SIGNER",
                    Optional.empty(),
                    Instant.parse("2026-10-01T00:00:00Z"),
                    Rig.KEY_UNTIL)));
    Path bad = early.export("x", task, 0, s -> s == 1 ? early.k1 : k2, 5, 11);
    assertThat(early.verify(bad, Optional.empty()).has(Code.SIGNING_KEY_NOT_VALID)).isTrue();

    Rig rotated =
        new Rig(
            tmp.resolve("rotated"),
            List.of(
                new TrustRootFile.Entry(
                    k2, "CHECKPOINT_SIGNER", Optional.empty(), Rig.KEY_FROM, Rig.KEY_UNTIL)));
    Path ok = rotated.export("x", task, Rig.ALL, s -> s == 1 ? rotated.k1 : k2, 5, 11);
    EvidenceVerifier.Result r = rotated.verify(ok, Optional.of(rotated.witnessState()));
    assertThat(r.failures()).isEmpty();
    assertThat(CanonicalJson.string(r.report()))
        .contains("signing key rotated fg-evidence-k1 -> fg-evidence-k2");
  }

  @Test
  @Tag("INV-03")
  void aForgedOrUnpinnedTrustRootIsRefusedBeforeAnythingIsVerified() {
    CheckpointSigner attacker = CheckpointSigner.generate("attacker-k1");
    byte[] forged =
        TrustRootFile.bytes(
            Chains.TENANT,
            List.of(
                new TrustRootFile.Entry(
                    rig.k1, "CHECKPOINT_SIGNER", Optional.empty(), Rig.KEY_FROM, Rig.KEY_UNTIL),
                new TrustRootFile.Entry(
                    attacker, "CHECKPOINT_SIGNER", Optional.empty(), Rig.KEY_FROM, Rig.KEY_UNTIL)));
    assertThatThrownBy(() -> TrustRoot.load(forged, rig.pin))
        .isInstanceOf(TrustRoot.Refused.class)
        .hasMessageStartingWith("TRUST_ROOT_NOT_PINNED");
    assertThatThrownBy(() -> TrustRoot.load(rig.trustBytes, null))
        .hasMessageStartingWith("TRUST_ROOT_PIN_MISSING");
    // A witness key cannot sign checkpoints: roles are part of the pin.
    assertThat(rig.trust.key(rig.w1.keyId(), TrustRoot.Role.CHECKPOINT_SIGNER)).isEmpty();
  }

  @Test
  @Tag("AT-EVID-04")
  @Tag("INV-13")
  void truncationBeforeTheWitnessedHeadAndAMissingStreamAreDetected() throws Exception {
    Path base = legitimate("base");
    Path export = rig.copy(base, "truncated");
    Path dir = export.resolve(Formats.STREAMS).resolve("TASK").resolve(Chains.TASK);
    Files.delete(dir.resolve(Formats.segmentFile(2)));
    Files.delete(dir.resolve(Formats.cosignatureFile(2)));
    EvidenceVerifier.Result r = rig.verify(export, Optional.of(rig.witnessState()));
    assertThat(r.has(Code.TRUNCATED)).isTrue();
    assertThat(r.verdict()).isEqualTo(Verdict.FAILED);

    Path missing = rig.copy(base, "missing");
    Path tenantDir = missing.resolve(Formats.STREAMS).resolve("TENANT").resolve(Chains.TENANT);
    try (var files = Files.list(tenantDir)) {
      for (Path f : files.toList()) {
        Files.delete(f);
      }
    }
    Files.delete(tenantDir);
    assertThat(rig.verify(missing, Optional.of(rig.witnessState())).has(Code.STREAM_MISSING))
        .isTrue();
  }

  @Test
  @Tag("AT-EVID-04")
  void witnessLagIsReportedAndNewerCheckpointsAreNotClaimedComplete() {
    Path export = rig.export("lag", task, 1, 5, 11);
    EvidenceVerifier.Result r = rig.verify(export, Optional.of(rig.witnessState()));
    assertThat(r.failures()).isEmpty();
    assertThat(r.verdict()).isEqualTo(Verdict.VERIFIED_WITH_WITNESS_LAG);
    assertThat(r.verdict().exitCode()).isEqualTo(2);
    assertThat(CanonicalJson.string(r.report()))
        .contains("\"lag_checkpoints\":1")
        .contains("\"lag_records\":6")
        .contains("\"witnessed_record_seq\":5")
        .contains("\"age_seconds\":3600");
  }

  @Test
  @Tag("AT-EVID-04")
  @Tag("INV-13")
  void withoutAWitnessOnlyAValidPrefixIsReportedEvenWhenTheEndWasCut() throws Exception {
    Path export = legitimate("prefix");
    EvidenceVerifier.Result full = rig.verify(export, Optional.empty());
    assertThat(full.verdict()).isEqualTo(Verdict.VALID_PREFIX_ONLY);
    Path dir = export.resolve(Formats.STREAMS).resolve("TASK").resolve(Chains.TASK);
    Files.delete(dir.resolve(Formats.segmentFile(2)));
    Files.delete(dir.resolve(Formats.cosignatureFile(2)));
    EvidenceVerifier.Result cut = rig.verify(export, Optional.empty());
    // Honest: the cut cannot be detected without the witness, and nothing claims completeness.
    assertThat(cut.verdict()).isEqualTo(Verdict.VALID_PREFIX_ONLY);
    assertThat(CanonicalJson.string(cut.report()))
        .contains("\"witness\":{\"status\":\"NOT_SUPPLIED\"}")
        .contains("truncation of the newest records, or of whole streams, cannot be detected");
  }

  @Test
  void aWitnessStateNotSignedByThePinnedWitnessIsRejected() {
    Path export = legitimate("witness-forged");
    JsonObject state = StrictJsonParser.parseObject(rig.witnessState(), ParseLimits.TRUSTED_RECORD);
    JsonObject statement = (JsonObject) state.get("statement").orElseThrow();
    // Signed by the exporter's key (a checkpoint key cannot speak for the witness).
    byte[] byExporter =
        CanonicalJson.bytes(
            JsonObject.builder()
                .put("statement", statement)
                .put(
                    "signature",
                    rig.k1.signature(DigestDomain.EVIDENCE_WITNESS_STATE_SIGNATURE, statement))
                .build());
    assertThat(rig.verify(export, Optional.of(byExporter)).has(Code.WITNESS_UNTRUSTED)).isTrue();
    // Signed by the witness key, but claiming another witness.
    JsonObject other = Rig.with(statement, "witness_id", new JsonString("witness-b"));
    byte[] claimed =
        CanonicalJson.bytes(
            JsonObject.builder()
                .put("statement", other)
                .put(
                    "signature",
                    rig.w1.signature(DigestDomain.EVIDENCE_WITNESS_STATE_SIGNATURE, other))
                .build());
    assertThat(rig.verify(export, Optional.of(claimed)).has(Code.WITNESS_UNTRUSTED)).isTrue();
  }

  @Test
  @Tag("ADV-15")
  void anExportThatDiffersFromTheWitnessedCheckpointIsAFork() {
    legitimate("original");
    // A compromised exporter re-signs a rewritten history with the real key; the witness saw the
    // original.
    Chains.Stream forged = task.rewritten(5, map("provider_idempotency_key", "fg-key-evil"));
    Path export = rig.export("fork", forged, 0, 5, 11);
    rig.export("fork", tenant, 0, 1);
    EvidenceVerifier.Result r = rig.verify(export, Optional.of(rig.witnessState()));
    assertThat(r.has(Code.WITNESS_MISMATCH)).isTrue();
    // Without the witness the forgery would pass as a valid prefix: the witness is what detects it.
    assertThat(rig.verify(export, Optional.empty()).verdict()).isEqualTo(Verdict.VALID_PREFIX_ONLY);
  }

  @Test
  void aMissingOrMislinkedCheckpointIsDetected() throws Exception {
    Path gap = legitimate("cp-gap");
    Files.delete(
        gap.resolve(Formats.STREAMS)
            .resolve("TASK")
            .resolve(Chains.TASK)
            .resolve(Formats.segmentFile(1)));
    assertThat(rig.verify(gap, Optional.empty()).has(Code.CHECKPOINT_GAP)).isTrue();

    Path mislinked = rig.export("cp-link", task, 0, 5);
    SegmentBuilder.Built second =
        SegmentBuilder.build(
            task.records,
            6,
            11,
            Optional.of(new SegmentBuilder.Previous(1, Chains.OTHER_DIGEST)),
            rig.basis,
            List.of(),
            rig.k1,
            Rig.T0.plus(Duration.ofMinutes(30)));
    Rig.write(Rig.segment(mislinked, task, 2), second.segment());
    assertThat(rig.verify(mislinked, Optional.empty()).has(Code.CHECKPOINT_CHAIN_BROKEN)).isTrue();
  }

  // ------------------------------------------------------------------------------ task binding

  @Test
  @Tag("TINV-11")
  void anActionBoundToAnotherContractOrChangingItsBindingIsDetected() {
    Chains.Stream swap =
        Chains.standardTask().rewritten(5, map("contract_digest", Chains.OTHER_DIGEST));
    EvidenceVerifier.Result r = rig.verify(rig.export("swap", swap, 0, 11), Optional.empty());
    assertThat(r.has(Code.CONTRACT_BINDING_MISMATCH)).isTrue();

    Chains.Stream regen = Chains.standardTask().rewritten(6, map("operation", "support.read"));
    assertThat(
            rig.verify(rig.export("regen", regen, 0, 11), Optional.empty())
                .has(Code.ACTION_BINDING_CHANGED))
        .isTrue();
  }

  @Test
  @Tag("TINV-11")
  void aRecordWithoutItsTaskBindingOrOfAnotherTaskIsDetected() {
    Chains.Stream missing = Chains.standardTask();
    missing.add("RECEIPT_RECORDED", map("action_id", "act-2", "outcome", "UNKNOWN"));
    assertThat(
            rig.verify(rig.export("missing", missing, 0, 12), Optional.empty())
                .has(Code.TASK_BINDING_MISSING))
        .isTrue();
    Chains.Stream other = Chains.standardTask().rewritten(7, map("task_id", "task-other"));
    assertThat(
            rig.verify(rig.export("other", other, 0, 11), Optional.empty())
                .has(Code.TASK_BINDING_MISMATCH))
        .isTrue();
  }

  @Test
  @Tag("TINV-11")
  @Tag("AT-TASK-27")
  void brokenLifecycleEvidenceAndEffectsOutsideAnActiveTaskAreDetected() {
    Chains.Stream reopened = Chains.standardTask();
    reopened.lifecycle("TASK_COMPLETED", "COMPLETED", 4, "PAUSED", 3);
    reopened.lifecycle("TASK_RESUMED", "ACTIVE", 5, "COMPLETED", 4);
    assertThat(
            rig.verify(rig.export("reopened", reopened, 0, 13), Optional.empty())
                .has(Code.LIFECYCLE_BROKEN))
        .isTrue();

    Chains.Stream late = Chains.standardTask();
    late.action(
        "INTENT_COMMITTED",
        "act-3",
        "refund.create",
        2,
        map("provider_idempotency_key", "fg-key-3"));
    assertThat(
            rig.verify(rig.export("late", late, 0, 12), Optional.empty())
                .has(Code.EFFECT_OUTSIDE_ACTIVE_TASK))
        .isTrue();

    Chains.Stream skipped = Chains.standardTask().rewritten(3, map("from_generation", 7));
    assertThat(
            rig.verify(rig.export("skipped", skipped, 0, 11), Optional.empty())
                .has(Code.LIFECYCLE_BROKEN))
        .isTrue();
  }

  @Test
  @Tag("TINV-11")
  @Tag("AT-EVID-05")
  void authorizedPayloadAccessChecksScopeAgainstTheContractBytesAndExposesALyingDisclosure() {
    // Legitimate: with released keys the scope comes from the decrypted, digest-matched contract.
    Path ok = rig.export("scope", task, 0, 11);
    EvidenceVerifier.Result r =
        rig.verify(ok, Optional.empty(), Optional.of(rig.releasedKeys()), Optional.empty());
    assertThat(r.failures()).isEmpty();
    String report = CanonicalJson.string(r.report());
    assertThat(report)
        .contains("\"scope_sources\":[\"CONTRACT_VERIFIED\"]")
        .contains("\"TASK_OBJECTIVE:" + Chains.OBJECTIVE_DIGEST + "\":\"DECRYPTED_AND_MATCHED\"")
        .contains("\"access\":\"AUTHORIZED_KEYS_SUPPLIED\"");

    // An effect for an operation the contract does not allow.
    Chains.Stream bad = new Chains.Stream("TASK", Chains.TASK);
    for (int i = 0; i < 3; i++) {
      bad.records.add(task.records.get(i));
    }
    bad.action(
        "INTENT_COMMITTED",
        "act-9",
        "customer.reply",
        2,
        map("provider_idempotency_key", "fg-key-9"));
    assertThat(
            rig.verify(rig.export("outside", bad, 0, 4), Optional.empty())
                .has(Code.OPERATION_OUTSIDE_TASK_SCOPE))
        .isTrue();

    // An exporter that lies in its disclosure: without payload access the lie is only attested
    // (and the report says so); with access it is exposed.
    JsonObject lie =
        Rig.with(
            SegmentBuilder.disclosure(
                Chains.TASK, 1, Chains.CONTRACT_DIGEST, "SANDBOX", Chains.CONTRACT_BYTES),
            "allowed_operations",
            new JsonArray(
                List.of(
                    new JsonString("customer.reply"),
                    new JsonString("refund.create"),
                    new JsonString("support.read"))));
    Path lying = rig.export("lying", task, 0, 11);
    SegmentBuilder.Built forged =
        SegmentBuilder.build(
            bad.records, 1, 4, Optional.empty(), rig.basis, List.of(lie), rig.k1, Rig.T0);
    Rig.write(Rig.segment(lying, task, 1), forged.segment());
    EvidenceVerifier.Result attested = rig.verify(lying, Optional.empty());
    assertThat(attested.failures()).isEmpty();
    assertThat(CanonicalJson.string(attested.report()))
        .contains("allowed operations of EXPORTER_ATTESTED versions");
    EvidenceVerifier.Result exposed =
        rig.verify(lying, Optional.empty(), Optional.of(rig.releasedKeys()), Optional.empty());
    assertThat(exposed.has(Code.DISCLOSURE_MISMATCH)).isTrue();
  }

  @Test
  @Tag("AT-EVID-05")
  void aTamperedSealedPayloadIsDetectedOnlyWithAuthorizedAccess() {
    Path export = rig.export("sealed", task, 0, 11);
    Path file =
        export
            .resolve(Formats.PAYLOADS)
            .resolve(Formats.payloadFile("TASK_CONTRACT", Chains.CONTRACT_DIGEST));
    String json = new String(Rig.read(file), StandardCharsets.UTF_8);
    int at = json.indexOf("\"ciphertext\":\"") + 14;
    char c = json.charAt(at);
    Rig.write(
        file,
        (json.substring(0, at) + (c == 'A' ? 'B' : 'A') + json.substring(at + 1))
            .getBytes(StandardCharsets.UTF_8));
    assertThat(rig.verify(export, Optional.empty()).failures()).isEmpty();
    EvidenceVerifier.Result r =
        rig.verify(export, Optional.empty(), Optional.of(rig.releasedKeys()), Optional.empty());
    assertThat(r.has(Code.PAYLOAD_TAMPERED)).isTrue();
  }

  // ------------------------------------------------------------------------ provider records

  private static byte[] provider(String... keyStatus) {
    List<JsonValue> records = new ArrayList<>();
    for (int i = 0; i < keyStatus.length; i += 2) {
      records.add(
          JsonObject.builder()
              .put("idempotency_key", keyStatus[i])
              .put("status", keyStatus[i + 1])
              .put("provider_reference", "ref-" + i)
              .build());
    }
    return CanonicalJson.bytes(
        JsonObject.builder()
            .put("schema_version", Formats.PROVIDER_RECORDS)
            .put("tenant_id", Chains.TENANT)
            .put("provider", "synthetic")
            .put("records", new JsonArray(records))
            .build());
  }

  @Test
  void receiptsAreCorroboratedOnlyByTheProvidersOwnRecords() {
    Path export = legitimate("provider");
    Optional<byte[]> state = Optional.of(rig.witnessState());
    EvidenceVerifier.Result ok =
        rig.verify(
            export,
            state,
            Optional.empty(),
            Optional.of(provider("fg-key-1", "SUCCEEDED", "fg-key-2", "SUCCEEDED")));
    assertThat(ok.failures()).isEmpty();
    assertThat(CanonicalJson.string(ok.report()))
        .contains("\"CORROBORATED\":1")
        .contains("\"UNRESOLVED_PROVIDER_SHOWS_EFFECT\":1");

    EvidenceVerifier.Result missing =
        rig.verify(export, state, Optional.empty(), Optional.of(provider("fg-key-2", "SUCCEEDED")));
    assertThat(missing.has(Code.PROVIDER_RECORD_MISSING)).isTrue();

    EvidenceVerifier.Result unexplained =
        rig.verify(
            export,
            state,
            Optional.empty(),
            Optional.of(provider("fg-key-1", "SUCCEEDED", "fg-key-99", "SUCCEEDED")));
    assertThat(unexplained.has(Code.UNEXPLAINED_PROVIDER_EFFECT)).isTrue();

    Chains.Stream failed = Chains.standardTask().rewritten(7, map("outcome", "FAILED_NO_EFFECT"));
    Path export2 = rig.export("provider-failed", failed, 0, 11);
    EvidenceVerifier.Result contradicted =
        rig.verify(
            export2,
            Optional.empty(),
            Optional.empty(),
            Optional.of(provider("fg-key-1", "SUCCEEDED")));
    assertThat(contradicted.has(Code.PROVIDER_CONTRADICTS_RECEIPT)).isTrue();
  }
}
