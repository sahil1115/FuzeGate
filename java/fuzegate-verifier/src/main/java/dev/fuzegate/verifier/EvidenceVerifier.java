package dev.fuzegate.verifier;

import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.verifier.Finding.Code;
import dev.fuzegate.verifier.StreamVerifier.Rec;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.Stream;

/**
 * The customer's independent verification of one tenant's evidence export (Phase 14, ADR-0020).
 *
 * <p>Inputs the customer controls: the pinned trust root, the witness state obtained directly from
 * the witness, optionally the payload keys an authorized key custodian released, and optionally the
 * provider's own correlation records. The export itself is untrusted: nothing in it can name a key,
 * a trust root or a witness.
 *
 * <p>Verdicts, from strongest: {@code VERIFIED_TO_WITNESSED_HEAD} (every stream verifies and ends
 * exactly at the witnessed checkpoint), {@code VERIFIED_WITH_WITNESS_LAG} (verifies, but some
 * checkpoints are newer than the witness has seen: they are a valid extension, not proven
 * complete), {@code VALID_PREFIX_ONLY} (verifies, but without a witness nothing proves that records
 * were not removed from the end), and {@code FAILED}. Even the strongest verdict proves integrity
 * and completeness only up to the witnessed head, never that everything that happened was recorded
 * (INV-13), nor semantic compliance beyond the checks the report lists.
 */
public final class EvidenceVerifier {

  /** The verdict; the CLI exit code follows it. */
  public enum Verdict {
    VERIFIED_TO_WITNESSED_HEAD(0),
    VERIFIED_WITH_WITNESS_LAG(2),
    VALID_PREFIX_ONLY(2),
    FAILED(1);

    private final int exitCode;

    Verdict(int exitCode) {
      this.exitCode = exitCode;
    }

    public int exitCode() {
      return exitCode;
    }
  }

  /**
   * What to verify.
   *
   * @param export the tenant's export directory (untrusted)
   * @param trust the pinned trust root
   * @param witnessState the witness state, as obtained from the witness (not from the export)
   * @param payloadKeys payload keys released to this verifier by an authorized custodian
   * @param providerRecords the provider's own correlation records
   * @param now the verification time (witness age)
   */
  public record Inputs(
      Path export,
      TrustRoot trust,
      Optional<byte[]> witnessState,
      Optional<byte[]> payloadKeys,
      Optional<byte[]> providerRecords,
      Instant now) {}

  /**
   * The outcome.
   *
   * @param verdict the verdict
   * @param failures every failure found
   * @param report the full report ({@code fuzegate.verification-report.v1})
   */
  public record Result(Verdict verdict, List<Finding> failures, JsonObject report) {
    public boolean has(Code code) {
      return failures.stream().anyMatch(f -> f.code() == code);
    }
  }

  private static final ParseLimits INPUT_LIMITS = new ParseLimits(8_388_608, 5, 8_192, 20_000);
  private static final ParseLimits PAYLOAD_LIMITS = new ParseLimits(1_048_576, 2, 1_048_576, 16);

  private EvidenceVerifier() {}

  public static Result verify(Inputs in) {
    TrustRoot trust = in.trust();
    List<Finding> failures = new ArrayList<>();
    List<JsonValue> limits = new ArrayList<>();
    // 1. Streams (integrity and checkpoints).
    Map<String, StreamVerifier.Result> streams = new TreeMap<>();
    Path root = in.export().resolve(Formats.STREAMS);
    for (String kind : List.of("TASK", "TENANT")) {
      Path dir = root.resolve(kind);
      if (!Files.isDirectory(dir)) {
        continue;
      }
      for (Path s : list(dir)) {
        String id = s.getFileName().toString();
        if (!Doc.IDENTIFIER.matcher(id).matches() || !Files.isDirectory(s)) {
          failures.add(new Finding(Code.MALFORMED, "-", 0, "unexpected stream entry " + id));
          continue;
        }
        StreamVerifier.Result r = new StreamVerifier(trust).verify(s, kind, id);
        streams.put(r.name(), r);
        failures.addAll(r.failures);
      }
    }
    // 2. Witness state (obtained by the customer from the witness).
    WitnessView witness = WitnessView.of(in.witnessState(), trust, failures);
    Map<String, JsonObject> lag = new LinkedHashMap<>();
    boolean anyLag = false;
    for (StreamVerifier.Result s : streams.values()) {
      checkCosignatures(s, trust, failures);
      if (witness == null) {
        continue;
      }
      Optional<Doc> head = Optional.ofNullable(witness.heads.get(s.name()));
      JsonObject.Builder l = JsonObject.builder();
      long exported = s.checkpoints.size();
      if (head.isEmpty()) {
        anyLag |= exported > 0;
        l.put("witnessed_checkpoint", 0)
            .put("lag_checkpoints", exported)
            .put("lag_records", s.headSeq());
      } else {
        long w = head.get().lng("checkpoint_seq");
        if (w > exported) {
          if (s.failures.isEmpty()) {
            failures.add(
                new Finding(
                    Code.TRUNCATED,
                    s.name(),
                    w,
                    "the witness saw checkpoint " + w + "; the export ends at " + exported));
          }
        } else if (!s.checkpoints
                .get((int) w - 1)
                .digest()
                .equals(head.get().str("checkpoint_digest"))
            || s.checkpoints.get((int) w - 1).seqTo() != head.get().lng("seq_to")) {
          failures.add(
              new Finding(
                  Code.WITNESS_MISMATCH,
                  s.name(),
                  w,
                  "export differs from the witnessed checkpoint"));
        }
        long witnessedSeq = head.get().lng("seq_to");
        anyLag |= exported > w;
        l.put("witnessed_checkpoint", w)
            .put("witnessed_record_seq", witnessedSeq)
            .put("lag_checkpoints", Math.max(0, exported - w))
            .put("lag_records", Math.max(0, s.headSeq() - witnessedSeq));
      }
      lag.put(s.name(), l.build());
    }
    if (witness != null) {
      for (String name : witness.heads.keySet()) {
        if (!streams.containsKey(name)) {
          failures.add(
              new Finding(Code.STREAM_MISSING, name, 0, "witnessed stream absent from the export"));
        }
      }
    }
    // 3. Payloads and task checks.
    PayloadView payloads = PayloadView.of(in, trust, failures);
    Map<String, JsonObject> tasks = new TreeMap<>();
    for (StreamVerifier.Result s : streams.values()) {
      if (s.kind.equals("TASK")) {
        TaskChecks t = new TaskChecks(s, payloads.contracts(s));
        tasks.put(s.name(), t.run());
        failures.addAll(t.failures());
      } else {
        for (Rec r : s.records) {
          if (r.body().has("task_id")) {
            failures.add(
                new Finding(
                    Code.TASK_BINDING_MISMATCH,
                    s.name(),
                    r.seq(),
                    "task record in the tenant stream"));
            break;
          }
        }
      }
    }
    // 4. Provider correlation.
    JsonObject provider =
        ProviderCorrelation.run(streams.values(), in.providerRecords(), trust, failures);
    // Verdict.
    Verdict verdict;
    if (!failures.isEmpty()) {
      verdict = Verdict.FAILED;
    } else if (witness == null) {
      verdict = Verdict.VALID_PREFIX_ONLY;
    } else if (anyLag) {
      verdict = Verdict.VERIFIED_WITH_WITNESS_LAG;
    } else {
      verdict = Verdict.VERIFIED_TO_WITNESSED_HEAD;
    }
    limits.add(
        new JsonString(
            "Integrity is checked for the records exported. Completeness holds only up to each stream's"
                + " latest witnessed checkpoint; later records are a valid extension, and anything never"
                + " recorded is not covered (INV-13)."));
    if (witness == null) {
      limits.add(
          new JsonString(
              "No witness state was supplied: the export is a valid prefix at best; truncation of the"
                  + " newest records, or of whole streams, cannot be detected."));
    }
    limits.add(
        new JsonString(
            "A matching digest proves bytes, not semantic compliance; see each task's"
                + " not_independently_checked list."));
    limits.add(
        new JsonString(
            "Receipts are FuzeGate's own records; only the provider's correlation records"
                + " corroborate an effect. Narrative text is never evidence of an effect."));
    limits.add(
        new JsonString(
            "Trust rests on the pinned trust root and the witness's independence; a compromised"
                + " signing key and witness together could present a consistent false history."));
    JsonObject.Builder report =
        JsonObject.builder()
            .put("schema_version", Formats.REPORT)
            .put("tenant_id", trust.tenant())
            .put("verdict", verdict.name())
            .put("trust_root_sha256", trust.sha256())
            .put("verified_at", in.now().toString());
    JsonObject.Builder streamJson = JsonObject.builder();
    for (StreamVerifier.Result s : streams.values()) {
      JsonObject.Builder b =
          JsonObject.builder()
              .put("checkpoints_verified", s.checkpoints.size())
              .put("records_verified", s.records.size())
              .put("head_seq", s.headSeq())
              .put("valid", s.failures.isEmpty())
              .put("notes", strings(s.notes));
      if (lag.containsKey(s.name())) {
        b.put("witness", lag.get(s.name()));
      }
      if (tasks.containsKey(s.name())) {
        b.put("task", tasks.get(s.name()));
      }
      streamJson.put(s.name(), b.build());
    }
    report.put("streams", streamJson.build());
    if (witness != null) {
      report.put(
          "witness",
          JsonObject.builder()
              .put("witness_id", witness.witnessId)
              .put("issued_at", witness.issuedAt.toString())
              .put(
                  "age_seconds",
                  Math.max(0, Duration.between(witness.issuedAt, in.now()).toSeconds()))
              .put("streams_witnessed", witness.heads.size())
              .build());
    } else {
      report.put("witness", JsonObject.builder().put("status", "NOT_SUPPLIED").build());
    }
    report.put("payloads", payloads.report());
    report.put("provider_correlation", provider);
    report.put(
        "failures", new JsonArray(failures.stream().map(f -> (JsonValue) f.toJson()).toList()));
    report.put("limits", new JsonArray(limits));
    return new Result(verdict, List.copyOf(failures), report.build());
  }

  private static void checkCosignatures(
      StreamVerifier.Result s, TrustRoot trust, List<Finding> failures) {
    for (Map.Entry<Long, Doc> e : s.cosignatures.entrySet()) {
      long seq = e.getKey();
      try {
        Doc statement =
            WitnessView.verifySigned(
                e.getValue(), DigestDomain.EVIDENCE_WITNESS_SIGNATURE, Formats.COSIGNATURE, trust);
        if (seq > s.checkpoints.size()) {
          if (s.failures.isEmpty()) {
            failures.add(
                new Finding(Code.TRUNCATED, s.name(), seq, "a cosigned checkpoint is missing"));
          }
          continue;
        }
        StreamVerifier.Checkpoint cp = s.checkpoints.get((int) seq - 1);
        if (!statement.str("checkpoint_digest").equals(cp.digest())
            || statement.lng("checkpoint_seq") != seq
            || !statement.str("stream_kind").equals(s.kind)
            || !statement.str("stream_id").equals(s.id)) {
          failures.add(
              new Finding(
                  Code.WITNESS_MISMATCH, s.name(), seq, "cosignature is for another checkpoint"));
        }
      } catch (Doc.Malformed | IllegalArgumentException | DateTimeParseException m) {
        failures.add(new Finding(Code.WITNESS_COSIGNATURE_INVALID, s.name(), seq, m.getMessage()));
      }
    }
  }

  static List<Path> list(Path dir) {
    try (Stream<Path> files = Files.list(dir)) {
      return files.sorted().toList();
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  static JsonArray strings(List<String> values) {
    return new JsonArray(values.stream().map(v -> (JsonValue) new JsonString(v)).toList());
  }

  /** The witness state, verified against a pinned WITNESS key. */
  static final class WitnessView {
    final String witnessId;
    final Instant issuedAt;
    final Map<String, Doc> heads = new TreeMap<>();

    private WitnessView(String witnessId, Instant issuedAt) {
      this.witnessId = witnessId;
      this.issuedAt = issuedAt;
    }

    static WitnessView of(Optional<byte[]> bytes, TrustRoot trust, List<Finding> failures) {
      if (bytes.isEmpty()) {
        return null;
      }
      try {
        Doc signed = Doc.parse(bytes.get(), INPUT_LIMITS, "witness_state");
        Doc s =
            verifySigned(
                signed,
                DigestDomain.EVIDENCE_WITNESS_STATE_SIGNATURE,
                Formats.WITNESS_STATE,
                trust);
        WitnessView view = new WitnessView(s.id("witness_id"), Instant.parse(s.str("issued_at")));
        for (Doc h : s.objects("heads")) {
          h.only(
              Set.of(
                  "stream_kind",
                  "stream_id",
                  "checkpoint_seq",
                  "checkpoint_digest",
                  "seq_to",
                  "head_hash",
                  "witnessed_at"));
          h.digest("checkpoint_digest");
          h.digest("head_hash");
          h.lng("checkpoint_seq");
          h.lng("seq_to");
          view.heads.put(h.str("stream_kind") + "/" + h.id("stream_id"), h);
        }
        return view;
      } catch (Doc.Malformed | IllegalArgumentException | DateTimeParseException m) {
        failures.add(new Finding(Code.WITNESS_UNTRUSTED, "-", 0, m.getMessage()));
        return null;
      }
    }

    /**
     * Verifies a {@code {"statement": ..., "signature": ...}} document signed by a pinned WITNESS
     * key that identifies the statement's witness, for this tenant, valid at the statement's time.
     */
    static Doc verifySigned(Doc signed, DigestDomain domain, String format, TrustRoot trust) {
      signed.only(Set.of("statement", "signature"));
      Doc s = signed.obj("statement");
      s.constant("schema_version", format);
      Doc sig = signed.obj("signature").only(Set.of("key_id", "algorithm", "value"));
      sig.constant("algorithm", Crypto.SIGNATURE_ALGORITHM);
      TrustRoot.PinnedKey key =
          trust
              .key(sig.id("key_id"), TrustRoot.Role.WITNESS)
              .orElseThrow(
                  () -> new Doc.Malformed("witness key " + sig.str("key_id") + " is not pinned"));
      if (!key.witnessId().equals(Optional.of(s.id("witness_id")))) {
        throw new Doc.Malformed("the key does not identify this witness");
      }
      if (!s.id("tenant_id").equals(trust.tenant())) {
        throw new Doc.Malformed("witness statement for another tenant");
      }
      Instant at = Instant.parse(s.has("issued_at") ? s.str("issued_at") : s.str("witnessed_at"));
      if (!key.validAt(at)) {
        throw new Doc.Malformed("witness key was not valid at the statement's time");
      }
      if (!Crypto.verify(
          key.publicKey(), Crypto.signingInput(domain, s.json()), sig.str("value"))) {
        throw new Doc.Malformed("witness signature does not verify");
      }
      return s;
    }
  }

  /** Sealed payloads: decrypted only with released keys, and always matched to their digest. */
  static final class PayloadView {
    private final String tenant;
    private final Map<String, byte[]> keys;
    private final boolean keysSupplied;
    private final Path dir;
    private final Map<String, String> status = new TreeMap<>();
    private final List<Finding> failures;
    private final Set<String> erased = new HashSet<>();
    private final Set<String> keyDestroyed = new HashSet<>();

    private PayloadView(
        String tenant,
        Map<String, byte[]> keys,
        boolean supplied,
        Path dir,
        List<Finding> failures) {
      this.tenant = tenant;
      this.keys = keys;
      this.keysSupplied = supplied;
      this.dir = dir;
      this.failures = failures;
    }

    static PayloadView of(Inputs in, TrustRoot trust, List<Finding> failures) {
      Map<String, byte[]> keys = new HashMap<>();
      if (in.payloadKeys().isPresent()) {
        try {
          Doc d =
              Doc.parse(in.payloadKeys().get(), INPUT_LIMITS, "payload_keys")
                  .only(Set.of("schema_version", "tenant_id", "keys"));
          d.constant("schema_version", Formats.PAYLOAD_KEYS);
          if (!d.id("tenant_id").equals(trust.tenant())) {
            throw new Doc.Malformed("payload keys for another tenant");
          }
          for (Doc k : d.objects("keys")) {
            k.only(Set.of("key_ref", "key"));
            keys.put(k.id("key_ref"), Crypto.b64(k.str("key")));
          }
        } catch (Doc.Malformed | IllegalArgumentException m) {
          failures.add(new Finding(Code.MALFORMED, "-", 0, m.getMessage()));
        }
      }
      return new PayloadView(
          trust.tenant(),
          keys,
          in.payloadKeys().isPresent(),
          in.export().resolve(Formats.PAYLOADS),
          failures);
    }

    /** Per version, the contract decrypted and matched to its recorded digest, if possible. */
    Map<Long, Optional<JsonObject>> contracts(StreamVerifier.Result s) {
      for (Rec r : s.records) {
        Optional<String> payload = r.body().optStr("payload_digest");
        if (payload.isPresent() && r.type().equals("EVIDENCE_PAYLOAD_ERASED")) {
          erased.add(payload.get());
        }
        if (payload.isPresent() && r.type().equals("EVIDENCE_PAYLOAD_KEY_DESTROYED")) {
          keyDestroyed.add(payload.get());
        }
      }
      Map<Long, Optional<JsonObject>> out = new TreeMap<>();
      for (Rec r : s.records) {
        if (!r.type().equals("TASK_VERSION_RECORDED")) {
          continue;
        }
        long version = r.body().lng("contract_version");
        Optional<String> objective = r.body().optStr("payload_digest");
        objective.ifPresent(p -> open(s, r.seq(), "TASK_OBJECTIVE", p, Optional.of(p)));
        String contractDigest = r.body().str("contract_digest");
        Optional<byte[]> contract = open(s, r.seq(), "TASK_CONTRACT", contractDigest, objective);
        Optional<JsonObject> parsed = Optional.empty();
        if (contract.isPresent()) {
          try {
            parsed =
                Optional.of(
                    Doc.parseCanonical(contract.get(), ParseLimits.TRUSTED_RECORD, "contract")
                        .json());
          } catch (Doc.Malformed m) {
            failures.add(
                new Finding(
                    Code.PAYLOAD_DIGEST_MISMATCH, s.name(), r.seq(), "contract is not canonical"));
          }
        }
        out.put(version, parsed);
      }
      return out;
    }

    private Optional<byte[]> open(
        StreamVerifier.Result s,
        long seq,
        String kind,
        String ref,
        Optional<String> erasureSubject) {
      String name = kind + ":" + ref;
      boolean wasErased = erasureSubject.isPresent() && erased.contains(erasureSubject.get());
      boolean destroyed = erasureSubject.isPresent() && keyDestroyed.contains(erasureSubject.get());
      Path file = dir.resolve(Formats.payloadFile(kind, ref));
      if (!Files.isRegularFile(file)) {
        status.put(name, wasErased ? "ERASED_NOT_EXPORTED" : "NOT_EXPORTED");
        return Optional.empty();
      }
      Doc sealed;
      try {
        byte[] bytes = Files.readAllBytes(file);
        sealed =
            Doc.parse(bytes, PAYLOAD_LIMITS, name)
                .only(
                    Set.of(
                        "schema_version",
                        "tenant_id",
                        "payload_kind",
                        "payload_ref",
                        "key_ref",
                        "algorithm",
                        "nonce",
                        "ciphertext"));
        sealed.constant("schema_version", Formats.SEALED_PAYLOAD);
        sealed.constant("algorithm", Crypto.SEAL_ALGORITHM);
        sealed.constant("payload_kind", kind);
        sealed.constant("payload_ref", ref);
      } catch (IOException e) {
        throw new UncheckedIOException(e);
      } catch (Doc.Malformed m) {
        failures.add(new Finding(Code.PAYLOAD_TAMPERED, s.name(), seq, m.getMessage()));
        status.put(name, "TAMPERED");
        return Optional.empty();
      }
      if (!keysSupplied) {
        status.put(name, wasErased ? "ERASED_NOT_ACCESSED" : "NOT_ACCESSED");
        return Optional.empty();
      }
      byte[] key = keys.get(sealed.str("key_ref"));
      if (key == null) {
        status.put(
            name,
            destroyed
                ? "ERASED_KEY_DESTROYED"
                : wasErased ? "ERASED_KEY_PENDING" : "KEY_NOT_RELEASED");
        return Optional.empty();
      }
      Optional<byte[]> plain;
      try {
        plain =
            Crypto.open(
                key,
                Crypto.b64(sealed.str("nonce")),
                Crypto.b64(sealed.str("ciphertext")),
                Crypto.sealAad(sealed.id("tenant_id"), kind, ref, sealed.id("key_ref")));
      } catch (IllegalArgumentException e) {
        plain = Optional.empty();
      }
      if (plain.isEmpty() || !sealed.str("tenant_id").equals(tenant)) {
        failures.add(
            new Finding(
                Code.PAYLOAD_TAMPERED,
                s.name(),
                seq,
                name + " does not decrypt under its binding"));
        status.put(name, "TAMPERED");
        return Optional.empty();
      }
      String tag =
          kind.equals("TASK_CONTRACT")
              ? DigestDomain.TASK_CONTRACT.tag()
              : DigestDomain.EVIDENCE_PAYLOAD.tag();
      if (!Crypto.digest(tag, plain.get()).equals(ref)) {
        failures.add(
            new Finding(
                Code.PAYLOAD_DIGEST_MISMATCH, s.name(), seq, name + " decrypts to other content"));
        status.put(name, "DIGEST_MISMATCH");
        return Optional.empty();
      }
      // A key someone still holds decrypts an export copy even after erasure: say so.
      status.put(
          name,
          wasErased ? "DECRYPTED_WITH_A_RETAINED_KEY_AFTER_ERASURE" : "DECRYPTED_AND_MATCHED");
      return plain;
    }

    JsonObject report() {
      JsonObject.Builder b = JsonObject.builder();
      status.forEach(b::put);
      return JsonObject.builder()
          .put("access", keysSupplied ? "AUTHORIZED_KEYS_SUPPLIED" : "NO_PAYLOAD_ACCESS")
          .put("status", b.build())
          .put(
              "note",
              "Payload loss (erasure or unreleased keys) does not affect integrity verification:"
                  + " the chain commits only to salted digests.")
          .build();
    }
  }
}
