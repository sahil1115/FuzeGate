package dev.fuzegate.verifier;

import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.verifier.Finding.Code;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.stream.Stream;

/**
 * Verifies the segments of one exported stream, in checkpoint order, and stops at the first
 * failure. Each segment's checkpoint must continue the previous checkpoint, be signed by a key the
 * customer's trust root pins for checkpoint signing and this tenant and that was valid when it was
 * issued, and describe exactly the records it carries; each record must continue the chain, be
 * canonical, describe itself and hash to its recorded hash.
 *
 * <p>What survives is a valid prefix: the records of every fully verified checkpoint before the
 * first failure. Whether the prefix is the whole stream is decided only against the witness.
 */
final class StreamVerifier {

  static final ParseLimits SEGMENT_LIMITS = new ParseLimits(33_554_432, 6, 32_768, 4_096);
  static final ParseLimits BODY_LIMITS = new ParseLimits(16_384, 1, 1_024, 64);
  static final ParseLimits COSIGNATURE_LIMITS = new ParseLimits(16_384, 3, 1_024, 32);

  static final Set<String> CHECKPOINT_FIELDS =
      Set.of(
          "schema_version",
          "signature_domain",
          "tenant_id",
          "stream_kind",
          "stream_id",
          "checkpoint_seq",
          "prev_checkpoint_digest",
          "seq_from",
          "seq_to",
          "record_count",
          "first_prev_hash",
          "head_hash",
          "records_digest",
          "disclosures_digest",
          "evidence_schema_version",
          "schema_digest",
          "config_digest",
          "policy_digest",
          "task_id",
          "task_contract_version",
          "task_contract_digest",
          "task_lifecycle_generation",
          "task_lifecycle_state",
          "key_id",
          "issued_at");

  /** One verified record. */
  record Rec(long seq, String hash, String type, Doc body) {}

  /** One verified checkpoint. */
  record Checkpoint(
      long seq,
      String digest,
      long seqTo,
      String headHash,
      String keyId,
      Instant issuedAt,
      JsonObject body) {}

  /** The outcome for one stream. */
  static final class Result {
    final String kind;
    final String id;
    final List<Rec> records = new ArrayList<>();
    final List<Checkpoint> checkpoints = new ArrayList<>();
    final Map<Long, Doc> disclosures = new TreeMap<>();
    final Map<Long, Doc> cosignatures = new TreeMap<>();
    final List<Finding> failures = new ArrayList<>();
    final List<String> notes = new ArrayList<>();

    Result(String kind, String id) {
      this.kind = kind;
      this.id = id;
    }

    String name() {
      return kind + "/" + id;
    }

    long headSeq() {
      return checkpoints.isEmpty() ? 0 : checkpoints.getLast().seqTo();
    }

    void fail(Code code, long seq, String detail) {
      failures.add(new Finding(code, name(), seq, detail));
    }
  }

  private final TrustRoot trust;

  StreamVerifier(TrustRoot trust) {
    this.trust = trust;
  }

  Result verify(Path dir, String kind, String id) {
    Result out = new Result(kind, id);
    TreeMap<Long, Path> segments = new TreeMap<>();
    TreeMap<Long, Path> cosigned = new TreeMap<>();
    try (Stream<Path> files = Files.list(dir)) {
      for (Path f : files.toList()) {
        String name = f.getFileName().toString();
        Matcher s = Formats.SEGMENT_FILE.matcher(name);
        Matcher w = Formats.COSIGNATURE_FILE.matcher(name);
        if (s.matches()) {
          segments.put(Long.parseLong(s.group(1)), f);
        } else if (w.matches()) {
          cosigned.put(Long.parseLong(w.group(1)), f);
        } else {
          out.notes.add("ignored unrecognized file " + name + " (never used as evidence or trust)");
        }
      }
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
    long expectedCheckpoint = 1;
    long expectedSeq = 1;
    String prevCheckpoint = Crypto.ZERO_DIGEST;
    String prevHash = Crypto.ZERO_DIGEST;
    Instant prevIssued = Instant.MIN;
    String prevKey = null;
    JsonObject prevBasis = null;
    for (Map.Entry<Long, Path> e : segments.entrySet()) {
      long fileSeq = e.getKey();
      Doc seg;
      try {
        seg = Doc.parse(read(e.getValue()), SEGMENT_LIMITS, name(out, fileSeq));
        seg.only(Set.of("schema_version", "checkpoint", "signature", "records", "disclosures"));
        seg.constant("schema_version", Formats.SEGMENT);
      } catch (Doc.Malformed m) {
        out.fail(Code.MALFORMED, fileSeq, m.getMessage());
        return out;
      }
      Segment s;
      try {
        s = Segment.of(seg);
      } catch (Doc.Malformed | IllegalArgumentException | DateTimeParseException m) {
        out.fail(Code.MALFORMED, fileSeq, m.getMessage());
        return out;
      }
      Doc c = s.checkpoint;
      if (!c.str("tenant_id").equals(trust.tenant())) {
        out.fail(Code.WRONG_TENANT, fileSeq, "checkpoint names another tenant than the trust root");
        return out;
      }
      if (!c.str("stream_kind").equals(kind) || !c.str("stream_id").equals(id)) {
        out.fail(Code.WRONG_STREAM, fileSeq, "checkpoint names another stream than its location");
        return out;
      }
      long cpSeq = c.lng("checkpoint_seq");
      if (cpSeq != fileSeq) {
        out.fail(Code.REORDERED, fileSeq, "segment file does not hold its own checkpoint");
        return out;
      }
      if (cpSeq < expectedCheckpoint) {
        out.fail(Code.DUPLICATE_CHECKPOINT, cpSeq, "checkpoint sequence repeats");
        return out;
      }
      if (cpSeq > expectedCheckpoint) {
        out.fail(Code.CHECKPOINT_GAP, expectedCheckpoint, "checkpoint(s) missing before " + cpSeq);
        return out;
      }
      if (!c.str("prev_checkpoint_digest").equals(prevCheckpoint)) {
        out.fail(Code.CHECKPOINT_CHAIN_BROKEN, cpSeq, "does not continue the previous checkpoint");
        return out;
      }
      // Signature: only a pinned CHECKPOINT_SIGNER key, valid when the checkpoint was issued.
      Optional<TrustRoot.PinnedKey> key = trust.key(s.keyId, TrustRoot.Role.CHECKPOINT_SIGNER);
      if (key.isEmpty()) {
        out.fail(
            Code.SIGNING_KEY_UNTRUSTED, cpSeq, "key " + s.keyId + " is not pinned for checkpoints");
        return out;
      }
      if (!key.get().validAt(s.issuedAt)) {
        out.fail(
            Code.SIGNING_KEY_NOT_VALID,
            cpSeq,
            "key " + s.keyId + " was not valid when the checkpoint was issued");
        return out;
      }
      if (!Crypto.verify(
          key.get().publicKey(),
          Crypto.signingInput(DigestDomain.EVIDENCE_BATCH_ROOT_SIGNATURE, c.json()),
          s.signature)) {
        out.fail(Code.SIGNATURE_INVALID, cpSeq, "checkpoint signature does not verify");
        return out;
      }
      if (s.issuedAt.isBefore(prevIssued)) {
        out.fail(Code.CHECKPOINT_TIME_REGRESSION, cpSeq, "issued before the previous checkpoint");
        return out;
      }
      if (prevKey != null && !prevKey.equals(s.keyId)) {
        out.notes.add(
            "checkpoint "
                + cpSeq
                + ": signing key rotated "
                + prevKey
                + " -> "
                + s.keyId
                + " (both pinned; the new key was valid at issue)");
      }
      JsonObject basis = basis(c);
      if (prevBasis != null && !prevBasis.equals(basis)) {
        out.notes.add("checkpoint " + cpSeq + ": schema/config/policy basis changed");
      }
      // Records.
      List<Rec> batch = new ArrayList<>();
      long prevSeq = expectedSeq - 1;
      String chainHash = prevHash;
      if (!c.str("first_prev_hash").equals(prevHash)) {
        out.fail(Code.RANGE_MISMATCH, cpSeq, "first previous hash does not continue the stream");
        return out;
      }
      for (int i = 0; i < s.records.size(); i++) {
        Doc r = s.records.get(i);
        long seq;
        try {
          seq = r.lng("seq");
        } catch (Doc.Malformed m) {
          out.fail(Code.MALFORMED, cpSeq, m.getMessage());
          return out;
        }
        if (seq != prevSeq + 1) {
          Code code;
          if (seq == prevSeq) {
            code = Code.DUPLICATE_SEQUENCE;
          } else if (seq < prevSeq || appearsLater(s.records, i + 1, prevSeq + 1)) {
            code = Code.REORDERED;
          } else {
            code = Code.SEQUENCE_GAP;
          }
          out.fail(code, seq, "expected record " + (prevSeq + 1));
          return out;
        }
        Optional<Finding> bad = checkRecord(out, r, seq, chainHash, kind, id);
        if (bad.isPresent()) {
          out.failures.add(bad.get());
          return out;
        }
        Doc body = Doc.parse(r.str("body").getBytes(StandardCharsets.UTF_8), BODY_LIMITS, "body");
        batch.add(new Rec(seq, r.str("record_hash"), r.str("record_type"), body));
        prevSeq = seq;
        chainHash = r.str("record_hash");
      }
      if (batch.isEmpty()
          || c.lng("seq_from") != expectedSeq
          || c.lng("seq_to") != prevSeq
          || c.lng("record_count") != batch.size()) {
        out.fail(Code.RANGE_MISMATCH, cpSeq, "checkpoint range does not match its records");
        return out;
      }
      if (!Crypto.batchDigest(batch.stream().map(Rec::hash).toList())
          .equals(c.str("records_digest"))) {
        out.fail(Code.RECORDS_DIGEST_MISMATCH, cpSeq, "records differ from what was signed");
        return out;
      }
      if (!c.str("head_hash").equals(chainHash)) {
        out.fail(Code.RANGE_MISMATCH, cpSeq, "head hash differs from the last record");
        return out;
      }
      if (!Crypto.digest(DigestDomain.EVIDENCE_DISCLOSURE, new JsonArray(s.disclosureJson))
          .equals(c.str("disclosures_digest"))) {
        out.fail(
            Code.DISCLOSURES_DIGEST_MISMATCH, cpSeq, "disclosures differ from what was signed");
        return out;
      }
      String digest = Crypto.digest(DigestDomain.EVIDENCE_CHECKPOINT, c.json());
      out.checkpoints.add(
          new Checkpoint(cpSeq, digest, prevSeq, chainHash, s.keyId, s.issuedAt, c.json()));
      out.records.addAll(batch);
      for (Doc d : s.disclosures) {
        out.disclosures.put(d.lng("contract_version"), d);
      }
      expectedCheckpoint = cpSeq + 1;
      expectedSeq = prevSeq + 1;
      prevCheckpoint = digest;
      prevHash = chainHash;
      prevIssued = s.issuedAt;
      prevKey = s.keyId;
      prevBasis = basis;
    }
    // Cosignatures stored with the export are checked when present; the witness state decides.
    for (Map.Entry<Long, Path> e : cosigned.entrySet()) {
      try {
        out.cosignatures.put(
            e.getKey(), Doc.parse(read(e.getValue()), COSIGNATURE_LIMITS, name(out, e.getKey())));
      } catch (Doc.Malformed m) {
        out.fail(Code.WITNESS_COSIGNATURE_INVALID, e.getKey(), m.getMessage());
        return out;
      }
    }
    return out;
  }

  private static boolean appearsLater(List<Doc> records, int from, long seq) {
    for (int j = from; j < records.size(); j++) {
      Optional<Long> s = records.get(j).optLng("seq");
      if (s.isPresent() && s.get() == seq) {
        return true;
      }
    }
    return false;
  }

  private Optional<Finding> checkRecord(
      Result out, Doc r, long seq, String prevHash, String kind, String id) {
    String name = out.name();
    try {
      r.only(Set.of("seq", "prev_hash", "record_hash", "record_type", "body"));
      if (!r.str("prev_hash").equals(prevHash)) {
        return Optional.of(new Finding(Code.PREVIOUS_HASH_MISMATCH, name, seq, "chain broken"));
      }
      byte[] bytes = r.str("body").getBytes(StandardCharsets.UTF_8);
      Doc body;
      try {
        body = Doc.parseCanonical(bytes, BODY_LIMITS, "body");
      } catch (Doc.Malformed m) {
        return Optional.of(new Finding(Code.NOT_CANONICAL, name, seq, "body is not canonical"));
      }
      if (!body.optStr("tenant_id").equals(Optional.of(trust.tenant()))) {
        return Optional.of(new Finding(Code.WRONG_TENANT, name, seq, "record of another tenant"));
      }
      if (!body.optStr("stream_kind").equals(Optional.of(kind))
          || !body.optStr("stream_id").equals(Optional.of(id))) {
        return Optional.of(new Finding(Code.WRONG_STREAM, name, seq, "record of another stream"));
      }
      if (!body.optLng("seq").equals(Optional.of(seq))
          || !body.optStr("prev_hash").equals(Optional.of(prevHash))
          || !body.optStr("record_type").equals(Optional.of(r.str("record_type")))
          || !body.optStr("schema_version").equals(Optional.of(Formats.RECORD))
          || !body.optStr("hash_domain").equals(Optional.of(DigestDomain.EVIDENCE_RECORD.tag()))) {
        return Optional.of(new Finding(Code.BODY_MISMATCH, name, seq, "body does not describe it"));
      }
      if (!Crypto.digest(DigestDomain.EVIDENCE_RECORD.tag(), bytes).equals(r.str("record_hash"))) {
        return Optional.of(new Finding(Code.HASH_MISMATCH, name, seq, "hash is not of its body"));
      }
      return Optional.empty();
    } catch (Doc.Malformed m) {
      return Optional.of(new Finding(Code.MALFORMED, name, seq, m.getMessage()));
    }
  }

  private static JsonObject basis(Doc c) {
    return JsonObject.builder()
        .put("config_digest", c.str("config_digest"))
        .put("policy_digest", c.str("policy_digest"))
        .put("schema_digest", c.str("schema_digest"))
        .build();
  }

  private static String name(Result out, long seq) {
    return out.name() + "#" + seq;
  }

  private static byte[] read(Path file) {
    try {
      return Files.readAllBytes(file);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  /** The parsed parts of one segment. */
  private record Segment(
      Doc checkpoint,
      String keyId,
      String signature,
      Instant issuedAt,
      List<Doc> records,
      List<Doc> disclosures,
      List<JsonValue> disclosureJson) {

    static Segment of(Doc seg) {
      Doc c = seg.obj("checkpoint").only(CHECKPOINT_FIELDS);
      c.constant("schema_version", Formats.CHECKPOINT);
      c.constant("signature_domain", DigestDomain.EVIDENCE_BATCH_ROOT_SIGNATURE.tag());
      c.constant("evidence_schema_version", Formats.RECORD);
      c.id("tenant_id");
      c.id("stream_id");
      c.digest("prev_checkpoint_digest");
      c.digest("first_prev_hash");
      c.digest("head_hash");
      c.digest("records_digest");
      c.digest("disclosures_digest");
      c.digest("schema_digest");
      c.digest("config_digest");
      c.digest("policy_digest");
      c.lng("seq_from");
      c.lng("seq_to");
      c.lng("record_count");
      Doc sig = seg.obj("signature").only(Set.of("key_id", "algorithm", "value"));
      sig.constant("algorithm", Crypto.SIGNATURE_ALGORITHM);
      if (!sig.id("key_id").equals(c.id("key_id"))) {
        throw new Doc.Malformed("signature key differs from the checkpoint's key");
      }
      List<Doc> disclosures = seg.objects("disclosures");
      for (Doc d : disclosures) {
        TaskChecks.checkDisclosureForm(d);
      }
      return new Segment(
          c,
          c.id("key_id"),
          sig.str("value"),
          Instant.parse(c.str("issued_at")),
          seg.objects("records"),
          disclosures,
          seg.array("disclosures"));
    }
  }
}
