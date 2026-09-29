package dev.fuzegate.domain.evidence;

import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.digest.Digests;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonInteger;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Verifies one evidence stream as stored (Phase 9, ADR-0014): the records of one (tenant, stream)
 * in sequence order, from the first. Each record must continue the previous one (sequence + 1,
 * previous hash = the predecessor's hash, the empty-stream hash before the first), its body must be
 * strictly parsed RFC 8785 canonical JSON that describes the record's own columns, and its hash
 * must be {@code SHA-256("fuzegate:evidence-record:v1" || 0x0A || body)}.
 *
 * <p>What this proves is integrity of the records presented, under the database's own trust: a
 * valid chain can still be a truncated one unless its head is compared with a head recorded
 * elsewhere. The stream head passed here comes from the same database, so it detects tampering with
 * the records table alone, not by the database owner. Independent heads (an external witness) are
 * Phase 14. Integrity also says nothing about coverage: what was never recorded is not detected
 * here (INV-13).
 */
public final class EvidenceChain {

  /** The previous hash of a stream's first record. */
  public static final String EMPTY_STREAM_HASH = "sha256:" + "0".repeat(64);

  public static final String SCHEMA_VERSION = "fuzegate.evidence-record.v1";

  private static final ParseLimits LIMITS = new ParseLimits(16_384, 1, 1_024, 64);

  private EvidenceChain() {}

  /** Why a stream failed verification. */
  public enum Failure {
    /** A record belongs to another tenant or stream than the first. */
    WRONG_STREAM,
    /** The first record is not sequence 1, or a sequence number was skipped. */
    SEQUENCE_GAP,
    /** A sequence number repeats. */
    DUPLICATE_SEQUENCE,
    /** A sequence number goes backwards. */
    REORDERED,
    /** The previous hash is not the predecessor's hash. */
    PREVIOUS_HASH_MISMATCH,
    /** The body does not parse strictly, or is not in canonical form. */
    NOT_CANONICAL,
    /** The body does not describe the record it is stored with. */
    BODY_MISMATCH,
    /** The record's hash is not the digest of its body under the evidence domain. */
    HASH_MISMATCH,
    /** The last record is not the recorded head (records were removed from the end). */
    TRUNCATED
  }

  /** The outcome of verifying a stream. */
  public sealed interface Verification permits Valid, Broken {}

  /**
   * Every record verified.
   *
   * @param records how many records were verified
   * @param headSeq the last sequence number (0 for an empty stream)
   * @param headHash the last record's hash (the empty-stream hash for an empty stream)
   */
  public record Valid(int records, long headSeq, String headHash) implements Verification {}

  /**
   * The first failure, and how many records before it verified.
   *
   * @param seq the sequence number of the failing record (or of the head, for TRUNCATED)
   * @param failure why
   * @param validPrefix the number of records before the failure that verified
   */
  public record Broken(long seq, Failure failure, int validPrefix) implements Verification {}

  /**
   * A stream head as recorded outside the records themselves.
   *
   * @param seq the head's sequence number
   * @param hash the head record's hash
   */
  public record Head(long seq, String hash) {}

  /** Verifies the records of one stream, in the order given (which must be sequence order). */
  public static Verification verify(List<EvidenceRecord> records) {
    return verify(records, Optional.empty());
  }

  /**
   * Verifies the records of one stream and, when given, that the last record is the recorded head.
   */
  public static Verification verify(List<EvidenceRecord> records, Optional<Head> head) {
    Objects.requireNonNull(records, "records");
    long previousSeq = 0;
    String previousHash = EMPTY_STREAM_HASH;
    EvidenceRecord first = records.isEmpty() ? null : records.get(0);
    for (int i = 0; i < records.size(); i++) {
      EvidenceRecord r = records.get(i);
      if (!r.tenant().equals(first.tenant())
          || !r.streamKind().equals(first.streamKind())
          || !r.streamId().equals(first.streamId())) {
        return new Broken(r.seq(), Failure.WRONG_STREAM, i);
      }
      if (r.seq() == previousSeq && i > 0) {
        return new Broken(r.seq(), Failure.DUPLICATE_SEQUENCE, i);
      }
      if (r.seq() < previousSeq) {
        return new Broken(r.seq(), Failure.REORDERED, i);
      }
      if (r.seq() != previousSeq + 1) {
        return new Broken(r.seq(), Failure.SEQUENCE_GAP, i);
      }
      if (!r.prevHash().equals(previousHash)) {
        return new Broken(r.seq(), Failure.PREVIOUS_HASH_MISMATCH, i);
      }
      Optional<Failure> body = checkBody(r);
      if (body.isPresent()) {
        return new Broken(r.seq(), body.get(), i);
      }
      previousSeq = r.seq();
      previousHash = r.recordHash();
    }
    if (head.isPresent()
        && (head.get().seq() != previousSeq || !head.get().hash().equals(previousHash))) {
      return new Broken(head.get().seq(), Failure.TRUNCATED, records.size());
    }
    return new Valid(records.size(), previousSeq, previousHash);
  }

  private static Optional<Failure> checkBody(EvidenceRecord r) {
    byte[] bytes = r.body().getBytes(StandardCharsets.UTF_8);
    JsonObject body;
    try {
      body = StrictJsonParser.parseObject(bytes, LIMITS);
    } catch (RuntimeException e) {
      return Optional.of(Failure.NOT_CANONICAL);
    }
    if (!Arrays.equals(CanonicalJson.bytes(body), bytes)) {
      return Optional.of(Failure.NOT_CANONICAL);
    }
    if (!string(body, "tenant_id").equals(Optional.of(r.tenant()))
        || !string(body, "stream_kind").equals(Optional.of(r.streamKind()))
        || !string(body, "stream_id").equals(Optional.of(r.streamId()))
        || !integer(body, "seq").equals(Optional.of(r.seq()))
        || !string(body, "prev_hash").equals(Optional.of(r.prevHash()))
        || !string(body, "record_type").equals(Optional.of(r.recordType()))
        || !string(body, "schema_version").equals(Optional.of(SCHEMA_VERSION))
        || !string(body, "hash_domain").equals(Optional.of(DigestDomain.EVIDENCE_RECORD.tag()))) {
      return Optional.of(Failure.BODY_MISMATCH);
    }
    if (!Digests.of(DigestDomain.EVIDENCE_RECORD, body).value().equals(r.recordHash())) {
      return Optional.of(Failure.HASH_MISMATCH);
    }
    return Optional.empty();
  }

  private static Optional<String> string(JsonObject body, String name) {
    Optional<JsonValue> value = body.get(name);
    return value.isPresent() && value.get() instanceof JsonString s
        ? Optional.of(s.value())
        : Optional.empty();
  }

  private static Optional<Long> integer(JsonObject body, String name) {
    Optional<JsonValue> value = body.get(name);
    return value.isPresent() && value.get() instanceof JsonInteger n
        ? Optional.of(n.value())
        : Optional.empty();
  }
}
