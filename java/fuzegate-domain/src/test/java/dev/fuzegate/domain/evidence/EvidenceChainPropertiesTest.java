package dev.fuzegate.domain.evidence;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.domain.evidence.EvidenceChain.Broken;
import dev.fuzegate.domain.evidence.EvidenceChain.Failure;
import dev.fuzegate.domain.evidence.EvidenceChain.Head;
import dev.fuzegate.domain.evidence.EvidenceChain.Valid;
import dev.fuzegate.domain.evidence.EvidenceChain.Verification;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import net.jqwik.api.Arbitraries;
import net.jqwik.api.Arbitrary;
import net.jqwik.api.Combinators;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.Provide;
import net.jqwik.api.constraints.IntRange;
import org.junit.jupiter.api.Tag;

/**
 * Checkpoint C1: bounded properties of the Phase 9 evidence chain (AT-EVID-02, ADV-15, INV-13).
 *
 * <p>Chains are built here without the production canonicalizer or digest helper: bodies are
 * written as RFC 8785 text directly (sorted keys, no white space, a safe payload alphabet) and
 * hashed as SHA-256 over the literal domain {@code fuzegate:evidence-record:v1}, a line feed and
 * the body bytes, so the verifier is checked against an independent construction.
 *
 * <p>What the properties establish, and what they do not: a chain that verifies without an
 * externally recorded head is only a <em>valid prefix</em>. Truncation, or a rewrite of a suffix by
 * someone who can recompute hashes (the database owner), verifies as valid until it is compared
 * with a head kept elsewhere. Independent completeness needs the Phase 14 witness (H-8); nothing
 * here is WORM.
 */
@Tag("AT-EVID-02")
@Tag("ADV-15")
@Tag("INV-13")
class EvidenceChainPropertiesTest {

  private static final String DOMAIN = "fuzegate:evidence-record:v1";
  private static final String EMPTY = "sha256:" + "0".repeat(64);

  /** One record's content before hashing: its stream, position, type and payload. */
  record Draft(
      String tenant,
      String stream,
      long seq,
      String prev,
      String type,
      Map<String, String> payload) {}

  static String canonical(Draft d) {
    TreeMap<String, String> members = new TreeMap<>();
    members.put("schema_version", q("fuzegate.evidence-record.v1"));
    members.put("hash_domain", q(DOMAIN));
    members.put("tenant_id", q(d.tenant()));
    members.put("stream_kind", q("TASK"));
    members.put("stream_id", q(d.stream()));
    members.put("seq", Long.toString(d.seq()));
    members.put("prev_hash", q(d.prev()));
    members.put("record_type", q(d.type()));
    d.payload().forEach((k, v) -> members.put("p_" + k, q(v)));
    StringBuilder out = new StringBuilder("{");
    members.forEach(
        (k, v) -> out.append(out.length() > 1 ? "," : "").append(q(k)).append(':').append(v));
    return out.append('}').toString();
  }

  private static String q(String s) {
    return "\"" + s + "\"";
  }

  static String hash(String body) {
    try {
      MessageDigest sha = MessageDigest.getInstance("SHA-256");
      sha.update((DOMAIN + "\n").getBytes(StandardCharsets.US_ASCII));
      sha.update(body.getBytes(StandardCharsets.UTF_8));
      return "sha256:" + HexFormat.of().formatHex(sha.digest());
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  static EvidenceRecord record(Draft d) {
    String body = canonical(d);
    return new EvidenceRecord(
        d.tenant(), "TASK", d.stream(), d.seq(), d.prev(), hash(body), d.type(), body);
  }

  /** A well-formed chain of the given payloads. */
  static List<EvidenceRecord> chain(
      String tenant, String stream, List<Map<String, String>> payloads) {
    List<EvidenceRecord> out = new ArrayList<>();
    String prev = EMPTY;
    for (int i = 0; i < payloads.size(); i++) {
      EvidenceRecord r =
          record(new Draft(tenant, stream, i + 1, prev, "ACTION_STATE", payloads.get(i)));
      out.add(r);
      prev = r.recordHash();
    }
    return out;
  }

  private static Head headOf(List<EvidenceRecord> records) {
    EvidenceRecord last = records.get(records.size() - 1);
    return new Head(last.seq(), last.recordHash());
  }

  /** Every well-formed chain verifies, with and without its head. */
  @Property(tries = 1_000, seed = "20260926301")
  void wellFormedChainsVerify(@ForAll("payloads") List<Map<String, String>> payloads) {
    List<EvidenceRecord> records = chain("tenant-acme", "task-1", payloads);
    Valid expected =
        new Valid(records.size(), records.size(), records.get(records.size() - 1).recordHash());
    assertThat(EvidenceChain.verify(records)).isEqualTo(expected);
    assertThat(EvidenceChain.verify(records, Optional.of(headOf(records)))).isEqualTo(expected);
  }

  /**
   * A valid prefix is not completeness: every prefix verifies on its own, and only the recorded
   * head of the whole stream reveals the missing suffix.
   */
  @Property(tries = 1_000, seed = "20260926302")
  void aPrefixVerifiesAloneAndIsTruncatedAgainstTheHead(
      @ForAll("payloads") List<Map<String, String>> payloads,
      @ForAll @IntRange(min = 0, max = 29) int cut) {
    List<EvidenceRecord> records = chain("tenant-acme", "task-1", payloads);
    int keep = cut % records.size();
    List<EvidenceRecord> prefix = records.subList(0, keep);
    Verification alone = EvidenceChain.verify(prefix);
    assertThat(alone).isInstanceOf(Valid.class);
    assertThat(((Valid) alone).records()).isEqualTo(keep);
    assertThat(EvidenceChain.verify(prefix, Optional.of(headOf(records))))
        .isEqualTo(new Broken(records.size(), Failure.TRUNCATED, keep));
  }

  /**
   * Someone able to recompute hashes (the database owner) can rewrite a suffix so that the stream
   * verifies on its own; only a head recorded before the rewrite detects it. This is the documented
   * reason for the Phase 14 witness.
   */
  @Property(tries = 500, seed = "20260926303")
  void aRecomputedRewriteIsInvisibleWithoutAnIndependentHead(
      @ForAll("payloads") List<Map<String, String>> payloads,
      @ForAll @IntRange(min = 0, max = 29) int at) {
    List<EvidenceRecord> original = chain("tenant-acme", "task-1", payloads);
    int index = at % original.size();
    List<Map<String, String>> forged = new ArrayList<>(payloads);
    forged.set(index, Map.of("forged", "yes"));
    if (forged.equals(payloads)) {
      return;
    }
    List<EvidenceRecord> rewritten = chain("tenant-acme", "task-1", forged);
    assertThat(EvidenceChain.verify(rewritten)).isInstanceOf(Valid.class);
    assertThat(EvidenceChain.verify(rewritten, Optional.of(headOf(original))))
        .isEqualTo(new Broken(original.size(), Failure.TRUNCATED, original.size()));
  }

  /** Damage kinds a single change can do to a stored stream. */
  enum Damage {
    EDIT_BODY,
    EDIT_BODY_AND_OWN_HASH,
    DROP,
    DUPLICATE,
    SWAP_WITH_NEXT,
    OTHER_STREAM,
    OTHER_TENANT,
    NOT_CANONICAL,
    COLUMN_DISAGREES,
    WRONG_PREVIOUS,
    OTHER_DOMAIN
  }

  /**
   * One damage at one position is detected at that position, as itself, with every record before it
   * counted as the valid prefix.
   */
  @Property(tries = 3_000, seed = "20260926304")
  void everySingleDamageIsDetectedWhereItIs(
      @ForAll("payloads") List<Map<String, String>> payloads,
      @ForAll @IntRange(min = 0, max = 29) int at,
      @ForAll Damage damage) {
    List<EvidenceRecord> records = new ArrayList<>(chain("tenant-acme", "task-1", payloads));
    int i = at % records.size();
    EvidenceRecord r = records.get(i);
    boolean last = i == records.size() - 1;
    Head head = headOf(records);
    Failure expected;
    long seq = r.seq();
    int prefix = i;
    switch (damage) {
      case EDIT_BODY -> {
        records.set(i, withBody(r, extended(r.body())));
        expected = Failure.HASH_MISMATCH;
      }
      case EDIT_BODY_AND_OWN_HASH -> {
        String body = extended(r.body());
        records.set(
            i,
            new EvidenceRecord(
                r.tenant(),
                r.streamKind(),
                r.streamId(),
                r.seq(),
                r.prevHash(),
                hash(body),
                r.recordType(),
                body));
        if (last) {
          // The stream verifies alone; only the recorded head shows the change.
          assertThat(EvidenceChain.verify(records)).isInstanceOf(Valid.class);
          assertThat(EvidenceChain.verify(records, Optional.of(head)))
              .isEqualTo(new Broken(head.seq(), Failure.TRUNCATED, records.size()));
          return;
        }
        expected = Failure.PREVIOUS_HASH_MISMATCH;
        seq = r.seq() + 1;
        prefix = i + 1;
      }
      case DROP -> {
        records.remove(i);
        if (last) {
          assertThat(EvidenceChain.verify(records, Optional.of(head)))
              .isEqualTo(new Broken(head.seq(), Failure.TRUNCATED, records.size()));
          return;
        }
        expected = Failure.SEQUENCE_GAP;
        seq = r.seq() + 1;
      }
      case DUPLICATE -> {
        records.add(i + 1, r);
        expected = Failure.DUPLICATE_SEQUENCE;
        prefix = i + 1;
      }
      case SWAP_WITH_NEXT -> {
        if (last) {
          return;
        }
        EvidenceRecord next = records.get(i + 1);
        records.set(i, next);
        records.set(i + 1, r);
        expected = Failure.SEQUENCE_GAP;
        seq = next.seq();
      }
      case OTHER_STREAM -> {
        if (i == 0) {
          return;
        }
        records.set(
            i,
            record(
                new Draft(
                    "tenant-acme",
                    "task-2",
                    r.seq(),
                    r.prevHash(),
                    r.recordType(),
                    payloads.get(i))));
        expected = Failure.WRONG_STREAM;
      }
      case OTHER_TENANT -> {
        if (i == 0) {
          return;
        }
        records.set(
            i,
            record(
                new Draft(
                    "tenant-other",
                    "task-1",
                    r.seq(),
                    r.prevHash(),
                    r.recordType(),
                    payloads.get(i))));
        expected = Failure.WRONG_STREAM;
      }
      case NOT_CANONICAL -> {
        records.set(i, withBody(r, r.body().replace("{\"", "{ \"")));
        expected = Failure.NOT_CANONICAL;
      }
      case COLUMN_DISAGREES -> {
        records.set(
            i,
            new EvidenceRecord(
                r.tenant(),
                r.streamKind(),
                r.streamId(),
                r.seq(),
                r.prevHash(),
                r.recordHash(),
                "GRANT_ISSUED",
                r.body()));
        expected = Failure.BODY_MISMATCH;
      }
      case WRONG_PREVIOUS -> {
        String other = "sha256:" + "ab".repeat(32);
        records.set(
            i,
            record(
                new Draft(
                    r.tenant(), r.streamId(), r.seq(), other, r.recordType(), payloads.get(i))));
        expected = Failure.PREVIOUS_HASH_MISMATCH;
      }
      case OTHER_DOMAIN -> {
        String body = r.body().replace(DOMAIN, "fuzegate:approval-grant:v1");
        records.set(
            i,
            new EvidenceRecord(
                r.tenant(),
                r.streamKind(),
                r.streamId(),
                r.seq(),
                r.prevHash(),
                hash(body),
                r.recordType(),
                body));
        expected = Failure.BODY_MISMATCH;
      }
      default -> throw new IllegalStateException();
    }
    assertThat(EvidenceChain.verify(records, Optional.of(head)))
        .as("%s at %d of %d", damage, i, payloads.size())
        .isEqualTo(new Broken(seq, expected, prefix));
  }

  /** Streams never verify as each other: tenant and stream are part of every record. */
  @Property(tries = 500, seed = "20260926305")
  void aStreamCannotBeSplicedIntoAnother(
      @ForAll("payloads") List<Map<String, String>> a,
      @ForAll("payloads") List<Map<String, String>> b) {
    List<EvidenceRecord> first = chain("tenant-acme", "task-1", a);
    List<EvidenceRecord> second = chain("tenant-acme", "task-2", b);
    List<EvidenceRecord> spliced = new ArrayList<>(first);
    spliced.addAll(second);
    Verification v = EvidenceChain.verify(spliced);
    assertThat(v).isEqualTo(new Broken(1, Failure.WRONG_STREAM, first.size()));
  }

  /** The body with one more member after the last one (still canonical: "zz" sorts last). */
  private static String extended(String body) {
    return body.substring(0, body.length() - 1) + ",\"zz\":\"1\"}";
  }

  private static EvidenceRecord withBody(EvidenceRecord r, String body) {
    return new EvidenceRecord(
        r.tenant(),
        r.streamKind(),
        r.streamId(),
        r.seq(),
        r.prevHash(),
        r.recordHash(),
        r.recordType(),
        body);
  }

  @Provide
  Arbitrary<List<Map<String, String>>> payloads() {
    Arbitrary<String> key =
        Arbitraries.strings().withCharRange('a', 'z').ofMinLength(1).ofMaxLength(8);
    Arbitrary<String> value =
        Arbitraries.strings()
            .withCharRange('a', 'z')
            .withCharRange('0', '9')
            .withChars('-', '_')
            .ofMaxLength(24);
    return Combinators.combine(key, value)
        .as(Map::entry)
        .list()
        .ofMaxSize(3)
        .map(
            entries -> {
              Map<String, String> m = new TreeMap<>();
              entries.forEach(e -> m.put(e.getKey(), e.getValue()));
              return Map.copyOf(m);
            })
        .list()
        .ofMinSize(1)
        .ofMaxSize(30);
  }
}
