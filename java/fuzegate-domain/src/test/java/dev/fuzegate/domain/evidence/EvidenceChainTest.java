package dev.fuzegate.domain.evidence;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.digest.Digests;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.domain.evidence.EvidenceChain.Broken;
import dev.fuzegate.domain.evidence.EvidenceChain.Failure;
import dev.fuzegate.domain.evidence.EvidenceChain.Head;
import dev.fuzegate.domain.evidence.EvidenceChain.Valid;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * The evidence chain verifier (Phase 9): a stream verifies only when every record continues its
 * predecessor, is canonical, describes itself and hashes under the evidence domain. Each kind of
 * damage is detected as itself. Without an externally recorded head, a truncated stream still
 * verifies as a valid prefix: that limitation is asserted, not hidden (AT-EVID-04 is Phase 14).
 */
@Tag("AT-EVID-02")
@Tag("ADV-15")
@Tag("INV-13")
class EvidenceChainTest {

  private static final String TENANT = "tenant-acme";
  private static final String TASK = "task-evidence-1";

  private static JsonObject.Builder body(String tenant, String stream, long seq, String prev) {
    return JsonObject.builder()
        .put("schema_version", EvidenceChain.SCHEMA_VERSION)
        .put("hash_domain", DigestDomain.EVIDENCE_RECORD.tag())
        .put("tenant_id", tenant)
        .put("stream_kind", "TASK")
        .put("stream_id", stream)
        .put("seq", seq)
        .put("prev_hash", prev)
        .put("record_type", "ACTION_STATE")
        .put("action_id", "act-" + seq)
        .put("to_state", "RESERVED");
  }

  private static EvidenceRecord record(JsonObject body) {
    String text = new String(CanonicalJson.bytes(body), StandardCharsets.UTF_8);
    return new EvidenceRecord(
        str(body, "tenant_id"),
        str(body, "stream_kind"),
        str(body, "stream_id"),
        ((dev.fuzegate.contracts.json.JsonInteger) body.get("seq").orElseThrow()).value(),
        str(body, "prev_hash"),
        Digests.of(DigestDomain.EVIDENCE_RECORD, body).value(),
        str(body, "record_type"),
        text);
  }

  private static String str(JsonObject body, String name) {
    return ((dev.fuzegate.contracts.json.JsonString) body.get(name).orElseThrow()).value();
  }

  private static List<EvidenceRecord> chain(int length) {
    List<EvidenceRecord> records = new ArrayList<>();
    String prev = EvidenceChain.EMPTY_STREAM_HASH;
    for (long seq = 1; seq <= length; seq++) {
      EvidenceRecord r = record(body(TENANT, TASK, seq, prev).build());
      records.add(r);
      prev = r.recordHash();
    }
    return records;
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

  @Test
  void anIntactStreamVerifiesToItsHead() {
    List<EvidenceRecord> records = chain(5);
    assertThat(EvidenceChain.verify(records))
        .isEqualTo(new Valid(5, 5, records.get(4).recordHash()));
    assertThat(EvidenceChain.verify(records, Optional.of(new Head(5, records.get(4).recordHash()))))
        .isInstanceOf(Valid.class);
    assertThat(EvidenceChain.verify(List.of()))
        .isEqualTo(new Valid(0, 0, EvidenceChain.EMPTY_STREAM_HASH));
  }

  @Test
  void aModifiedBodyIsDetected() {
    List<EvidenceRecord> records = chain(4);
    EvidenceRecord original = records.get(2);
    String altered =
        original.body().replace("\"to_state\":\"RESERVED\"", "\"to_state\":\"SUCCEEDED\"");
    assertThat(altered).isNotEqualTo(original.body());
    records.set(2, withBody(original, altered));
    assertThat(EvidenceChain.verify(records)).isEqualTo(new Broken(3, Failure.HASH_MISMATCH, 2));
  }

  @Test
  void aRehashedModificationBreaksTheNextLink() {
    List<EvidenceRecord> records = chain(4);
    JsonObject forged = body(TENANT, TASK, 2, records.get(0).recordHash()).build();
    JsonObject.Builder changed = JsonObject.builder();
    forged
        .members()
        .forEach(
            (k, v) ->
                changed.put(
                    k,
                    k.equals("to_state")
                        ? new dev.fuzegate.contracts.json.JsonString("CANCELLED")
                        : v));
    records.set(1, record(changed.build()));
    assertThat(EvidenceChain.verify(records))
        .isEqualTo(new Broken(3, Failure.PREVIOUS_HASH_MISMATCH, 2));
  }

  @Test
  void reorderingGapsAndDuplicatesAreDetected() {
    List<EvidenceRecord> reordered = chain(4);
    EvidenceRecord third = reordered.get(2);
    reordered.set(2, reordered.get(1));
    reordered.set(1, third);
    assertThat(EvidenceChain.verify(reordered)).isEqualTo(new Broken(3, Failure.SEQUENCE_GAP, 1));

    List<EvidenceRecord> backwards = chain(4);
    backwards.add(backwards.get(1));
    assertThat(EvidenceChain.verify(backwards)).isEqualTo(new Broken(2, Failure.REORDERED, 4));

    List<EvidenceRecord> gap = chain(4);
    gap.remove(1);
    assertThat(EvidenceChain.verify(gap)).isEqualTo(new Broken(3, Failure.SEQUENCE_GAP, 1));

    List<EvidenceRecord> duplicate = chain(3);
    duplicate.add(2, duplicate.get(1));
    assertThat(EvidenceChain.verify(duplicate))
        .isEqualTo(new Broken(2, Failure.DUPLICATE_SEQUENCE, 2));

    List<EvidenceRecord> noStart = chain(3);
    noStart.remove(0);
    assertThat(EvidenceChain.verify(noStart)).isEqualTo(new Broken(2, Failure.SEQUENCE_GAP, 0));
  }

  @Test
  void aRecordOfAnotherTenantOrStreamIsDetected() {
    List<EvidenceRecord> records = chain(2);
    records.add(record(body("tenant-other", TASK, 3, records.get(1).recordHash()).build()));
    assertThat(EvidenceChain.verify(records)).isEqualTo(new Broken(3, Failure.WRONG_STREAM, 2));

    List<EvidenceRecord> otherTask = chain(2);
    otherTask.add(record(body(TENANT, "task-other", 3, otherTask.get(1).recordHash()).build()));
    assertThat(EvidenceChain.verify(otherTask)).isEqualTo(new Broken(3, Failure.WRONG_STREAM, 2));
  }

  @Test
  void aBodyMustBeCanonicalAndDescribeItsRecord() {
    List<EvidenceRecord> records = chain(2);
    EvidenceRecord second = records.get(1);
    String spaced = second.body().replace(",", ", ");
    records.set(1, withBody(second, spaced));
    assertThat(EvidenceChain.verify(records)).isEqualTo(new Broken(2, Failure.NOT_CANONICAL, 1));

    List<EvidenceRecord> nested = chain(1);
    nested.set(0, withBody(nested.get(0), "{\"a\":{\"b\":1}}"));
    assertThat(EvidenceChain.verify(nested)).isEqualTo(new Broken(1, Failure.NOT_CANONICAL, 0));

    // A valid record body presented under another position.
    List<EvidenceRecord> moved = chain(3);
    EvidenceRecord third = moved.get(2);
    moved.set(
        2,
        new EvidenceRecord(
            third.tenant(),
            third.streamKind(),
            third.streamId(),
            third.seq(),
            third.prevHash(),
            third.recordHash(),
            "RECEIPT_RECORDED",
            third.body()));
    assertThat(EvidenceChain.verify(moved)).isEqualTo(new Broken(3, Failure.BODY_MISMATCH, 2));
  }

  @Test
  void truncationIsDetectedOnlyAgainstARecordedHead() {
    List<EvidenceRecord> records = chain(5);
    Head head = new Head(5, records.get(4).recordHash());
    List<EvidenceRecord> truncated = new ArrayList<>(records.subList(0, 3));
    assertThat(EvidenceChain.verify(truncated, Optional.of(head)))
        .isEqualTo(new Broken(5, Failure.TRUNCATED, 3));
    // Without a head recorded elsewhere, a truncated stream is a valid prefix. The Phase 9 head
    // lives in the same database, so this is not independent; an external witness is Phase 14.
    assertThat(EvidenceChain.verify(truncated)).isInstanceOf(Valid.class);
  }
}
