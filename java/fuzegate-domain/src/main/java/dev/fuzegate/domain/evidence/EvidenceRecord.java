package dev.fuzegate.domain.evidence;

import java.util.Objects;

/**
 * One evidence record as read back from the journal (Phase 9): its stream position, chain links,
 * type and canonical body (the exact stored UTF-8 bytes, as text).
 *
 * @param tenant tenant id
 * @param streamKind TASK or TENANT
 * @param streamId the task id (TASK) or the tenant id (TENANT)
 * @param seq sequence number within the stream, from 1
 * @param prevHash the previous record's hash
 * @param recordHash this record's hash
 * @param recordType what the record describes
 * @param body the canonical body
 */
public record EvidenceRecord(
    String tenant,
    String streamKind,
    String streamId,
    long seq,
    String prevHash,
    String recordHash,
    String recordType,
    String body) {

  public EvidenceRecord {
    Objects.requireNonNull(tenant, "tenant");
    Objects.requireNonNull(streamKind, "streamKind");
    Objects.requireNonNull(streamId, "streamId");
    Objects.requireNonNull(prevHash, "prevHash");
    Objects.requireNonNull(recordHash, "recordHash");
    Objects.requireNonNull(recordType, "recordType");
    Objects.requireNonNull(body, "body");
  }
}
