package dev.fuzegate.verifier;

import java.util.regex.Pattern;

/**
 * Format versions and the export layout (Phase 14, ADR-0020). An export is one directory per
 * tenant:
 *
 * <pre>
 *   streams/TASK/&lt;task id&gt;/segment-0000000001.json   one signed checkpoint and its records
 *   streams/TASK/&lt;task id&gt;/witness-0000000001.json   the witness's cosignature, when obtained
 *   streams/TENANT/&lt;tenant id&gt;/segment-...
 *   payloads/&lt;kind&gt;-&lt;hex&gt;.json                      sealed (encrypted) sensitive payloads
 * </pre>
 *
 * Nothing else in an export is read. In particular a key, trust root or witness address found in an
 * export is never used: trust comes only from the customer's pinned trust root and the witness
 * state the customer obtained from the witness itself.
 */
public final class Formats {

  public static final String TRUST_ROOT = "fuzegate.evidence-trust.v1";
  public static final String SEGMENT = "fuzegate.evidence-segment.v1";
  public static final String CHECKPOINT = "fuzegate.evidence-checkpoint.v1";
  public static final String RECORD = "fuzegate.evidence-record.v1";
  public static final String DISCLOSURE = "fuzegate.task-scope-disclosure.v1";
  public static final String COSIGNATURE = "fuzegate.evidence-witness.v1";
  public static final String WITNESS_STATE = "fuzegate.witness-state.v1";
  public static final String SEALED_PAYLOAD = "fuzegate.sealed-payload.v1";
  public static final String PAYLOAD_KEYS = "fuzegate.payload-keys.v1";
  public static final String PROVIDER_RECORDS = "fuzegate.provider-correlation.v1";
  public static final String REPORT = "fuzegate.verification-report.v1";

  public static final String STREAMS = "streams";
  public static final String PAYLOADS = "payloads";

  /** Segment and cosignature file names carry the zero-padded checkpoint sequence. */
  public static final Pattern SEGMENT_FILE = Pattern.compile("^segment-([0-9]{10})\\.json$");

  public static final Pattern COSIGNATURE_FILE = Pattern.compile("^witness-([0-9]{10})\\.json$");

  public static final Pattern PAYLOAD_FILE =
      Pattern.compile("^(TASK_OBJECTIVE|TASK_CONTRACT)-([0-9a-f]{64})\\.json$");

  private Formats() {}

  public static String segmentFile(long checkpointSeq) {
    return String.format("segment-%010d.json", checkpointSeq);
  }

  public static String cosignatureFile(long checkpointSeq) {
    return String.format("witness-%010d.json", checkpointSeq);
  }

  public static String payloadFile(String kind, String digest) {
    return kind + "-" + digest.substring("sha256:".length()) + ".json";
  }
}
