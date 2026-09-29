package dev.fuzegate.evidence;

import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
import dev.fuzegate.verifier.Crypto;
import dev.fuzegate.verifier.Formats;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Exports one tenant's evidence journal as signed checkpoints (Phase 14, ADR-0020).
 *
 * <p>It connects as {@code fuzegate_evidence}, which can read the journal and record checkpoints
 * and nothing else. For every stream it continues from the last recorded checkpoint: it signs a
 * checkpoint over the next range with the exporter's own key, records it in the database (which
 * refuses anything that is not the exact continuation of the stored records and the last
 * checkpoint), writes the segment and the sealed payloads to the customer's write-once destination,
 * and submits the checkpoint to the witness. Every step is idempotent, so an interrupted export is
 * completed by running it again.
 */
public final class EvidenceExporter {

  /** The migration that introduced checkpoints. */
  public static final int REQUIRED_SCHEMA = 16;

  /** Opens a connection as the evidence exporter role. */
  @FunctionalInterface
  public interface Connections {
    Connection open() throws SQLException;
  }

  /**
   * What the export of one stream did.
   *
   * @param stream KIND/id
   * @param checkpointsRecorded new checkpoints recorded in the database
   * @param segmentsWritten segments newly written to the destination
   * @param cosigned checkpoints the witness cosigned (newly or already)
   * @param status OK, or the database's or the witness's refusal code
   */
  public record StreamResult(
      String stream, int checkpointsRecorded, int segmentsWritten, int cosigned, String status) {}

  /**
   * What one export did.
   *
   * @param tenant the tenant
   * @param streams per stream
   * @param payloadsSealed sealed payloads newly written
   * @param payloadsWithheld payloads not exported because their key was destroyed or content erased
   * @param destination the destination's assurance label
   */
  public record Report(
      String tenant,
      List<StreamResult> streams,
      int payloadsSealed,
      int payloadsWithheld,
      String destination) {

    public boolean ok() {
      return streams.stream().allMatch(s -> s.status().equals("OK"));
    }
  }

  /** The database refused to export (for example a schema older than checkpoints). */
  public static final class Refused extends RuntimeException {
    private static final long serialVersionUID = 1L;

    public Refused(String message) {
      super(message);
    }
  }

  private final Connections db;
  private final CheckpointSigner signer;
  private final EvidenceSink sink;
  private final PayloadKeyProvider keys;
  private final Optional<WitnessClient> witness;
  private final Clock clock;
  private final int maxRecords;

  private int sealed;
  private int withheld;
  private Duration retention = Duration.ZERO;

  public EvidenceExporter(
      Connections db,
      CheckpointSigner signer,
      EvidenceSink sink,
      PayloadKeyProvider keys,
      Optional<WitnessClient> witness,
      Clock clock,
      int maxRecordsPerCheckpoint) {
    if (maxRecordsPerCheckpoint < 1 || maxRecordsPerCheckpoint > 1_000) {
      throw new IllegalArgumentException("1..1000 records per checkpoint");
    }
    this.db = db;
    this.signer = signer;
    this.sink = sink;
    this.keys = keys;
    this.witness = witness;
    this.clock = clock;
    this.maxRecords = maxRecordsPerCheckpoint;
  }

  public synchronized Report exportTenant(String tenant) throws SQLException {
    sealed = 0;
    withheld = 0;
    List<StreamResult> results = new ArrayList<>();
    try (Connection c = db.open()) {
      c.setAutoCommit(true);
      long schema =
          ((Number)
                  rows(
                          c,
                          "select max(version::integer) as v from fuzegate.flyway_schema_history"
                              + " where success and version is not null")
                      .getFirst()[0])
              .longValue();
      if (schema < REQUIRED_SCHEMA) {
        throw new Refused("FG-EVIDENCE-SCHEMA: checkpoints need schema " + REQUIRED_SCHEMA);
      }
      Object[] settings =
          rows(
                  c,
                  "select schema_version, hash_domain, payload_domain, signature_domain,"
                      + " retention_days, assurance from fuzegate.evidence_settings")
              .getFirst();
      retention = Duration.ofDays(((Number) settings[4]).longValue());
      SegmentBuilder.Basis basis = basis(c, tenant, settings);
      for (Object[] s :
          rows(
              c,
              "select stream_kind, stream_id from fuzegate.evidence_streams where tenant_id = ?"
                  + " order by stream_kind, stream_id",
              tenant)) {
        results.add(exportStream(c, tenant, (String) s[0], (String) s[1], basis));
      }
    }
    return new Report(tenant, results, sealed, withheld, sink.assurance());
  }

  private StreamResult exportStream(
      Connection c, String tenant, String kind, String stream, SegmentBuilder.Basis basis)
      throws SQLException {
    List<StoredRecord> records = new ArrayList<>();
    for (Object[] r :
        rows(
            c,
            "select seq, prev_hash, record_hash, record_type, convert_from(body, 'UTF8')"
                + " from fuzegate.evidence_records where tenant_id = ? and stream_kind = ?"
                + " and stream_id = ? order by seq",
            tenant,
            kind,
            stream)) {
      records.add(
          new StoredRecord(
              tenant,
              kind,
              stream,
              ((Number) r[0]).longValue(),
              (String) r[1],
              (String) r[2],
              (String) r[3],
              (String) r[4]));
    }
    String dir = Formats.STREAMS + "/" + kind + "/" + stream + "/";
    int recorded = 0;
    int written = 0;
    int cosigned = 0;
    Optional<SegmentBuilder.Previous> previous = Optional.empty();
    long lastSeqTo = 0;
    // Complete earlier checkpoints first (an interrupted export), byte for byte.
    for (Object[] cp :
        rows(
            c,
            "select checkpoint_seq, seq_from, seq_to, checkpoint_digest,"
                + " convert_from(body, 'UTF8'), key_id, signature from fuzegate.evidence_checkpoints"
                + " where tenant_id = ? and stream_kind = ? and stream_id = ?"
                + " order by checkpoint_seq",
            tenant,
            kind,
            stream)) {
      long from = ((Number) cp[1]).longValue();
      long to = ((Number) cp[2]).longValue();
      JsonObject body =
          StrictJsonParser.parseObject(
              ((String) cp[4]).getBytes(java.nio.charset.StandardCharsets.UTF_8),
              ParseLimits.TRUSTED_RECORD);
      JsonObject signature =
          JsonObject.builder()
              .put("key_id", (String) cp[5])
              .put("algorithm", Crypto.SIGNATURE_ALGORITHM)
              .put("value", (String) cp[6])
              .build();
      List<StoredRecord> range = records.subList((int) from - 1, (int) to);
      SegmentBuilder.Built built =
          SegmentBuilder.assemble(body, signature, range, disclosures(c, tenant, range));
      written += write(dir + Formats.segmentFile(built.seq()), built.segment());
      cosigned += witness(dir, built) ? 1 : 0;
      previous = Optional.of(new SegmentBuilder.Previous(built.seq(), (String) cp[3]));
      lastSeqTo = to;
    }
    String status = "OK";
    while (lastSeqTo < records.size()) {
      long from = lastSeqTo + 1;
      long to = Math.min(records.size(), lastSeqTo + maxRecords);
      List<StoredRecord> range = records.subList((int) from - 1, (int) to);
      SegmentBuilder.Built built =
          SegmentBuilder.build(
              records,
              from,
              to,
              previous,
              basis,
              disclosures(c, tenant, range),
              signer,
              clock.instant());
      String code =
          (String)
              rows(
                      c,
                      "select fuzegate.record_evidence_checkpoint(?, ?)",
                      CanonicalJson.bytes(built.checkpoint()),
                      ((dev.fuzegate.contracts.json.JsonString)
                              built.signature().get("value").orElseThrow())
                          .value())
                  .getFirst()[0];
      if (!code.equals("RECORDED") && !code.equals("ALREADY_RECORDED")) {
        status = code;
        break;
      }
      recorded += code.equals("RECORDED") ? 1 : 0;
      written += write(dir + Formats.segmentFile(built.seq()), built.segment());
      boolean witnessed = witness(dir, built);
      cosigned += witnessed ? 1 : 0;
      if (witness.isPresent() && !witnessed) {
        status = "WITNESS_REFUSED";
        break;
      }
      previous = Optional.of(new SegmentBuilder.Previous(built.seq(), built.digest()));
      lastSeqTo = to;
    }
    return new StreamResult(kind + "/" + stream, recorded, written, cosigned, status);
  }

  /** Scope disclosures for the versions recorded in a range; seals their sensitive content. */
  private List<JsonObject> disclosures(Connection c, String tenant, List<StoredRecord> range)
      throws SQLException {
    List<JsonObject> out = new ArrayList<>();
    for (StoredRecord r : range) {
      if (!r.type().equals("TASK_VERSION_RECORDED")) {
        continue;
      }
      long version = r.integer("contract_version").orElseThrow();
      String digest = r.string("contract_digest").orElseThrow();
      Optional<String> objective = r.string("payload_digest");
      Object[] contract =
          rows(
                  c,
                  "select environment, canonical_body from fuzegate.task_contract_versions"
                      + " where tenant_id = ? and task_id = ? and contract_version = ?",
                  tenant,
                  r.stream(),
                  (int) version)
              .getFirst();
      byte[] contractBytes = (byte[]) contract[1];
      out.add(
          SegmentBuilder.disclosure(
              r.stream(), version, digest, (String) contract[0], contractBytes));
      String keyRef = PayloadSealer.keyRef(tenant, objective.orElse(digest));
      if (keys.destroyed(tenant, keyRef)) {
        withheld += objective.isPresent() ? 2 : 1;
        continue;
      }
      if (objective.isPresent()) {
        List<Object[]> content =
            rows(
                c,
                "select content from fuzegate.evidence_payloads where payload_digest = ?",
                objective.get());
        byte[] plain = content.isEmpty() ? null : (byte[]) content.getFirst()[0];
        if (plain == null) {
          withheld++;
        } else {
          seal(tenant, PayloadSealer.OBJECTIVE, objective.get(), keyRef, plain);
        }
      }
      seal(tenant, PayloadSealer.CONTRACT, digest, keyRef, contractBytes);
    }
    return out;
  }

  private void seal(String tenant, String kind, String ref, String keyRef, byte[] plain) {
    String path = Formats.PAYLOADS + "/" + Formats.payloadFile(kind, ref);
    if (sink.read(path).isPresent()) {
      return;
    }
    byte[] key = keys.keyFor(tenant, keyRef);
    sink.putIfAbsent(
        path, PayloadSealer.seal(tenant, kind, ref, keyRef, key, plain), retainUntil());
    sealed++;
  }

  /**
   * The retention requested for an object written now: the configured evidence retention from this
   * moment, rounded up to whole days with at least one day of margin. The destination measures its
   * minimum from its own clock when it receives the write, so asking for exactly the minimum would
   * always be a little short (P14-D1); a longer retention is always safe.
   */
  private Instant retainUntil() {
    return clock
        .instant()
        .plus(retention)
        .plus(Duration.ofDays(2))
        .truncatedTo(java.time.temporal.ChronoUnit.DAYS);
  }

  private int write(String path, byte[] bytes) {
    return sink.putIfAbsent(path, bytes, retainUntil()) == EvidenceSink.Put.WRITTEN ? 1 : 0;
  }

  private boolean witness(String dir, SegmentBuilder.Built built) {
    if (witness.isEmpty()) {
      return false;
    }
    WitnessClient.Answer answer = witness.get().cosign(built.checkpoint(), built.signature());
    answer
        .cosignature()
        .ifPresent(
            b -> sink.putIfAbsent(dir + Formats.cosignatureFile(built.seq()), b, retainUntil()));
    return answer.cosigned();
  }

  private static SegmentBuilder.Basis basis(Connection c, String tenant, Object[] settings)
      throws SQLException {
    List<JsonValue> migrations = new ArrayList<>();
    for (Object[] m :
        rows(
            c,
            "select version, checksum from fuzegate.flyway_schema_history"
                + " where success and version is not null order by installed_rank")) {
      migrations.add(
          JsonObject.builder()
              .put("version", (String) m[0])
              .put("checksum", m[1] == null ? "none" : m[1].toString())
              .build());
    }
    List<JsonValue> activations = new ArrayList<>();
    for (Object[] a :
        rows(
            c,
            "select distinct on (environment) environment, revision, bundle_digest"
                + " from fuzegate.policy_activations where tenant_id = ?"
                + " order by environment, revision desc",
            tenant)) {
      activations.add(
          JsonObject.builder()
              .put("environment", (String) a[0])
              .put("revision", ((Number) a[1]).longValue())
              .put("bundle_digest", (String) a[2])
              .build());
    }
    return new SegmentBuilder.Basis(
        Crypto.digest(
            DigestDomain.EVIDENCE_BASIS,
            JsonObject.builder()
                .put("basis", "schema")
                .put("migrations", new JsonArray(migrations))
                .build()),
        Crypto.digest(
            DigestDomain.EVIDENCE_BASIS,
            JsonObject.builder()
                .put("basis", "config")
                .put("schema_version", (String) settings[0])
                .put("hash_domain", (String) settings[1])
                .put("payload_domain", (String) settings[2])
                .put("signature_domain", (String) settings[3])
                .put("retention_days", ((Number) settings[4]).longValue())
                .put("assurance", (String) settings[5])
                .build()),
        Crypto.digest(
            DigestDomain.EVIDENCE_BASIS,
            JsonObject.builder()
                .put("basis", "policy")
                .put("tenant_id", tenant)
                .put("activations", new JsonArray(activations))
                .build()));
  }

  static List<Object[]> rows(Connection c, String sql, Object... args) throws SQLException {
    try (PreparedStatement s = c.prepareStatement(sql)) {
      for (int i = 0; i < args.length; i++) {
        s.setObject(i + 1, args[i]);
      }
      try (ResultSet rs = s.executeQuery()) {
        List<Object[]> out = new ArrayList<>();
        int n = rs.getMetaData().getColumnCount();
        while (rs.next()) {
          Object[] row = new Object[n];
          for (int i = 0; i < n; i++) {
            row[i] = rs.getObject(i + 1);
          }
          out.add(row);
        }
        return out;
      }
    }
  }
}
