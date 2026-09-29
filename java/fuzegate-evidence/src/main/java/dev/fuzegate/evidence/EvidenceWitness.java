package dev.fuzegate.evidence;

import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonInteger;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
import dev.fuzegate.verifier.Crypto;
import dev.fuzegate.verifier.Formats;
import dev.fuzegate.verifier.TrustRoot;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;

/**
 * A local test double of the independent witness (Phase 14). It has its own Ed25519 key (never the
 * exporter's), its own append-only log directory, and its own pinned copy of the exporter's
 * checkpoint keys per tenant. It cosigns a checkpoint only if the signature verifies under a
 * pinned, valid checkpoint key and the checkpoint continues exactly the last one it cosigned for
 * that stream; a different checkpoint for an already cosigned position is a fork: refused and
 * logged. It never cosigns a rollback, a gap or an overlap.
 *
 * <p>Its signed state (the latest cosigned checkpoint of every stream of a tenant) is what a
 * customer fetches from the witness to detect truncation and to measure witness lag. Operating it
 * separately from FuzeGate is a deployment obligation; this class does not make it independent.
 */
public final class EvidenceWitness implements WitnessClient {

  private static final ParseLimits LOG_LIMITS = new ParseLimits(16_384, 3, 1_024, 32);

  private final String witnessId;
  private final CheckpointSigner key;
  private final Map<String, TrustRoot> signerTrust;
  private final Path log;
  private final Clock clock;
  // tenant -> stream -> cosignature statements in order
  private final Map<String, Map<String, List<JsonObject>>> cosigned = new TreeMap<>();
  private long logSeq;

  /**
   * @param witnessId the witness identity pinned with its key in customers' trust roots
   * @param key the witness's own signing key
   * @param signerTrust per tenant, the trust root pinning that tenant's checkpoint keys
   * @param stateDir the witness's own directory (never the export destination)
   * @param clock the witness's clock
   */
  public EvidenceWitness(
      String witnessId,
      CheckpointSigner key,
      Map<String, TrustRoot> signerTrust,
      Path stateDir,
      Clock clock) {
    this.witnessId = witnessId;
    this.key = key;
    this.signerTrust = Map.copyOf(signerTrust);
    this.clock = clock;
    try {
      Files.createDirectories(stateDir);
      this.log = stateDir.resolve("cosignatures.jsonl");
      if (Files.exists(log)) {
        for (String line : Files.readAllLines(log, StandardCharsets.UTF_8)) {
          if (!line.isBlank()) {
            remember(
                StrictJsonParser.parseObject(line.getBytes(StandardCharsets.UTF_8), LOG_LIMITS));
          }
        }
      }
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  private void remember(JsonObject statement) {
    cosigned
        .computeIfAbsent(string(statement, "tenant_id"), t -> new TreeMap<>())
        .computeIfAbsent(
            string(statement, "stream_kind") + "/" + string(statement, "stream_id"),
            s -> new ArrayList<>())
        .add(statement);
    logSeq = Math.max(logSeq, integer(statement, "witness_log_seq"));
  }

  @Override
  public synchronized Answer cosign(JsonObject checkpoint, JsonObject signature) {
    try {
      return checkAndCosign(checkpoint, signature);
    } catch (RuntimeException e) {
      return refuse("MALFORMED");
    }
  }

  private Answer checkAndCosign(JsonObject checkpoint, JsonObject signature) {
    String tenant = string(checkpoint, "tenant_id");
    TrustRoot trust = signerTrust.get(tenant);
    if (trust == null) {
      return refuse("TENANT_UNKNOWN");
    }
    String keyId = string(signature, "key_id");
    Optional<TrustRoot.PinnedKey> pinned = trust.key(keyId, TrustRoot.Role.CHECKPOINT_SIGNER);
    if (pinned.isEmpty() || !keyId.equals(string(checkpoint, "key_id"))) {
      return refuse("SIGNER_UNTRUSTED");
    }
    if (!pinned.get().validAt(Instant.parse(string(checkpoint, "issued_at")))) {
      return refuse("SIGNER_NOT_VALID");
    }
    if (!Crypto.verify(
        pinned.get().publicKey(),
        Crypto.signingInput(DigestDomain.EVIDENCE_BATCH_ROOT_SIGNATURE, checkpoint),
        string(signature, "value"))) {
      return refuse("SIGNATURE_INVALID");
    }
    String digest = Crypto.digest(DigestDomain.EVIDENCE_CHECKPOINT, checkpoint);
    String stream = string(checkpoint, "stream_kind") + "/" + string(checkpoint, "stream_id");
    List<JsonObject> history =
        cosigned.getOrDefault(tenant, Map.of()).getOrDefault(stream, List.of());
    long seq = integer(checkpoint, "checkpoint_seq");
    if (seq <= history.size()) {
      JsonObject earlier = history.get((int) seq - 1);
      if (string(earlier, "checkpoint_digest").equals(digest)) {
        return new Answer("ALREADY_COSIGNED", Optional.of(signed(earlier)));
      }
      appendLine("forks.jsonl", checkpoint);
      return refuse("FORK_DETECTED");
    }
    JsonObject last = history.isEmpty() ? null : history.getLast();
    String prevDigest = last == null ? Crypto.ZERO_DIGEST : string(last, "checkpoint_digest");
    long prevSeqTo = last == null ? 0 : integer(last, "seq_to");
    if (seq != history.size() + 1
        || !string(checkpoint, "prev_checkpoint_digest").equals(prevDigest)
        || integer(checkpoint, "seq_from") != prevSeqTo + 1) {
      return refuse("NOT_CONTIGUOUS");
    }
    JsonObject statement =
        JsonObject.builder()
            .put("schema_version", Formats.COSIGNATURE)
            .put("witness_id", witnessId)
            .put("tenant_id", tenant)
            .put("stream_kind", string(checkpoint, "stream_kind"))
            .put("stream_id", string(checkpoint, "stream_id"))
            .put("checkpoint_seq", seq)
            .put("checkpoint_digest", digest)
            .put("seq_to", integer(checkpoint, "seq_to"))
            .put("head_hash", string(checkpoint, "head_hash"))
            .put("witnessed_at", now())
            .put("witness_log_seq", logSeq + 1)
            .build();
    appendLine("cosignatures.jsonl", statement);
    remember(statement);
    return new Answer("COSIGNED", Optional.of(signed(statement)));
  }

  /** The signed witness state of one tenant ({@code fuzegate.witness-state.v1}). */
  public synchronized byte[] state(String tenant) {
    List<JsonValue> heads = new ArrayList<>();
    for (List<JsonObject> history : cosigned.getOrDefault(tenant, Map.of()).values()) {
      JsonObject h = history.getLast();
      heads.add(
          JsonObject.builder()
              .put("stream_kind", string(h, "stream_kind"))
              .put("stream_id", string(h, "stream_id"))
              .put("checkpoint_seq", integer(h, "checkpoint_seq"))
              .put("checkpoint_digest", string(h, "checkpoint_digest"))
              .put("seq_to", integer(h, "seq_to"))
              .put("head_hash", string(h, "head_hash"))
              .put("witnessed_at", string(h, "witnessed_at"))
              .build());
    }
    JsonObject statement =
        JsonObject.builder()
            .put("schema_version", Formats.WITNESS_STATE)
            .put("witness_id", witnessId)
            .put("tenant_id", tenant)
            .put("issued_at", now())
            .put("witness_log_seq", logSeq)
            .put("heads", new JsonArray(heads))
            .build();
    return CanonicalJson.bytes(
        JsonObject.builder()
            .put("statement", statement)
            .put(
                "signature",
                key.signature(DigestDomain.EVIDENCE_WITNESS_STATE_SIGNATURE, statement))
            .build());
  }

  private byte[] signed(JsonObject statement) {
    return CanonicalJson.bytes(
        JsonObject.builder()
            .put("statement", statement)
            .put("signature", key.signature(DigestDomain.EVIDENCE_WITNESS_SIGNATURE, statement))
            .build());
  }

  private String now() {
    return clock.instant().truncatedTo(ChronoUnit.MILLIS).toString();
  }

  private void appendLine(String file, JsonObject value) {
    try {
      Files.write(
          log.resolveSibling(file),
          (new String(CanonicalJson.bytes(value), StandardCharsets.UTF_8) + "\n")
              .getBytes(StandardCharsets.UTF_8),
          StandardOpenOption.CREATE,
          StandardOpenOption.APPEND);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  private static Answer refuse(String code) {
    return new Answer(code, Optional.empty());
  }

  private static String string(JsonObject o, String name) {
    return ((JsonString) o.get(name).orElseThrow()).value();
  }

  private static long integer(JsonObject o, String name) {
    return ((JsonInteger) o.get(name).orElseThrow()).value();
  }
}
