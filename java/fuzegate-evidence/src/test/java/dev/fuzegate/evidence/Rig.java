package dev.fuzegate.evidence;

import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.verifier.Crypto;
import dev.fuzegate.verifier.EvidenceVerifier;
import dev.fuzegate.verifier.Formats;
import dev.fuzegate.verifier.TrustRoot;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.LongFunction;

/**
 * A tenant's export rig without a database: the exporter's signing key, an independent witness with
 * its own key and directory, a write-once destination, a local key provider and the customer's
 * pinned trust root. Exports synthetic streams exactly as the exporter lays them out.
 */
final class Rig {

  static final Instant T0 = Instant.parse("2026-09-29T10:00:00Z");
  static final Instant KEY_FROM = Instant.parse("2026-01-01T00:00:00Z");
  static final Instant KEY_UNTIL = Instant.parse("2027-01-01T00:00:00Z");

  /** A settable clock. */
  static final class TestClock extends Clock {
    Instant now = T0;

    @Override
    public ZoneOffset getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(java.time.ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return now;
    }
  }

  final Path root;
  final TestClock clock = new TestClock();
  final CheckpointSigner k1 = CheckpointSigner.generate("fg-evidence-k1");
  final CheckpointSigner w1 = CheckpointSigner.generate("witness-a-k1");
  final SegmentBuilder.Basis basis =
      new SegmentBuilder.Basis(
          "sha256:" + "01".repeat(32), "sha256:" + "02".repeat(32), "sha256:" + "03".repeat(32));
  final LocalPayloadKeyProvider keys;
  final byte[] trustBytes;
  final String pin;
  final TrustRoot trust;
  final EvidenceWitness witness;
  private int issued;

  Rig(Path root) {
    this(root, List.of());
  }

  /** A rig whose trust root pins {@link #k1}, the witness key and any extra entries. */
  Rig(Path root, List<TrustRootFile.Entry> extra) {
    this.root = root;
    List<TrustRootFile.Entry> entries = new ArrayList<>();
    entries.add(
        new TrustRootFile.Entry(k1, "CHECKPOINT_SIGNER", Optional.empty(), KEY_FROM, KEY_UNTIL));
    entries.add(
        new TrustRootFile.Entry(w1, "WITNESS", Optional.of("witness-a"), KEY_FROM, KEY_UNTIL));
    entries.addAll(extra);
    this.trustBytes = TrustRootFile.bytes(Chains.TENANT, entries);
    this.pin = Crypto.sha256Hex(trustBytes);
    this.trust = TrustRoot.load(trustBytes, pin);
    this.keys = new LocalPayloadKeyProvider(root.resolve("keys"));
    this.witness =
        new EvidenceWitness(
            "witness-a", w1, Map.of(Chains.TENANT, trust), root.resolve("witness"), clock);
  }

  Path dir(String name) {
    return root.resolve(name);
  }

  static final long ALL = Long.MAX_VALUE;

  /**
   * Exports a stream into {@code dir}, one checkpoint per cut, all signed by {@link #k1}; the
   * witness cosigns checkpoints up to {@code witnessUpTo}.
   */
  Path export(String dir, Chains.Stream stream, long witnessUpTo, long... cuts) {
    return export(dir, stream, witnessUpTo, s -> k1, cuts);
  }

  /** Exports a stream, each checkpoint signed by {@code signer.apply(checkpointSeq)}. */
  Path export(
      String dir,
      Chains.Stream stream,
      long witnessUpTo,
      LongFunction<CheckpointSigner> signer,
      long... cuts) {
    Path out = dir(dir);
    LocalWriteOnceSink sink = new LocalWriteOnceSink(out, Duration.ofDays(1), clock);
    Optional<SegmentBuilder.Previous> previous = Optional.empty();
    long from = 1;
    String folder = Formats.STREAMS + "/" + stream.kind + "/" + stream.id + "/";
    Instant retain = clock.instant().plus(Duration.ofDays(2555));
    for (long to : cuts) {
      List<JsonObject> disclosures = new ArrayList<>();
      for (StoredRecord r : stream.records.subList((int) from - 1, (int) to)) {
        if (r.type().equals("TASK_VERSION_RECORDED")) {
          disclosures.add(
              SegmentBuilder.disclosure(
                  stream.id,
                  r.integer("contract_version").orElseThrow(),
                  r.string("contract_digest").orElseThrow(),
                  "SANDBOX",
                  Chains.CONTRACT_BYTES));
          String keyRef = PayloadSealer.keyRef(Chains.TENANT, Chains.OBJECTIVE_DIGEST);
          if (!keys.destroyed(Chains.TENANT, keyRef)) {
            byte[] key = keys.keyFor(Chains.TENANT, keyRef);
            sink.putIfAbsent(
                Formats.PAYLOADS
                    + "/"
                    + Formats.payloadFile("TASK_OBJECTIVE", Chains.OBJECTIVE_DIGEST),
                PayloadSealer.seal(
                    Chains.TENANT,
                    "TASK_OBJECTIVE",
                    Chains.OBJECTIVE_DIGEST,
                    keyRef,
                    key,
                    Chains.OBJECTIVE),
                retain);
            sink.putIfAbsent(
                Formats.PAYLOADS
                    + "/"
                    + Formats.payloadFile(
                        "TASK_CONTRACT", r.string("contract_digest").orElseThrow()),
                PayloadSealer.seal(
                    Chains.TENANT,
                    "TASK_CONTRACT",
                    r.string("contract_digest").orElseThrow(),
                    keyRef,
                    key,
                    Chains.CONTRACT_BYTES),
                retain);
          }
        }
      }
      long seq = previous.map(p -> p.seq() + 1).orElse(1L);
      SegmentBuilder.Built built =
          SegmentBuilder.build(
              stream.records,
              from,
              to,
              previous,
              basis,
              disclosures,
              signer.apply(seq),
              T0.plus(Duration.ofMinutes(issued++)));
      sink.putIfAbsent(folder + Formats.segmentFile(seq), built.segment(), retain);
      if (seq <= witnessUpTo) {
        WitnessClient.Answer a = witness.cosign(built.checkpoint(), built.signature());
        if (!a.cosigned()) {
          throw new IllegalStateException("witness refused: " + a.status());
        }
        sink.putIfAbsent(folder + Formats.cosignatureFile(seq), a.cosignature().get(), retain);
      }
      previous = Optional.of(new SegmentBuilder.Previous(seq, built.digest()));
      from = to + 1;
    }
    return out;
  }

  byte[] witnessState() {
    return witness.state(Chains.TENANT);
  }

  byte[] releasedKeys() {
    return CanonicalJson.bytes(
        keys.release(
            Chains.TENANT, List.of(PayloadSealer.keyRef(Chains.TENANT, Chains.OBJECTIVE_DIGEST))));
  }

  EvidenceVerifier.Result verify(Path export, Optional<byte[]> witnessState) {
    return verify(export, witnessState, Optional.empty(), Optional.empty());
  }

  EvidenceVerifier.Result verify(
      Path export,
      Optional<byte[]> witnessState,
      Optional<byte[]> keysFile,
      Optional<byte[]> provider) {
    return EvidenceVerifier.verify(
        new EvidenceVerifier.Inputs(
            export, trust, witnessState, keysFile, provider, T0.plus(Duration.ofHours(1))));
  }

  static byte[] read(Path p) {
    try {
      return Files.readAllBytes(p);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  static void write(Path p, byte[] bytes) {
    try {
      Files.createDirectories(p.getParent());
      Files.write(p, bytes);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  static Path segment(Path export, Chains.Stream s, long seq) {
    return export
        .resolve(Formats.STREAMS)
        .resolve(s.kind)
        .resolve(s.id)
        .resolve(Formats.segmentFile(seq));
  }

  /** Edits a segment file in place, as someone with write access to the destination could. */
  static void tamper(
      Path export, Chains.Stream s, long seq, java.util.function.UnaryOperator<String> edit) {
    Path p = segment(export, s, seq);
    write(
        p,
        edit.apply(new String(read(p), java.nio.charset.StandardCharsets.UTF_8))
            .getBytes(java.nio.charset.StandardCharsets.UTF_8));
  }

  /** Rewrites a segment as parsed JSON (then re-encoded canonically), as an intruder could. */
  static void edit(
      Path export, Chains.Stream s, long seq, java.util.function.UnaryOperator<JsonObject> f) {
    Path p = segment(export, s, seq);
    JsonObject seg =
        dev.fuzegate.contracts.json.StrictJsonParser.parseObject(
            read(p), new dev.fuzegate.contracts.json.ParseLimits(33_554_432, 6, 32_768, 4_096));
    write(p, CanonicalJson.bytes(f.apply(seg)));
  }

  /** The segment with one member replaced. */
  static JsonObject with(JsonObject o, String name, dev.fuzegate.contracts.json.JsonValue value) {
    java.util.Map<String, dev.fuzegate.contracts.json.JsonValue> m =
        new java.util.LinkedHashMap<>(o.members());
    m.put(name, value);
    return new JsonObject(m);
  }

  /** The segment with its records array transformed. */
  static JsonObject records(
      JsonObject seg,
      java.util.function.UnaryOperator<List<dev.fuzegate.contracts.json.JsonValue>> f) {
    List<dev.fuzegate.contracts.json.JsonValue> items =
        new ArrayList<>(
            ((dev.fuzegate.contracts.json.JsonArray) seg.get("records").orElseThrow()).items());
    return with(seg, "records", new dev.fuzegate.contracts.json.JsonArray(f.apply(items)));
  }

  /** A copy of an export directory (the witness saw one history; copies are then damaged). */
  Path copy(Path from, String name) {
    Path to = dir(name);
    try (var files = Files.walk(from)) {
      for (Path f : files.toList()) {
        Path target = to.resolve(from.relativize(f).toString());
        if (Files.isDirectory(f)) {
          Files.createDirectories(target);
        } else {
          Files.copy(f, target);
        }
      }
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
    return to;
  }
}
