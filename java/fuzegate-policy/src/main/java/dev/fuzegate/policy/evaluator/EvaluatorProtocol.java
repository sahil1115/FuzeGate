package dev.fuzegate.policy.evaluator;

import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.Wire;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;
import dev.fuzegate.contracts.schema.WireEnum;
import dev.fuzegate.policy.bundle.BundlePolicy;
import dev.fuzegate.policy.cedar.CedarQuery;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * Broker-evaluator IPC over the evaluator's stdin/stdout (local pipes; no network). Each frame is a
 * 4-byte big-endian length followed by that many bytes of canonical JSON. Both sides bound the
 * frame size before reading it and parse every frame strictly against a closed schema; every
 * response echoes the request's sequence number, and a mismatch means the channel is no longer
 * trusted.
 */
public final class EvaluatorProtocol {

  public static final String VERSION = "fuzegate.evaluator.v1";

  /** Largest request frame (a load carries up to 64 policies of 8 KiB of text each). */
  public static final int MAX_REQUEST_BYTES = 1_048_576;

  /** Largest response frame. */
  public static final int MAX_RESPONSE_BYTES = 16_384;

  static final ParseLimits REQUEST_LIMITS = new ParseLimits(MAX_REQUEST_BYTES, 8, 16_384, 128);
  static final ParseLimits RESPONSE_LIMITS = new ParseLimits(MAX_RESPONSE_BYTES, 4, 256, 32);

  private EvaluatorProtocol() {}

  /** Request types. */
  public enum RequestType implements WireEnum {
    LOAD,
    EVALUATE;
  }

  /** Response statuses. */
  public enum Status implements WireEnum {
    READY,
    LOADED,
    DECISION,
    FAILED;
  }

  /** Cedar's answer on the wire. */
  public enum Verdict implements WireEnum {
    ALLOW,
    DENY;
  }

  /** Failure kinds on the wire (mirrors {@link EvaluationResult.Failure}). */
  public enum WireFailure implements WireEnum {
    EVALUATION_ERROR,
    INVALID_REQUEST,
    INVALID_POLICIES,
    STALE_BUNDLE,
    MALFORMED,
    INTERNAL;
  }

  /**
   * A request.
   *
   * @param seq sequence number
   * @param type type
   * @param bundleDigest digest of the policies the request is about
   * @param policies policies to load (LOAD only)
   * @param query query (EVALUATE only)
   */
  public record Request(
      long seq,
      RequestType type,
      Digest bundleDigest,
      Optional<List<BundlePolicy>> policies,
      Optional<CedarQuery> query) {

    static final ObjectSpec SCHEMA =
        ObjectSpec.builder("EvaluatorRequest", "Broker to evaluator request.")
            .required("protocol", Types.constant(VERSION, "Protocol version."))
            .required("seq", Types.integer(1, Types.MAX_SAFE, "Sequence number."))
            .required("type", Types.enumOf(RequestType.class, "Request type."))
            .required("bundle_digest", Types.digest("Bundle digest."))
            .optional("policies", Types.set(BundlePolicy.SCHEMA, 1, 64, "Policies to load."))
            .optional("query", CedarQuery.SCHEMA)
            .build();

    public Request {
      Checks.range(seq, 1, Types.MAX_SAFE, "seq");
      Checks.present(type, "type");
      Checks.present(bundleDigest, "bundle_digest");
      Checks.present(policies, "policies");
      Checks.present(query, "query");
      Checks.rule(
          (type == RequestType.LOAD) == policies.isPresent()
              && (type == RequestType.EVALUATE) == query.isPresent(),
          "type",
          "LOAD carries policies only; EVALUATE carries a query only");
    }

    public static Request load(long seq, LoadedPolicies loaded) {
      return new Request(
          seq, RequestType.LOAD, loaded.digest(), Optional.of(loaded.policies()), Optional.empty());
    }

    public static Request evaluate(long seq, Digest digest, CedarQuery query) {
      return new Request(seq, RequestType.EVALUATE, digest, Optional.empty(), Optional.of(query));
    }

    public byte[] toBytes() {
      return CanonicalJson.bytes(
          JsonObject.builder()
              .put("protocol", VERSION)
              .put("seq", seq)
              .put("type", type.wire())
              .put("bundle_digest", bundleDigest.value())
              .putIfPresent("policies", policies, p -> Wire.objects(p, BundlePolicy::toJson))
              .putIfPresent("query", query, CedarQuery::toJson)
              .build());
    }

    public static Request parse(byte[] bytes) {
      return Contracts.parse(
          bytes,
          REQUEST_LIMITS,
          SCHEMA,
          (Fields f) ->
              new Request(
                  f.integer("seq"),
                  f.enumValue("type", RequestType.class),
                  new Digest(f.string("bundle_digest")),
                  f.has("policies")
                      ? Optional.of(f.objects("policies", BundlePolicy::fromFields))
                      : Optional.empty(),
                  f.optObject("query", CedarQuery::fromFields)));
    }
  }

  /**
   * A response.
   *
   * @param seq echoed sequence number (0 for READY)
   * @param status status
   * @param schemaDigest the evaluator's Cedar schema digest (READY only)
   * @param verdict Cedar's answer (DECISION only)
   * @param policies determining policy ids (DECISION only)
   * @param failure failure kind (FAILED only)
   */
  public record Response(
      long seq,
      Status status,
      Optional<Digest> schemaDigest,
      Optional<Verdict> verdict,
      Set<String> policies,
      Optional<WireFailure> failure) {

    static final ObjectSpec SCHEMA =
        ObjectSpec.builder("EvaluatorResponse", "Evaluator to broker response.")
            .required("protocol", Types.constant(VERSION, "Protocol version."))
            .required("seq", Types.integer(0, Types.MAX_SAFE, "Echoed sequence number."))
            .required("status", Types.enumOf(Status.class, "Status."))
            .optional("schema_digest", Types.digest("Evaluator schema digest."))
            .optional("verdict", Types.enumOf(Verdict.class, "Cedar verdict."))
            .optional(
                "policies",
                Types.set(
                    Types.identifier("Policy id."),
                    0,
                    EvaluationResult.MAX_POLICY_IDS,
                    "Determining policies."))
            .optional("failure", Types.enumOf(WireFailure.class, "Failure kind."))
            .build();

    public Response {
      Checks.range(seq, 0, Types.MAX_SAFE, "seq");
      Checks.present(status, "status");
      policies = Set.copyOf(policies);
      Checks.rule(
          (status == Status.READY) == schemaDigest.isPresent()
              && (status == Status.DECISION) == verdict.isPresent()
              && (status == Status.FAILED) == failure.isPresent()
              && (status == Status.DECISION || policies.isEmpty()),
          "status",
          "members must match the status");
    }

    public static Response ready(Digest schemaDigest) {
      return new Response(
          0, Status.READY, Optional.of(schemaDigest), Optional.empty(), Set.of(), Optional.empty());
    }

    public static Response loaded(long seq) {
      return new Response(
          seq, Status.LOADED, Optional.empty(), Optional.empty(), Set.of(), Optional.empty());
    }

    public static Response decision(long seq, Verdict verdict, Set<String> policies) {
      return new Response(
          seq, Status.DECISION, Optional.empty(), Optional.of(verdict), policies, Optional.empty());
    }

    public static Response failed(long seq, WireFailure failure) {
      return new Response(
          seq, Status.FAILED, Optional.empty(), Optional.empty(), Set.of(), Optional.of(failure));
    }

    public byte[] toBytes() {
      JsonObject.Builder b =
          JsonObject.builder()
              .put("protocol", VERSION)
              .put("seq", seq)
              .put("status", status.wire())
              .putIfPresent("schema_digest", schemaDigest, d -> new JsonString(d.value()))
              .putIfPresent("verdict", verdict, v -> new JsonString(v.wire()))
              .putIfPresent("failure", failure, v -> new JsonString(v.wire()));
      if (status == Status.DECISION) {
        b.putArray("policies", List.copyOf(new TreeSet<>(policies)), JsonString::new);
      }
      return CanonicalJson.bytes(b.build());
    }

    public static Response parse(byte[] bytes) {
      return Contracts.parse(
          bytes,
          RESPONSE_LIMITS,
          SCHEMA,
          (Fields f) ->
              new Response(
                  f.integer("seq"),
                  f.enumValue("status", Status.class),
                  f.optString("schema_digest").map(Digest::new),
                  f.optEnum("verdict", Verdict.class),
                  f.has("policies") ? Set.copyOf(f.strings("policies")) : Set.of(),
                  f.optEnum("failure", WireFailure.class)));
    }
  }

  /** Writes one frame and flushes. */
  public static void write(DataOutputStream out, byte[] frame) throws IOException {
    out.writeInt(frame.length);
    out.write(frame);
    out.flush();
  }

  /**
   * Reads one frame, refusing a declared length outside {@code 1..maxBytes} before reading it.
   *
   * @return the frame, or empty at a clean end of stream
   */
  public static Optional<byte[]> read(DataInputStream in, int maxBytes) throws IOException {
    int length;
    try {
      length = in.readInt();
    } catch (EOFException e) {
      return Optional.empty();
    }
    if (length < 1 || length > maxBytes) {
      throw new IOException("frame length out of bounds");
    }
    byte[] frame = in.readNBytes(length);
    if (frame.length != length) {
      throw new EOFException("truncated frame");
    }
    return Optional.of(frame);
  }
}
