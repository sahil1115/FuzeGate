package dev.fuzegate.policy.evaluator;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.policy.cedar.CedarEngine;
import dev.fuzegate.policy.cedar.CedarSchema;
import dev.fuzegate.policy.evaluator.EvaluatorProtocol.Request;
import dev.fuzegate.policy.evaluator.EvaluatorProtocol.Response;
import dev.fuzegate.policy.evaluator.EvaluatorProtocol.Verdict;
import dev.fuzegate.policy.evaluator.EvaluatorProtocol.WireFailure;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Map;
import java.util.Optional;

/**
 * The out-of-process policy evaluator (ADR-0004): a separate JVM started by the broker with an
 * empty environment, no secrets, no database and no network use. It speaks only {@link
 * EvaluatorProtocol} on stdin/stdout and holds no signing or verification keys; the broker verifies
 * bundles before sending their policies here. The broker enforces a hard wall-clock deadline and
 * kills this process when it is exceeded, so a native hang or abort in Cedar cannot stall or crash
 * the broker.
 *
 * <p>When {@code CEDAR_JAVA_FFI_LIB} names the Cedar native library, its SHA-256 must equal {@code
 * FUZEGATE_CEDAR_FFI_SHA256} before any Cedar class loads; otherwise the process exits.
 */
public final class EvaluatorMain {

  public static final String ENV_NATIVE_LIBRARY = "CEDAR_JAVA_FFI_LIB";
  public static final String ENV_NATIVE_SHA256 = "FUZEGATE_CEDAR_FFI_SHA256";

  static final int EXIT_NATIVE_LIBRARY = 3;
  static final int EXIT_CHANNEL = 4;

  private EvaluatorMain() {}

  public static void main(String[] args) {
    DataOutputStream frames =
        new DataOutputStream(new BufferedOutputStream(new FileOutputStream(FileDescriptor.out)));
    // Nothing but frames may reach stdout: library output goes to stderr, which the broker drains.
    System.setOut(System.err);
    if (!nativeLibraryTrusted(System.getenv())) {
      System.err.println("evaluator: Cedar native library digest mismatch or missing digest");
      System.exit(EXIT_NATIVE_LIBRARY);
    }
    CedarEngine engine = new CedarEngine();
    DataInputStream in =
        new DataInputStream(new BufferedInputStream(new FileInputStream(FileDescriptor.in)));
    try {
      EvaluatorProtocol.write(frames, Response.ready(CedarSchema.DIGEST).toBytes());
      serve(engine, in, frames);
    } catch (IOException | RuntimeException e) {
      System.err.println("evaluator: channel failure " + e.getClass().getSimpleName());
      System.exit(EXIT_CHANNEL);
    }
  }

  /** What the evaluator has loaded: exactly one verified bundle's policies at a time. */
  private static final class Loaded {
    private Optional<Digest> digest = Optional.empty();
    private Optional<CedarEngine.Compiled> compiled = Optional.empty();
  }

  private static void serve(CedarEngine engine, DataInputStream in, DataOutputStream out)
      throws IOException {
    Loaded loaded = new Loaded();
    while (true) {
      Optional<byte[]> frame = EvaluatorProtocol.read(in, EvaluatorProtocol.MAX_REQUEST_BYTES);
      if (frame.isEmpty()) {
        return;
      }
      Request request;
      try {
        request = Request.parse(frame.get());
      } catch (ContractViolation e) {
        // The broker never sends a malformed frame; the channel can no longer be trusted.
        throw new IOException("malformed request frame", e);
      }
      Response response =
          switch (request.type()) {
            case LOAD -> load(engine, loaded, request);
            case EVALUATE -> evaluate(engine, loaded, request);
          };
      EvaluatorProtocol.write(out, response.toBytes());
    }
  }

  private static Response load(CedarEngine engine, Loaded loaded, Request request) {
    try {
      loaded.compiled = Optional.of(engine.compile(request.policies().orElseThrow()));
      loaded.digest = Optional.of(request.bundleDigest());
      return Response.loaded(request.seq());
    } catch (CedarEngine.InvalidPoliciesException e) {
      return Response.failed(request.seq(), WireFailure.INVALID_POLICIES);
    }
  }

  private static Response evaluate(CedarEngine engine, Loaded loaded, Request request) {
    if (loaded.compiled.isEmpty() || !loaded.digest.orElseThrow().equals(request.bundleDigest())) {
      return Response.failed(request.seq(), WireFailure.STALE_BUNDLE);
    }
    return answer(
        request.seq(), engine.evaluate(loaded.compiled.get(), request.query().orElseThrow()));
  }

  private static Response answer(long seq, EvaluationResult result) {
    return switch (result) {
      case EvaluationResult.Allowed allowed ->
          Response.decision(seq, Verdict.ALLOW, allowed.policies());
      case EvaluationResult.Denied denied ->
          Response.decision(seq, Verdict.DENY, denied.policies());
      case EvaluationResult.Failed failed ->
          Response.failed(
              seq,
              switch (failed.failure()) {
                case INVALID_REQUEST -> WireFailure.INVALID_REQUEST;
                case INVALID_POLICIES -> WireFailure.INVALID_POLICIES;
                case EVALUATION_ERROR, TIMEOUT, UNAVAILABLE -> WireFailure.EVALUATION_ERROR;
              });
    };
  }

  /** Whether the configured native library (if any) matches its pinned digest. */
  public static boolean nativeLibraryTrusted(Map<String, String> env) {
    String library = env.get(ENV_NATIVE_LIBRARY);
    if (library == null || library.isEmpty()) {
      // Development only: the broker refuses this outside DEV/CI (FG-CFG-POLICY-NATIVE).
      return true;
    }
    String expected = env.get(ENV_NATIVE_SHA256);
    if (expected == null || !expected.matches("[0-9a-f]{64}")) {
      return false;
    }
    try {
      MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
      String actual = HexFormat.of().formatHex(sha256.digest(Files.readAllBytes(Path.of(library))));
      return MessageDigest.isEqual(
          actual.getBytes(StandardCharsets.US_ASCII), expected.getBytes(StandardCharsets.US_ASCII));
    } catch (IOException | NoSuchAlgorithmException | RuntimeException e) {
      return false;
    }
  }
}
