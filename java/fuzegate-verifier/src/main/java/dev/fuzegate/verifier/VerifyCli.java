package dev.fuzegate.verifier;

import dev.fuzegate.contracts.json.PrettyJson;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * {@code fuzegate-verify}: the customer's independent evidence verifier (Phase 14, ADR-0020).
 *
 * <pre>
 * fuzegate-verify --export DIR --trust-root FILE --trust-root-sha256 HEX
 *                 [--witness-state FILE] [--payload-keys FILE] [--provider-records FILE]
 *                 [--now ISO-8601]
 * </pre>
 *
 * Prints the JSON report to standard output. Exit codes: 0 verified to the witnessed head; 2
 * verified but only as a valid prefix or with witness lag; 1 failed; 3 inputs refused (the trust
 * root is missing, unpinned or malformed, or the arguments are wrong). It makes no network
 * connection and reads nothing but the named files.
 */
public final class VerifyCli {

  public static final int REFUSED = 3;

  private static final Set<String> OPTIONS =
      Set.of(
          "--export",
          "--trust-root",
          "--trust-root-sha256",
          "--witness-state",
          "--payload-keys",
          "--provider-records",
          "--now");

  private VerifyCli() {}

  public static void main(String[] args) {
    System.exit(run(args, System.out, System.err));
  }

  public static int run(String[] args, PrintStream out, PrintStream err) {
    Map<String, String> o = new HashMap<>();
    for (int i = 0; i < args.length; i++) {
      if (!OPTIONS.contains(args[i]) || i + 1 >= args.length || o.containsKey(args[i])) {
        err.println(
            "usage: fuzegate-verify --export DIR --trust-root FILE --trust-root-sha256 HEX"
                + " [--witness-state FILE] [--payload-keys FILE] [--provider-records FILE] [--now ISO]");
        return REFUSED;
      }
      o.put(args[i], args[++i]);
    }
    if (!o.containsKey("--export") || !o.containsKey("--trust-root")) {
      err.println("refused: --export and --trust-root are required");
      return REFUSED;
    }
    TrustRoot trust;
    try {
      trust =
          TrustRoot.load(
              Files.readAllBytes(Path.of(o.get("--trust-root"))), o.get("--trust-root-sha256"));
    } catch (TrustRoot.Refused e) {
      err.println("refused: " + e.getMessage());
      return REFUSED;
    } catch (IOException e) {
      err.println("refused: the trust root could not be read");
      return REFUSED;
    }
    Path export = Path.of(o.get("--export"));
    if (!Files.isDirectory(export)) {
      err.println("refused: the export is not a directory");
      return REFUSED;
    }
    Instant now;
    try {
      now = o.containsKey("--now") ? Instant.parse(o.get("--now")) : Instant.now();
    } catch (DateTimeParseException e) {
      err.println("refused: --now is not an ISO-8601 instant");
      return REFUSED;
    }
    try {
      EvidenceVerifier.Result result =
          EvidenceVerifier.verify(
              new EvidenceVerifier.Inputs(
                  export,
                  trust,
                  optional(o, "--witness-state"),
                  optional(o, "--payload-keys"),
                  optional(o, "--provider-records"),
                  now));
      out.println(PrettyJson.string(result.report()));
      return result.verdict().exitCode();
    } catch (IOException | RuntimeException e) {
      err.println("refused: an input could not be read (" + e.getClass().getSimpleName() + ")");
      return REFUSED;
    }
  }

  private static Optional<byte[]> optional(Map<String, String> o, String name) throws IOException {
    return o.containsKey(name)
        ? Optional.of(Files.readAllBytes(Path.of(o.get(name))))
        : Optional.empty();
  }
}
