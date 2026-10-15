package dev.fuzegate.e2e;

import dev.fuzegate.testing.DevIdentityProvider;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Set;

/**
 * TEST-ONLY local demo custody tool (DEMO-01; ADR-0021 note). It only generates the development
 * IdP's signing key and mints human identity tokens with it, writing each to a file and never
 * printing a value. Workload and operator keys and tokens come from the existing devtools ({@code
 * keys}, {@code mint}, {@code mint-operator}). Refused outside DEV/CI.
 *
 * <pre>
 *   idp-key &lt;out-file&gt;
 *   human &lt;key-file&gt; &lt;issuer&gt; &lt;subject&gt; &lt;out-file&gt;
 * </pre>
 */
public final class LocalDemoTokens {

  /** The synthetic humans the demo seeds (the approver); nobody else gets a token here. */
  static final Set<String> HUMANS = Set.of(ControlPlane.ALICE_SUBJECT);

  private LocalDemoTokens() {}

  public static void main(String[] args) throws IOException {
    String environment = System.getenv().getOrDefault("FUZEGATE_ENVIRONMENT", "");
    if (!Set.of("DEV", "CI").contains(environment)
        || !"true".equals(System.getenv("FUZEGATE_DEV_SYNTHETIC_FIXTURES_ENABLED"))) {
      throw new IllegalStateException("FG-DEMO-REFUSED: demo custody tools run only in DEV/CI");
    }
    if (args.length == 2 && args[0].equals("idp-key")) {
      write(Path.of(args[1]), DevIdentityProvider.generateKey().toJSONString(), true);
      System.out.println("demo-tokens: wrote the development IdP key");
    } else if (args.length == 5 && args[0].equals("human")) {
      if (!HUMANS.contains(args[3])) {
        throw new IllegalArgumentException("not a seeded demo human");
      }
      if (!args[2].matches("http://127\\.0\\.0\\.1:[0-9]{1,5}/dev-idp")) {
        throw new IllegalArgumentException("not the demo's development IdP issuer");
      }
      write(
          Path.of(args[4]),
          DevIdentityProvider.mint(DevIdentityProvider.loadKey(Path.of(args[1])), args[2], args[3]),
          false);
      System.out.println("demo-tokens: wrote a 5-minute human token");
    } else {
      throw new IllegalArgumentException(
          "usage: idp-key <out-file> | human <key-file> <issuer> <subject> <out-file>");
    }
  }

  /** Writes a secret file; a key is never overwritten. */
  private static void write(Path file, String value, boolean createNew) throws IOException {
    Files.createDirectories(file.getParent());
    Files.writeString(
        file,
        value,
        StandardCharsets.UTF_8,
        createNew
            ? new StandardOpenOption[] {StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE}
            : new StandardOpenOption[] {
              StandardOpenOption.CREATE,
              StandardOpenOption.TRUNCATE_EXISTING,
              StandardOpenOption.WRITE
            });
    try {
      Files.setPosixFilePermissions(
          file, java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));
    } catch (UnsupportedOperationException | IOException e) {
      // A Windows bind mount: the file stays in the git-ignored invocation custody directory.
    }
  }
}
