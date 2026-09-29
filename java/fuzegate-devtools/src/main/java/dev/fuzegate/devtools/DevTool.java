package dev.fuzegate.devtools;

import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jwt.JWTClaimsSet;
import dev.fuzegate.identity.SigningKeys;
import dev.fuzegate.identity.TokenIssuer;
import dev.fuzegate.identity.TokenProfile;
import dev.fuzegate.identity.WorkloadIdentity;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * DEVELOPMENT-ONLY command-line tool. Every command first passes {@link DevEnvironmentGate}.
 *
 * <pre>
 *   keys &lt;dir&gt;                       synthetic workload + broker-service issuer keys (if absent)
 *   mint &lt;key&gt; &lt;issuer&gt; &lt;workload&gt; &lt;tenant&gt; &lt;run&gt; &lt;out&gt; [variant]
 *                                     synthetic workload token written to a file; variant is one
 *                                     of valid (default), expired, wrong-audience
 *   provision-dev-fixtures            synthetic registry, authority grants + task records
 *                                     (migration role; env vars
 *                                     FUZEGATE_MIGRATION_JDBC_URL/_USER/_PASSWORD)
 *   policy-keys &lt;dir&gt; &lt;tenant,...&gt;     synthetic policy AUTHOR + REVIEWER signing keys and the
 *                                     pinned trust file (public keys only), if absent
 *   policy-bundle &lt;dir&gt; &lt;tenant&gt; &lt;environment&gt; &lt;revision&gt; &lt;days&gt; &lt;out&gt;
 *                                     the synthetic pilot baseline, signed by both keys
 * </pre>
 *
 * <p>Tokens and keys are written to files with owner-only permissions where the filesystem supports
 * it, and never printed.
 */
@SuppressWarnings("JavaUtilDate") // Nimbus takes claim times as java.util.Date.
public final class DevTool {

  private DevTool() {}

  public static void main(String[] args) throws Exception {
    DevEnvironmentGate.require(System.getenv());
    if (args.length == 0) {
      usage();
      return;
    }
    switch (args[0]) {
      case "keys" -> keys(Path.of(arg(args, 1)));
      case "mint" ->
          mint(
              Path.of(arg(args, 1)),
              arg(args, 2),
              arg(args, 3),
              arg(args, 4),
              arg(args, 5),
              Path.of(arg(args, 6)),
              args.length > 7 ? args[7] : "valid");
      case "provision-dev-fixtures" -> provision();
      case "mint-operator" ->
          mintOperator(
              Path.of(arg(args, 1)), arg(args, 2), Path.of(arg(args, 3)), Path.of(arg(args, 4)));
      case "policy-keys" ->
          DevPolicy.keys(
              Path.of(arg(args, 1)),
              java.util.Arrays.stream(arg(args, 2).split(","))
                  .map(dev.fuzegate.contracts.model.TenantId::new)
                  .toList(),
              DevTool::writeSecretUnchecked);
      case "policy-bundle" -> {
        Path out = Path.of(arg(args, 6));
        DevPolicy.sign(
            Path.of(arg(args, 1)),
            new dev.fuzegate.contracts.model.TenantId(arg(args, 2)),
            dev.fuzegate.contracts.model.Environment.valueOf(arg(args, 3)),
            Long.parseLong(arg(args, 4)),
            Duration.ofDays(Long.parseLong(arg(args, 5))),
            out);
        System.out.println("devtools: wrote a signed synthetic policy bundle " + out.getFileName());
      }
      default -> usage();
    }
  }

  static void keys(Path dir) throws IOException {
    Files.createDirectories(dir);
    writeKeyPair(dir, "workload-issuer", "wl-dev-" + shortId());
    writeKeyPair(dir, "service-issuer", "svc-dev-" + shortId());
    writeKeyPair(dir, "operator-issuer", "op-dev-" + shortId());
    System.out.println("devtools: synthetic issuer keys present in " + dir.getFileName());
  }

  private static void writeKeyPair(Path dir, String name, String keyId) throws IOException {
    Path privateFile = dir.resolve(name + ".private.jwk");
    Path trustRoot = dir.resolve(name + ".trust-root.jwks.json");
    if (Files.exists(privateFile) && Files.exists(trustRoot)) {
      return;
    }
    ECKey key = SigningKeys.generate(keyId);
    writeSecret(privateFile, SigningKeys.privateJwk(key));
    Files.writeString(trustRoot, SigningKeys.publicJwkSet(key), StandardCharsets.UTF_8);
  }

  static void mint(
      Path keyFile,
      String issuer,
      String workload,
      String tenant,
      String run,
      Path out,
      String variant)
      throws IOException {
    TokenIssuer tokens = TokenIssuer.load(keyFile, issuer);
    Instant now = Instant.now();
    Map<String, String> claims = new HashMap<>();
    claims.put(WorkloadIdentity.CLAIM_TENANT, tenant);
    claims.put(WorkloadIdentity.CLAIM_RUN, run);
    String token =
        switch (variant.toLowerCase(Locale.ROOT)) {
          case "valid" ->
              tokens.issue(
                  TokenProfile.workload(issuer),
                  workload,
                  TokenProfile.WORKLOAD_MAX_LIFETIME,
                  claims,
                  now);
          case "expired" ->
              tokens.sign(
                  TokenProfile.WORKLOAD_TYPE,
                  claims(
                      issuer,
                      workload,
                      TokenProfile.WORKLOAD_AUDIENCE,
                      claims,
                      now.minus(Duration.ofMinutes(20)),
                      now.minus(Duration.ofMinutes(10))));
          case "wrong-audience" ->
              tokens.sign(
                  TokenProfile.WORKLOAD_TYPE,
                  claims(
                      issuer,
                      workload,
                      TokenProfile.EXECUTOR_AUDIENCE,
                      claims,
                      now,
                      now.plus(Duration.ofMinutes(10))));
          default -> throw new IllegalArgumentException("unknown token variant");
        };
    writeSecret(out, token);
    System.out.println("devtools: wrote a " + variant + " synthetic workload token");
  }

  /**
   * Phase 11: operator tokens for the supervisor, one per request line of {@code spec} ({@code
   * <name> <subject> <GET|POST> <path> <body-file or ->}); each token is bound to its method, path
   * and body, single use, and lives two minutes. Written to {@code <out>/<name>}, never printed.
   */
  static void mintOperator(Path keyFile, String issuer, Path spec, Path out) throws IOException {
    TokenIssuer tokens = TokenIssuer.load(keyFile, issuer);
    Files.createDirectories(out);
    int minted = 0;
    for (String line : Files.readAllLines(spec, StandardCharsets.UTF_8)) {
      String[] f = line.strip().split(" ", -1);
      if (f.length != 5) {
        continue;
      }
      byte[] body = "-".equals(f[4]) ? new byte[0] : Files.readAllBytes(spec.resolveSibling(f[4]));
      writeSecret(
          out.resolve(f[0]),
          dev.fuzegate.identity.OperatorTokens.issue(
              tokens, f[1], f[2], f[3], body, Instant.now()));
      minted++;
    }
    System.out.println("devtools: wrote " + minted + " synthetic operator tokens");
  }

  private static JWTClaimsSet claims(
      String issuer,
      String subject,
      String audience,
      Map<String, String> custom,
      Instant issuedAt,
      Instant expiresAt) {
    JWTClaimsSet.Builder builder =
        new JWTClaimsSet.Builder()
            .issuer(issuer)
            .subject(subject)
            .audience(audience)
            .jwtID(UUID.randomUUID().toString())
            .issueTime(Date.from(issuedAt))
            .expirationTime(Date.from(expiresAt));
    custom.forEach(builder::claim);
    return builder.build();
  }

  static void provision() throws SQLException {
    String url = requiredEnv("FUZEGATE_MIGRATION_JDBC_URL");
    String user = requiredEnv("FUZEGATE_MIGRATION_USER");
    String password = requiredEnv("FUZEGATE_MIGRATION_PASSWORD");
    if (!url.startsWith("jdbc:postgresql://")) {
      throw new IllegalArgumentException("a PostgreSQL JDBC URL is required");
    }
    try (Connection connection = DriverManager.getConnection(url, user, password)) {
      DevFixtures.provision(connection, Instant.now());
    }
    System.out.println("devtools: development-only synthetic task records provisioned");
  }

  private static void writeSecret(Path file, String value) throws IOException {
    Files.writeString(
        file,
        value,
        StandardCharsets.UTF_8,
        StandardOpenOption.CREATE,
        StandardOpenOption.TRUNCATE_EXISTING,
        StandardOpenOption.WRITE);
    try {
      Files.setPosixFilePermissions(
          file, java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));
    } catch (UnsupportedOperationException | IOException e) {
      // Non-POSIX filesystem (e.g. a Windows bind mount); the file stays in a git-ignored folder.
    }
  }

  private static void writeSecretUnchecked(Path file, String value) {
    try {
      writeSecret(file, value);
    } catch (IOException e) {
      throw new java.io.UncheckedIOException(e);
    }
  }

  private static String requiredEnv(String name) {
    String value = System.getenv(name);
    if (value == null || value.isBlank()) {
      throw new IllegalStateException("required environment variable missing: " + name);
    }
    return value;
  }

  private static String arg(String[] args, int index) {
    if (args.length <= index) {
      throw new IllegalArgumentException("missing argument " + index);
    }
    return args[index];
  }

  private static String shortId() {
    return UUID.randomUUID().toString().substring(0, 8);
  }

  private static void usage() {
    System.out.println(
        "usage: keys <dir> | mint <key> <issuer> <workload> <tenant> <run> <out> [variant]"
            + " | mint-operator <key> <issuer> <spec> <out-dir>"
            + " | provision-dev-fixtures | policy-keys <dir> <tenants>"
            + " | policy-bundle <dir> <tenant> <environment> <revision> <days> <out>");
  }
}
