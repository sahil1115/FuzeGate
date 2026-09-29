package dev.fuzegate.devtools;

import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;
import dev.fuzegate.policy.bundle.BundleSigning;
import dev.fuzegate.policy.bundle.BundleTrust;
import dev.fuzegate.policy.bundle.KeyRole;
import dev.fuzegate.policy.bundle.PilotBaseline;
import dev.fuzegate.policy.bundle.PolicyBundle;
import dev.fuzegate.policy.bundle.SignedPolicyBundle;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.function.BiConsumer;

/**
 * DEVELOPMENT-ONLY offline policy signing (ADR-0009). Creates a synthetic AUTHOR and REVIEWER key
 * pair and the pinned trust file (public keys only), and signs the synthetic pilot baseline for a
 * tenant and environment. Private keys stay in the local, git-ignored working directory; they are
 * never mounted into the broker, the evaluator or a workload.
 */
final class DevPolicy {

  static final String AUTHOR_KEY = "policy-author.private.json";
  static final String REVIEWER_KEY = "policy-reviewer.private.json";
  static final String TRUST_FILE = "policy-trust.json";
  static final String AUTHOR_ID = "pb-dev-author-1";
  static final String REVIEWER_ID = "pb-dev-reviewer-1";

  private static final ObjectSpec PRIVATE_KEY =
      ObjectSpec.builder("DevPolicyPrivateKey", "Development-only bundle signing key.")
          .required("key_id", Types.identifier("Key id."))
          .required("role", Types.enumOf(KeyRole.class, "Role."))
          .required("private_key", Types.opaqueVersion("Base64url PKCS#8 Ed25519 key."))
          .build();

  private DevPolicy() {}

  /** Writes the key pairs and trust file if absent, scoped to the given tenants. */
  static void keys(Path dir, List<TenantId> tenants, BiConsumer<Path, String> writeSecret)
      throws IOException {
    Files.createDirectories(dir);
    Path trustFile = dir.resolve(TRUST_FILE);
    if (Files.exists(dir.resolve(AUTHOR_KEY))
        && Files.exists(dir.resolve(REVIEWER_KEY))
        && Files.exists(trustFile)) {
      return;
    }
    KeyPair author = BundleSigning.generate();
    KeyPair reviewer = BundleSigning.generate();
    writeSecret.accept(dir.resolve(AUTHOR_KEY), privateKey(AUTHOR_ID, KeyRole.AUTHOR, author));
    writeSecret.accept(
        dir.resolve(REVIEWER_KEY), privateKey(REVIEWER_ID, KeyRole.REVIEWER, reviewer));
    Instant notAfter = Instant.now().plus(Duration.ofDays(90)).truncatedTo(ChronoUnit.MILLIS);
    BundleTrust trust =
        BundleTrust.of(
            List.of(
                new BundleTrust.PinnedKey(
                    AUTHOR_ID, KeyRole.AUTHOR, author.getPublic(), notAfter, tenants),
                new BundleTrust.PinnedKey(
                    REVIEWER_ID, KeyRole.REVIEWER, reviewer.getPublic(), notAfter, tenants)));
    Files.write(trustFile, CanonicalJson.bytes(trust.toJson()));
  }

  /** Signs the pilot baseline with the author and reviewer keys and writes the bundle file. */
  static void sign(
      Path dir,
      TenantId tenant,
      Environment environment,
      long revision,
      Duration validity,
      Path out)
      throws IOException {
    PolicyBundle bundle =
        PilotBaseline.bundle(tenant, environment, revision, Instant.now(), validity);
    List<SignedPolicyBundle.Signature> signatures = new ArrayList<>();
    for (String file : List.of(AUTHOR_KEY, REVIEWER_KEY)) {
      byte[] bytes = Files.readAllBytes(dir.resolve(file));
      String keyId =
          Contracts.parse(
              bytes, new ParseLimits(4_096, 2, 512, 8), PRIVATE_KEY, f -> f.string("key_id"));
      PrivateKey key =
          BundleSigning.decodePrivate(
              Contracts.parse(
                  bytes,
                  new ParseLimits(4_096, 2, 512, 8),
                  PRIVATE_KEY,
                  f -> f.string("private_key")));
      signatures.add(new SignedPolicyBundle.Signature(keyId, BundleSigning.sign(bundle, key)));
    }
    Files.write(out, new SignedPolicyBundle(bundle, signatures).toBytes());
  }

  private static String privateKey(String keyId, KeyRole role, KeyPair pair) {
    return new String(
        CanonicalJson.bytes(
            JsonObject.builder()
                .put("key_id", keyId)
                .put("role", role.wire())
                .put("private_key", BundleSigning.encodePrivate(pair.getPrivate()))
                .build()),
        StandardCharsets.UTF_8);
  }
}
