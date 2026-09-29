package dev.fuzegate.e2e;

import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.devtools.DevFixtures;
import dev.fuzegate.policy.bundle.BundleSigning;
import dev.fuzegate.policy.bundle.BundleTrust;
import dev.fuzegate.policy.bundle.KeyRole;
import dev.fuzegate.policy.bundle.PilotBaseline;
import dev.fuzegate.policy.bundle.PolicyBundle;
import dev.fuzegate.policy.bundle.SignedPolicyBundle;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;

/**
 * Synthetic policy material for end-to-end tests: pinned trust (public keys only) and bundle
 * directories. The signing keys live only in this test JVM; the broker gets the trust file and the
 * signed bundle files, exactly as in a deployment.
 */
final class PolicyFiles {

  final KeyPair author = BundleSigning.generate();
  final KeyPair reviewer = BundleSigning.generate();
  final Path trustFile;
  private final Path root;

  PolicyFiles(Path root) throws IOException {
    this.root = root;
    Instant notAfter = Instant.now().plus(Duration.ofDays(30)).truncatedTo(ChronoUnit.MILLIS);
    List<TenantId> tenants = List.of(DevFixtures.ACME, DevFixtures.GLOBEX);
    BundleTrust trust =
        BundleTrust.of(
            List.of(
                new BundleTrust.PinnedKey(
                    "pb-e2e-author", KeyRole.AUTHOR, author.getPublic(), notAfter, tenants),
                new BundleTrust.PinnedKey(
                    "pb-e2e-reviewer", KeyRole.REVIEWER, reviewer.getPublic(), notAfter, tenants)));
    this.trustFile =
        Files.write(root.resolve("policy-trust.json"), CanonicalJson.bytes(trust.toJson()));
  }

  /** The pilot baseline for every synthetic tenant in SANDBOX, author- and reviewer-signed. */
  static List<PolicyBundle> baselines() {
    Instant now = Instant.now();
    return List.of(
        PilotBaseline.bundle(DevFixtures.ACME, Environment.SANDBOX, 1, now, Duration.ofDays(7)),
        PilotBaseline.bundle(DevFixtures.GLOBEX, Environment.SANDBOX, 1, now, Duration.ofDays(7)));
  }

  SignedPolicyBundle reviewed(PolicyBundle bundle) {
    return new SignedPolicyBundle(
        bundle,
        List.of(
            new SignedPolicyBundle.Signature(
                "pb-e2e-author", BundleSigning.sign(bundle, author.getPrivate())),
            new SignedPolicyBundle.Signature(
                "pb-e2e-reviewer", BundleSigning.sign(bundle, reviewer.getPrivate()))));
  }

  /** A new bundle directory holding the given files (name to bytes). */
  Path directory(String name, Map<String, byte[]> files) throws IOException {
    Path dir = Files.createDirectories(root.resolve(name));
    for (Map.Entry<String, byte[]> file : files.entrySet()) {
      Files.write(dir.resolve(file.getKey()), file.getValue());
    }
    return dir;
  }

  /** Broker properties for a bundle directory (expansion delay 0: DEV/CI only). */
  Map<String, String> brokerProperties(Path bundleDirectory) {
    return Map.of(
        "fuzegate.policy.trust-file", trustFile.toString(),
        "fuzegate.policy.bundle-directory", bundleDirectory.toString(),
        "fuzegate.policy.expansion-delay", "0s");
  }
}
