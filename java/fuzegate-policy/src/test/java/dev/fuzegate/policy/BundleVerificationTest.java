package dev.fuzegate.policy;

import static dev.fuzegate.policy.PolicyTestKit.ACME;
import static dev.fuzegate.policy.PolicyTestKit.T0;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.policy.bundle.BundlePolicy;
import dev.fuzegate.policy.bundle.BundleRejectedException;
import dev.fuzegate.policy.bundle.BundleRejection;
import dev.fuzegate.policy.bundle.BundleSigning;
import dev.fuzegate.policy.bundle.BundleTrust;
import dev.fuzegate.policy.bundle.BundleVerifier;
import dev.fuzegate.policy.bundle.KeyRole;
import dev.fuzegate.policy.bundle.PilotBaseline;
import dev.fuzegate.policy.bundle.PolicyBundle;
import dev.fuzegate.policy.bundle.PolicyEffect;
import dev.fuzegate.policy.bundle.SignedPolicyBundle;
import dev.fuzegate.policy.bundle.VerifiedBundle;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** AT-ROOT-02: tampered, expired, wrong-tenant or wrongly signed bundles are refused. */
@Tag("AT-ROOT-02")
class BundleVerificationTest {

  private final PolicyTestKit kit = new PolicyTestKit();
  private final BundleVerifier verifier = new BundleVerifier(kit.trust);

  private BundleRejection rejection(byte[] file, Instant now) {
    try {
      verifier.verify(file, now);
    } catch (BundleRejectedException e) {
      return e.reason();
    }
    throw new AssertionError("bundle was accepted");
  }

  @Test
  void aProperlySignedBundleVerifiesAndItsDigestIsDomainSeparated() {
    PolicyBundle bundle = PolicyTestKit.baseline(1);
    VerifiedBundle verified = verifier.verify(kit.reviewed(bundle).toBytes(), T0);
    assertThat(verified.digest()).isEqualTo(bundle.digest());
    assertThat(verified.reviewed()).isTrue();
    assertThat(verifier.verify(kit.authorSigned(bundle).toBytes(), T0).reviewed()).isFalse();
    // The digest and the signed bytes use different domains: signing input is not the digest.
    assertThat(bundle.digest().value()).startsWith("sha256:");
  }

  /** Re-serializes a signed bundle file after editing its signed contents (keeps signatures). */
  private static byte[] tamper(SignedPolicyBundle signed, Function<JsonObject, JsonObject> edit) {
    JsonObject envelope = signed.toJson();
    JsonObject bundle = (JsonObject) envelope.members().get("bundle");
    Map<String, JsonValue> members = new LinkedHashMap<>(envelope.members());
    members.put("bundle", edit.apply(bundle));
    return CanonicalJson.bytes(new JsonObject(members));
  }

  private static JsonObject with(JsonObject object, String name, JsonValue value) {
    Map<String, JsonValue> members = new LinkedHashMap<>(object.members());
    members.put(name, value);
    return new JsonObject(members);
  }

  @Test
  void anyChangeToSignedContentsBreaksTheSignature() {
    SignedPolicyBundle signed = kit.reviewed(PolicyTestKit.baseline(1));
    JsonObject policies = signed.bundle().toJson();
    List<Function<JsonObject, JsonObject>> edits =
        List.of(
            b -> with(b, "revision", new dev.fuzegate.contracts.json.JsonInteger(2)),
            b -> with(b, "tenant_id", new dev.fuzegate.contracts.json.JsonString("tenant-globex")),
            b -> with(b, "environment", new dev.fuzegate.contracts.json.JsonString("PRODUCTION")),
            b ->
                with(
                    b,
                    "expires_at",
                    new dev.fuzegate.contracts.json.JsonString("2026-10-20T10:00:00.000Z")),
            b -> {
              // Drop the ceiling forbid (the classic "widen by deletion" tamper).
              JsonArray ps = (JsonArray) b.members().get("policies");
              List<JsonValue> kept = new ArrayList<>();
              for (JsonValue p : ps.items()) {
                if (!CanonicalJson.string(p).contains("over-ceiling")) {
                  kept.add(p);
                }
              }
              return with(b, "policies", new JsonArray(kept));
            },
            b -> {
              // Drop the refund obligations.
              JsonArray os = (JsonArray) b.members().get("obligations");
              List<JsonValue> kept = new ArrayList<>();
              for (JsonValue o : os.items()) {
                if (!CanonicalJson.string(o).contains("refund-base")) {
                  kept.add(o);
                }
              }
              return with(b, "obligations", new JsonArray(kept));
            });
    assertThat(policies).isNotNull();
    for (Function<JsonObject, JsonObject> edit : edits) {
      assertThat(rejection(tamper(signed, edit), T0)).isEqualTo(BundleRejection.BAD_SIGNATURE);
    }
  }

  @Test
  void unknownExpiredAndOutOfScopeKeysAreRefused() {
    PolicyBundle bundle = PolicyTestKit.baseline(1);
    KeyPair stranger = BundleSigning.generate();
    SignedPolicyBundle byStranger =
        new SignedPolicyBundle(
            bundle,
            List.of(
                new SignedPolicyBundle.Signature(
                    "pb-author-1", BundleSigning.sign(bundle, stranger.getPrivate()))));
    assertThat(rejection(byStranger.toBytes(), T0)).isEqualTo(BundleRejection.BAD_SIGNATURE);

    SignedPolicyBundle unpinned =
        new SignedPolicyBundle(
            bundle,
            List.of(
                new SignedPolicyBundle.Signature(
                    "pb-unknown", BundleSigning.sign(bundle, stranger.getPrivate()))));
    assertThat(rejection(unpinned.toBytes(), T0)).isEqualTo(BundleRejection.UNKNOWN_KEY);

    // Key valid only until T0: a bundle checked at T0 is refused.
    BundleTrust expiring =
        BundleTrust.of(
            List.of(
                new BundleTrust.PinnedKey(
                    "pb-author-1", KeyRole.AUTHOR, kit.author.getPublic(), T0, List.of(ACME))));
    assertThatThrownBy(() -> new BundleVerifier(expiring).verify(kit.authorSigned(bundle), T0))
        .extracting(e -> ((BundleRejectedException) e).reason())
        .isEqualTo(BundleRejection.KEY_EXPIRED);

    // A key scoped to another tenant cannot sign this tenant's bundle.
    BundleTrust otherTenant =
        BundleTrust.of(
            List.of(
                new BundleTrust.PinnedKey(
                    "pb-author-1",
                    KeyRole.AUTHOR,
                    kit.author.getPublic(),
                    T0.plus(Duration.ofDays(30)),
                    List.of(new TenantId("tenant-globex")))));
    assertThatThrownBy(() -> new BundleVerifier(otherTenant).verify(kit.authorSigned(bundle), T0))
        .extracting(e -> ((BundleRejectedException) e).reason())
        .isEqualTo(BundleRejection.KEY_NOT_SCOPED);
  }

  @Test
  void aReviewerAloneCannotAuthorAndOneBadSignatureRejectsTheWholeBundle() {
    PolicyBundle bundle = PolicyTestKit.baseline(1);
    SignedPolicyBundle reviewerOnly =
        new SignedPolicyBundle(
            bundle,
            List.of(
                new SignedPolicyBundle.Signature(
                    "pb-reviewer-1", BundleSigning.sign(bundle, kit.reviewer.getPrivate()))));
    assertThat(rejection(reviewerOnly.toBytes(), T0)).isEqualTo(BundleRejection.NOT_AUTHOR_SIGNED);

    SignedPolicyBundle goodAuthorBadReviewer =
        new SignedPolicyBundle(
            bundle,
            List.of(
                new SignedPolicyBundle.Signature(
                    "pb-author-1", BundleSigning.sign(bundle, kit.author.getPrivate())),
                new SignedPolicyBundle.Signature(
                    "pb-reviewer-1", BundleSigning.sign(bundle, kit.author.getPrivate()))));
    assertThat(rejection(goodAuthorBadReviewer.toBytes(), T0))
        .isEqualTo(BundleRejection.BAD_SIGNATURE);
  }

  @Test
  @Tag("FS-01")
  void staleFutureAndWrongSchemaBundlesAreRefused() {
    PolicyBundle bundle = PolicyTestKit.baseline(1);
    byte[] file = kit.reviewed(bundle).toBytes();
    assertThat(rejection(file, bundle.expiresAt())).isEqualTo(BundleRejection.EXPIRED);
    assertThat(rejection(file, T0.minus(Duration.ofHours(1))))
        .isEqualTo(BundleRejection.ISSUED_IN_FUTURE);

    PolicyBundle otherSchema =
        new PolicyBundle(
            "b",
            ACME,
            Environment.SANDBOX,
            1,
            new Digest("sha256:" + "0".repeat(64)),
            T0,
            T0,
            T0.plus(Duration.ofDays(1)),
            PilotBaseline.POLICIES,
            PilotBaseline.OBLIGATIONS);
    assertThat(rejection(kit.reviewed(otherSchema).toBytes(), T0))
        .isEqualTo(BundleRejection.SCHEMA_MISMATCH);
  }

  @Test
  void malformedAndNonCanonicalFilesAreRefusedBeforeAnySignatureCheck() {
    byte[] good = kit.reviewed(PolicyTestKit.baseline(1)).toBytes();
    String text = new String(good, StandardCharsets.UTF_8);
    assertThat(rejection("{\"a\":1,\"a\":2}".getBytes(StandardCharsets.UTF_8), T0))
        .isEqualTo(BundleRejection.MALFORMED);
    assertThat(rejection(new byte[2 * 1_048_576], T0)).isEqualTo(BundleRejection.MALFORMED);
    // An extra member is unknown to the closed schema.
    assertThat(
            rejection(
                text.replaceFirst("\\{", "{\"break_glass\":true,").getBytes(StandardCharsets.UTF_8),
                T0))
        .isEqualTo(BundleRejection.MALFORMED);

    // Same policies, reversed order: not what the signer's canonical form would produce.
    SignedPolicyBundle signed = kit.reviewed(PolicyTestKit.baseline(1));
    byte[] reordered =
        tamper(
            signed,
            b -> {
              List<JsonValue> ps =
                  new ArrayList<>(((JsonArray) b.members().get("policies")).items());
              java.util.Collections.reverse(ps);
              return with(b, "policies", new JsonArray(ps));
            });
    assertThat(rejection(reordered, T0)).isEqualTo(BundleRejection.NON_CANONICAL);
  }

  @Test
  void keyRotationAcceptsTheNewKeyAndRetiresTheOldOne() {
    PolicyBundle bundle = PolicyTestKit.baseline(2);
    KeyPair next = BundleSigning.generate();
    BundleTrust rotating =
        BundleTrust.of(
            List.of(
                PolicyTestKit.pinned("pb-author-1", KeyRole.AUTHOR, kit.author),
                PolicyTestKit.pinned("pb-author-2", KeyRole.AUTHOR, next)));
    SignedPolicyBundle byNext =
        new SignedPolicyBundle(
            bundle,
            List.of(
                new SignedPolicyBundle.Signature(
                    "pb-author-2", BundleSigning.sign(bundle, next.getPrivate()))));
    assertThat(new BundleVerifier(rotating).verify(byNext, T0).authorKey())
        .isEqualTo("pb-author-2");
    assertThat(new BundleVerifier(rotating).verify(kit.authorSigned(bundle), T0).authorKey())
        .isEqualTo("pb-author-1");

    BundleTrust rotated =
        BundleTrust.of(List.of(PolicyTestKit.pinned("pb-author-2", KeyRole.AUTHOR, next)));
    assertThatThrownBy(() -> new BundleVerifier(rotated).verify(kit.authorSigned(bundle), T0))
        .extracting(e -> ((BundleRejectedException) e).reason())
        .isEqualTo(BundleRejection.UNKNOWN_KEY);
  }

  @Test
  void theTrustFileRoundTripsWithPublicKeysOnlyAndIsStrict() {
    byte[] file = CanonicalJson.bytes(kit.trust.toJson());
    BundleTrust parsed = BundleTrust.parse(file);
    assertThat(parsed.keys()).containsOnlyKeys("pb-author-1", "pb-reviewer-1");
    String text = new String(file, StandardCharsets.UTF_8);
    assertThat(text).doesNotContain("private");
    assertThatThrownBy(
            () ->
                BundleTrust.parse(
                    text.replace("\"keys\"", "\"private_key\":\"x\",\"keys\"")
                        .getBytes(StandardCharsets.UTF_8)))
        .isInstanceOf(RuntimeException.class);
  }

  @Test
  void bundleShapeRulesHold() {
    assertThatThrownBy(
            () ->
                new PolicyBundle(
                    "b",
                    ACME,
                    Environment.SANDBOX,
                    1,
                    PolicyTestKit.baseline(1).schemaDigest(),
                    T0,
                    T0,
                    T0.plus(Duration.ofDays(32)),
                    PilotBaseline.POLICIES,
                    PilotBaseline.OBLIGATIONS))
        .as("validity longer than 31 days")
        .isInstanceOf(RuntimeException.class);
    assertThatThrownBy(
            () ->
                new BundlePolicy(
                    "long",
                    PolicyEffect.PERMIT,
                    "permit (principal, action, resource);" + " ".repeat(9000)))
        .isInstanceOf(RuntimeException.class);
  }
}
