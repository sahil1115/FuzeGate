package dev.fuzegate.policy.bundle;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.policy.bundle.BundleTrust.PinnedKey;
import dev.fuzegate.policy.cedar.CedarSchema;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

/**
 * Verifies a bundle file against the pinned trust file (ADR-0009). Every signature present must
 * verify with a pinned, unexpired key scoped to the bundle's tenant; a single bad signature rejects
 * the whole bundle rather than being ignored. At least one AUTHOR signature is required. The bundle
 * must bind the platform Cedar schema and be inside its validity window.
 */
public final class BundleVerifier {

  /** Tolerated clock skew for a bundle's signing time. */
  public static final Duration MAX_SKEW = Duration.ofMinutes(5);

  private final BundleTrust trust;

  public BundleVerifier(BundleTrust trust) {
    this.trust = trust;
  }

  public VerifiedBundle verify(byte[] file, Instant now) {
    SignedPolicyBundle signed;
    try {
      signed = SignedPolicyBundle.parse(file);
    } catch (ContractViolation e) {
      throw new BundleRejectedException(BundleRejection.MALFORMED, e.code().name());
    }
    return verify(signed, now);
  }

  public VerifiedBundle verify(SignedPolicyBundle signed, Instant now) {
    PolicyBundle bundle = signed.bundle();
    String author = null;
    String reviewer = null;
    for (SignedPolicyBundle.Signature signature : signed.signatures()) {
      PinnedKey key =
          trust
              .key(signature.keyId())
              .orElseThrow(
                  () ->
                      new BundleRejectedException(
                          BundleRejection.UNKNOWN_KEY, "signature by an unpinned key"));
      if (!now.isBefore(key.notAfter())) {
        throw new BundleRejectedException(BundleRejection.KEY_EXPIRED, key.keyId());
      }
      if (!key.tenants().contains(bundle.tenant())) {
        throw new BundleRejectedException(BundleRejection.KEY_NOT_SCOPED, key.keyId());
      }
      if (!BundleSigning.verify(bundle, signature.value(), key.publicKey())) {
        throw new BundleRejectedException(BundleRejection.BAD_SIGNATURE, key.keyId());
      }
      switch (key.role()) {
        case AUTHOR -> author = key.keyId();
        case REVIEWER -> reviewer = key.keyId();
      }
    }
    if (author == null) {
      throw new BundleRejectedException(BundleRejection.NOT_AUTHOR_SIGNED, "no author signature");
    }
    if (!CedarSchema.DIGEST.equals(bundle.schemaDigest())) {
      throw new BundleRejectedException(BundleRejection.SCHEMA_MISMATCH, "schema digest");
    }
    if (bundle.issuedAt().isAfter(now.plus(MAX_SKEW))) {
      throw new BundleRejectedException(BundleRejection.ISSUED_IN_FUTURE, "issued_at");
    }
    if (!now.isBefore(bundle.expiresAt())) {
      throw new BundleRejectedException(BundleRejection.EXPIRED, "expires_at");
    }
    return new VerifiedBundle(bundle, bundle.digest(), author, Optional.ofNullable(reviewer));
  }
}
