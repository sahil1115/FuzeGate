package dev.fuzegate.policy.bundle;

import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.digest.Digests;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/**
 * Ed25519 signatures over a bundle's domain-separated canonical bytes, using the JDK's EdDSA
 * provider only (no custom cryptography). The signed bytes are {@code
 * "fuzegate:policy-bundle-signature:v1" || 0x0A || RFC8785(bundle)}, so a bundle signature can
 * never be confused with any other FuzeGate signature or digest.
 *
 * <p>Private keys are used only by the offline signing tool (devtools in DEV/CI). The broker and
 * the evaluator only ever hold public keys from the pinned trust file.
 */
public final class BundleSigning {

  public static final String ALGORITHM = "Ed25519";

  /** Encoded Ed25519 signature length in bytes. */
  public static final int SIGNATURE_BYTES = 64;

  private BundleSigning() {}

  public static KeyPair generate() {
    try {
      return KeyPairGenerator.getInstance(ALGORITHM).generateKeyPair();
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("Ed25519 unavailable", e);
    }
  }

  public static String sign(PolicyBundle bundle, PrivateKey key) {
    try {
      Signature signer = Signature.getInstance(ALGORITHM);
      signer.initSign(key);
      signer.update(Digests.signingInput(DigestDomain.POLICY_BUNDLE_SIGNATURE, bundle.toJson()));
      return Base64.getUrlEncoder().withoutPadding().encodeToString(signer.sign());
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("bundle signing failed", e);
    }
  }

  /** Verifies one signature; any malformed input is simply not a valid signature. */
  public static boolean verify(PolicyBundle bundle, String signature, PublicKey key) {
    byte[] raw;
    try {
      raw = Base64.getUrlDecoder().decode(signature);
    } catch (IllegalArgumentException e) {
      return false;
    }
    if (raw.length != SIGNATURE_BYTES || signature.indexOf('=') >= 0) {
      return false;
    }
    try {
      Signature verifier = Signature.getInstance(ALGORITHM);
      verifier.initVerify(key);
      verifier.update(Digests.signingInput(DigestDomain.POLICY_BUNDLE_SIGNATURE, bundle.toJson()));
      return verifier.verify(raw);
    } catch (GeneralSecurityException e) {
      return false;
    }
  }

  public static String encodePublic(PublicKey key) {
    return Base64.getUrlEncoder().withoutPadding().encodeToString(key.getEncoded());
  }

  public static String encodePrivate(PrivateKey key) {
    return Base64.getUrlEncoder().withoutPadding().encodeToString(key.getEncoded());
  }

  /** Decodes an X.509 SubjectPublicKeyInfo; anything that is not an Ed25519 key is refused. */
  public static PublicKey decodePublic(String encoded) {
    try {
      PublicKey key =
          KeyFactory.getInstance(ALGORITHM)
              .generatePublic(new X509EncodedKeySpec(Base64.getUrlDecoder().decode(encoded)));
      if (!"EdDSA".equals(key.getAlgorithm()) && !ALGORITHM.equals(key.getAlgorithm())) {
        throw new IllegalArgumentException("not an Ed25519 key");
      }
      return key;
    } catch (GeneralSecurityException | IllegalArgumentException e) {
      throw new IllegalArgumentException("invalid Ed25519 public key", e);
    }
  }

  public static PrivateKey decodePrivate(String encoded) {
    try {
      return KeyFactory.getInstance(ALGORITHM)
          .generatePrivate(new PKCS8EncodedKeySpec(Base64.getUrlDecoder().decode(encoded)));
    } catch (GeneralSecurityException | IllegalArgumentException e) {
      throw new IllegalArgumentException("invalid Ed25519 private key", e);
    }
  }
}
