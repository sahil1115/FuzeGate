package dev.fuzegate.identity.grant;

import dev.fuzegate.contracts.action.ApprovalGrant;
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
 * Ed25519 signatures over approval grants, using the JDK's EdDSA provider only (no custom
 * cryptography). The signed bytes are {@code "fuzegate:approval-grant-signature:v1" || 0x0A ||
 * RFC8785(grant)}: a grant signature can never be confused with a policy bundle signature, a token
 * or any FuzeGate digest. The private key is held by the control service only; consumers (broker,
 * executor) hold public keys pinned in trusted configuration.
 */
public final class GrantSigning {

  public static final String ALGORITHM = "Ed25519";
  public static final int SIGNATURE_BYTES = 64;

  private GrantSigning() {}

  public static KeyPair generate() {
    try {
      return KeyPairGenerator.getInstance(ALGORITHM).generateKeyPair();
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("Ed25519 unavailable", e);
    }
  }

  public static String sign(ApprovalGrant grant, PrivateKey key) {
    try {
      Signature signer = Signature.getInstance(ALGORITHM);
      signer.initSign(key);
      signer.update(signingInput(grant));
      return Base64.getUrlEncoder().withoutPadding().encodeToString(signer.sign());
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("grant signing failed", e);
    }
  }

  /** Verifies one signature; malformed input is simply not a valid signature. */
  public static boolean verify(ApprovalGrant grant, String signature, PublicKey key) {
    if (signature == null || signature.indexOf('=') >= 0) {
      return false;
    }
    byte[] raw;
    try {
      raw = Base64.getUrlDecoder().decode(signature);
    } catch (IllegalArgumentException e) {
      return false;
    }
    if (raw.length != SIGNATURE_BYTES) {
      return false;
    }
    // One signature, one text: the decoder ignores the unused low bits of the last character, so
    // a variant spelling of the same bytes is refused here (C1-D2).
    if (!Base64.getUrlEncoder().withoutPadding().encodeToString(raw).equals(signature)) {
      return false;
    }
    try {
      Signature verifier = Signature.getInstance(ALGORITHM);
      verifier.initVerify(key);
      verifier.update(signingInput(grant));
      return verifier.verify(raw);
    } catch (GeneralSecurityException e) {
      return false;
    }
  }

  static byte[] signingInput(ApprovalGrant grant) {
    return Digests.signingInput(DigestDomain.APPROVAL_GRANT_SIGNATURE, grant.toJson());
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
      requireEd25519(key.getAlgorithm());
      return key;
    } catch (GeneralSecurityException | IllegalArgumentException e) {
      throw new IllegalArgumentException("not an Ed25519 public key", e);
    }
  }

  /** Decodes a PKCS#8 private key; anything that is not an Ed25519 key is refused. */
  public static PrivateKey decodePrivate(String encoded) {
    try {
      PrivateKey key =
          KeyFactory.getInstance(ALGORITHM)
              .generatePrivate(new PKCS8EncodedKeySpec(Base64.getUrlDecoder().decode(encoded)));
      requireEd25519(key.getAlgorithm());
      return key;
    } catch (GeneralSecurityException | IllegalArgumentException e) {
      throw new IllegalArgumentException("not an Ed25519 private key", e);
    }
  }

  private static void requireEd25519(String algorithm) {
    if (!"EdDSA".equals(algorithm) && !ALGORITHM.equals(algorithm)) {
      throw new IllegalArgumentException("not an Ed25519 key");
    }
  }
}
