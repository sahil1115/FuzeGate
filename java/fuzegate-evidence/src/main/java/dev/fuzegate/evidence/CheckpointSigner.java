package dev.fuzegate.evidence;

import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.verifier.Crypto;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * An Ed25519 signing key with its id (JDK provider only). The evidence exporter holds one to sign
 * checkpoints ({@code fuzegate:evidence-batch-root:v1}); the witness holds a different one to sign
 * cosignatures and witness state. Neither key is ever given to a workload, the broker, the
 * executor, the control plane or the supervisor, and neither is stored in the database.
 *
 * <p>Rotation: add the new public key to the customer's trust root with its validity window, start
 * signing with it, and let the old key's window end. The verifier accepts a checkpoint only under a
 * key pinned for its role that was valid when the checkpoint was issued.
 *
 * @param keyId the key id pinned in trust roots
 * @param privateKey the private key
 * @param publicKey the matching public key
 */
public record CheckpointSigner(String keyId, PrivateKey privateKey, PublicKey publicKey) {

  private static final Pattern ID =
      Pattern.compile("^[A-Za-z0-9]([A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$");

  public CheckpointSigner {
    Objects.requireNonNull(privateKey, "privateKey");
    Objects.requireNonNull(publicKey, "publicKey");
    if (keyId == null || !ID.matcher(keyId).matches()) {
      throw new IllegalArgumentException("key id must be an identifier");
    }
  }

  /** A fresh key pair (DEV/CI and tests; production keys come from the operator's key custody). */
  public static CheckpointSigner generate(String keyId) {
    try {
      KeyPair pair = KeyPairGenerator.getInstance(Crypto.SIGNATURE_ALGORITHM).generateKeyPair();
      return new CheckpointSigner(keyId, pair.getPrivate(), pair.getPublic());
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("Ed25519 unavailable", e);
    }
  }

  /** Loads a PKCS#8 private key (base64url) and its X.509 public key (base64url). */
  public static CheckpointSigner load(String keyId, String privatePkcs8, String publicX509) {
    try {
      PrivateKey key =
          KeyFactory.getInstance(Crypto.SIGNATURE_ALGORITHM)
              .generatePrivate(new PKCS8EncodedKeySpec(Crypto.b64(privatePkcs8)));
      return new CheckpointSigner(keyId, key, Crypto.publicKey(publicX509));
    } catch (GeneralSecurityException | IllegalArgumentException e) {
      throw new IllegalArgumentException("invalid Ed25519 key material", e);
    }
  }

  public String publicKeyEncoded() {
    return Crypto.b64(publicKey.getEncoded());
  }

  /** Signs {@code domain || 0x0A || RFC8785(value)}; the signature is base64url without padding. */
  public String sign(DigestDomain domain, JsonObject value) {
    try {
      Signature signer = Signature.getInstance(Crypto.SIGNATURE_ALGORITHM);
      signer.initSign(privateKey);
      signer.update(Crypto.signingInput(domain, value));
      return Crypto.b64(signer.sign());
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("signing failed", e);
    }
  }

  /** The signature object that accompanies a signed statement. */
  public JsonObject signature(DigestDomain domain, JsonObject value) {
    return JsonObject.builder()
        .put("key_id", keyId)
        .put("algorithm", Crypto.SIGNATURE_ALGORITHM)
        .put("value", sign(domain, value))
        .build();
  }

  @Override
  public String toString() {
    return "CheckpointSigner[" + keyId + "]";
  }
}
