package dev.fuzegate.verifier;

import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonValue;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * The verifier's own cryptographic checks, on the JDK providers only (no custom primitives):
 * domain-separated SHA-256, Ed25519 signature verification, and AES-256-GCM decryption of sealed
 * payloads. Digests are recomputed here from bytes rather than taken from the producing code.
 */
public final class Crypto {

  public static final String SIGNATURE_ALGORITHM = "Ed25519";
  public static final String SEAL_ALGORITHM = "AES-256-GCM";
  public static final int SIGNATURE_BYTES = 64;
  public static final int NONCE_BYTES = 12;
  public static final int KEY_BYTES = 32;
  public static final int TAG_BITS = 128;
  public static final String ZERO_DIGEST = "sha256:" + "0".repeat(64);

  private Crypto() {}

  /** {@code sha256(tag || 0x0A || bytes)} in wire form. */
  public static String digest(String tag, byte[] bytes) {
    MessageDigest sha256;
    try {
      sha256 = MessageDigest.getInstance("SHA-256");
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 unavailable", e);
    }
    sha256.update(tag.getBytes(StandardCharsets.US_ASCII));
    sha256.update((byte) 0x0A);
    sha256.update(bytes);
    return "sha256:" + HexFormat.of().formatHex(sha256.digest());
  }

  public static String digest(DigestDomain domain, JsonValue value) {
    return digest(domain.tag(), CanonicalJson.bytes(value));
  }

  /** The canonical JSON array of record hashes, as the batch digest covers it. */
  public static String batchDigest(List<String> recordHashes) {
    StringBuilder json = new StringBuilder("[");
    for (int i = 0; i < recordHashes.size(); i++) {
      if (i > 0) {
        json.append(',');
      }
      json.append('"').append(recordHashes.get(i)).append('"');
    }
    json.append(']');
    return digest(
        DigestDomain.EVIDENCE_BATCH.tag(), json.toString().getBytes(StandardCharsets.UTF_8));
  }

  /** {@code tag || 0x0A || RFC8785(value)}: the bytes a signature covers. */
  public static byte[] signingInput(DigestDomain domain, JsonValue value) {
    byte[] tag = domain.tag().getBytes(StandardCharsets.US_ASCII);
    byte[] body = CanonicalJson.bytes(value);
    byte[] input = new byte[tag.length + 1 + body.length];
    System.arraycopy(tag, 0, input, 0, tag.length);
    input[tag.length] = 0x0A;
    System.arraycopy(body, 0, input, tag.length + 1, body.length);
    return input;
  }

  /** Verifies one Ed25519 signature; any malformed input is simply not a valid signature. */
  public static boolean verify(PublicKey key, byte[] input, String signature) {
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
    try {
      Signature verifier = Signature.getInstance(SIGNATURE_ALGORITHM);
      verifier.initVerify(key);
      verifier.update(input);
      return verifier.verify(raw);
    } catch (GeneralSecurityException e) {
      return false;
    }
  }

  /** Decodes a base64url X.509 SubjectPublicKeyInfo; anything but an Ed25519 key is refused. */
  public static PublicKey publicKey(String encoded) {
    try {
      PublicKey key =
          KeyFactory.getInstance(SIGNATURE_ALGORITHM)
              .generatePublic(new X509EncodedKeySpec(Base64.getUrlDecoder().decode(encoded)));
      if (!"EdDSA".equals(key.getAlgorithm()) && !SIGNATURE_ALGORITHM.equals(key.getAlgorithm())) {
        throw new IllegalArgumentException("not an Ed25519 key");
      }
      return key;
    } catch (GeneralSecurityException | IllegalArgumentException e) {
      throw new IllegalArgumentException("invalid Ed25519 public key", e);
    }
  }

  /** The associated data binding a sealed payload to its tenant, kind, reference and key. */
  public static byte[] sealAad(String tenant, String kind, String payloadRef, String keyRef) {
    return signingInput(
        DigestDomain.EVIDENCE_SEALED_PAYLOAD,
        dev.fuzegate.contracts.json.JsonObject.builder()
            .put("key_ref", keyRef)
            .put("payload_kind", kind)
            .put("payload_ref", payloadRef)
            .put("schema_version", Formats.SEALED_PAYLOAD)
            .put("tenant_id", tenant)
            .build());
  }

  /** Decrypts a sealed payload, or empty when the key, nonce, ciphertext or binding is wrong. */
  public static Optional<byte[]> open(byte[] key, byte[] nonce, byte[] ciphertext, byte[] aad) {
    if (key.length != KEY_BYTES || nonce.length != NONCE_BYTES) {
      return Optional.empty();
    }
    try {
      Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
      cipher.init(
          Cipher.DECRYPT_MODE,
          new SecretKeySpec(key, "AES"),
          new GCMParameterSpec(TAG_BITS, nonce));
      cipher.updateAAD(aad);
      return Optional.of(cipher.doFinal(ciphertext));
    } catch (GeneralSecurityException e) {
      return Optional.empty();
    }
  }

  public static byte[] b64(String value) {
    if (value.indexOf('=') >= 0) {
      throw new IllegalArgumentException("padded base64");
    }
    return Base64.getUrlDecoder().decode(value);
  }

  public static String b64(byte[] value) {
    return Base64.getUrlEncoder().withoutPadding().encodeToString(value);
  }

  /** SHA-256 of raw bytes in lowercase hex (used to pin the trust root file). */
  public static String sha256Hex(byte[] bytes) {
    try {
      return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 unavailable", e);
    }
  }
}
