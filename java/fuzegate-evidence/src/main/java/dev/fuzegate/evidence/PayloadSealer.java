package dev.fuzegate.evidence;

import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.verifier.Crypto;
import dev.fuzegate.verifier.Formats;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HexFormat;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Seals a sensitive payload for export with AES-256-GCM (JDK provider, random 96-bit nonce), bound
 * by associated data to its tenant, kind, reference and key. The integrity chain never contains the
 * content: only the salted payload digest or the contract digest, which the verifier matches after
 * decrypting with an authorized key.
 */
public final class PayloadSealer {

  public static final String OBJECTIVE = "TASK_OBJECTIVE";
  public static final String CONTRACT = "TASK_CONTRACT";

  private static final SecureRandom RANDOM = new SecureRandom();

  private PayloadSealer() {}

  /** The key reference for a task version's sensitive content, derived from its subject digest. */
  public static String keyRef(String tenant, String subjectDigest) {
    try {
      byte[] d =
          MessageDigest.getInstance("SHA-256")
              .digest(
                  ("fuzegate:payload-key-ref:v1\n" + tenant + "\n" + subjectDigest)
                      .getBytes(StandardCharsets.UTF_8));
      return "pk-" + HexFormat.of().formatHex(d).substring(0, 40);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("SHA-256 unavailable", e);
    }
  }

  public static byte[] seal(
      String tenant, String kind, String payloadRef, String keyRef, byte[] key, byte[] plaintext) {
    byte[] nonce = new byte[Crypto.NONCE_BYTES];
    RANDOM.nextBytes(nonce);
    byte[] ciphertext;
    try {
      Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
      cipher.init(
          Cipher.ENCRYPT_MODE,
          new SecretKeySpec(key, "AES"),
          new GCMParameterSpec(Crypto.TAG_BITS, nonce));
      cipher.updateAAD(Crypto.sealAad(tenant, kind, payloadRef, keyRef));
      ciphertext = cipher.doFinal(plaintext);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("sealing failed", e);
    }
    return CanonicalJson.bytes(
        JsonObject.builder()
            .put("schema_version", Formats.SEALED_PAYLOAD)
            .put("tenant_id", tenant)
            .put("payload_kind", kind)
            .put("payload_ref", payloadRef)
            .put("key_ref", keyRef)
            .put("algorithm", Crypto.SEAL_ALGORITHM)
            .put("nonce", Crypto.b64(nonce))
            .put("ciphertext", Crypto.b64(ciphertext))
            .build());
  }
}
