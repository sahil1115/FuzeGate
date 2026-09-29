package dev.fuzegate.contracts.digest;

import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonValue;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/** Computes domain-separated SHA-256 digests over RFC 8785 canonical bytes (JDK provider only). */
public final class Digests {

  private Digests() {}

  public static Digest of(DigestDomain domain, JsonValue value) {
    MessageDigest sha256;
    try {
      sha256 = MessageDigest.getInstance("SHA-256");
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 unavailable", e);
    }
    sha256.update(domain.tag().getBytes(StandardCharsets.US_ASCII));
    sha256.update((byte) 0x0A);
    sha256.update(CanonicalJson.bytes(value));
    return new Digest("sha256:" + HexFormat.of().formatHex(sha256.digest()));
  }

  /**
   * The domain-separated bytes a signature covers: {@code tag || 0x0A || RFC8785(value)}. Signing
   * these bytes rather than a digest keeps the signature domain explicit (ADR-0007).
   */
  public static byte[] signingInput(DigestDomain domain, JsonValue value) {
    byte[] tag = domain.tag().getBytes(StandardCharsets.US_ASCII);
    byte[] body = CanonicalJson.bytes(value);
    byte[] input = new byte[tag.length + 1 + body.length];
    System.arraycopy(tag, 0, input, 0, tag.length);
    input[tag.length] = 0x0A;
    System.arraycopy(body, 0, input, tag.length + 1, body.length);
    return input;
  }
}
