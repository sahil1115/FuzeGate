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
}
