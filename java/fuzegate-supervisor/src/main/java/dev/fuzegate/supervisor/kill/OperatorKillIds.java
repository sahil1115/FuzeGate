package dev.fuzegate.supervisor.kill;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Operator kill ids derived from the authenticated request (D-G3-03b, ADR-0024 record). The same
 * verified operator token names the same kill on every supervisor, so the kill functions can
 * deduplicate it; a kill id is never taken from the caller.
 *
 * <p>{@code kill_id = "kill-" + base32lower(first20bytes(SHA-256(enc(domain) || enc(iss) ||
 * enc(jti) || enc(fg_request) || enc(fg_body) || enc(tenant) || enc(run or "-"))))}, where {@code
 * enc(x)} is the 4-byte big-endian length of x's UTF-8 bytes followed by those bytes and the domain
 * is {@value #DOMAIN}. Twenty bytes are exactly 32 base32 characters (RFC 4648 alphabet, lowercase,
 * no padding), so an id is 37 characters, a valid {@code fuzegate.identifier}. Call only after the
 * token's signature, profile, request and body binding, the scope and the operator's authority were
 * all verified.
 *
 * <p>Internal kills (task-stop, tripwire) keep random {@code kill-<uuid>} ids, which contain
 * hyphens after the prefix and so can never equal a derived id.
 */
public final class OperatorKillIds {

  /** Domain separation for operator kill ids. */
  public static final String DOMAIN = "fuzegate.supervisor.kill-id.v1";

  /** The shape of a derived id. */
  public static final Pattern FORMAT = Pattern.compile("kill-[a-z2-7]{32}");

  private static final char[] ALPHABET = "abcdefghijklmnopqrstuvwxyz234567".toCharArray();

  private OperatorKillIds() {}

  /** The kill id of one authenticated, authorized operator kill request. */
  public static String derive(
      String issuer,
      String tokenId,
      String request,
      String bodyDigest,
      String tenant,
      Optional<String> run) {
    ByteArrayOutputStream fields = new ByteArrayOutputStream();
    for (String field :
        new String[] {DOMAIN, issuer, tokenId, request, bodyDigest, tenant, run.orElse("-")}) {
      byte[] bytes = field.getBytes(StandardCharsets.UTF_8);
      fields.writeBytes(ByteBuffer.allocate(4).putInt(bytes.length).array());
      fields.writeBytes(bytes);
    }
    byte[] digest;
    try {
      digest = MessageDigest.getInstance("SHA-256").digest(fields.toByteArray());
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 unavailable", e);
    }
    return "kill-" + base32(Arrays.copyOf(digest, 20));
  }

  /** RFC 4648 base32, lowercase, for a length that is a multiple of 5 bytes (no padding). */
  static String base32(byte[] bytes) {
    if (bytes.length % 5 != 0) {
      throw new IllegalArgumentException("length must be a multiple of 5");
    }
    StringBuilder out = new StringBuilder(bytes.length * 8 / 5);
    for (int i = 0; i < bytes.length; i += 5) {
      long block = 0;
      for (int j = 0; j < 5; j++) {
        block = (block << 8) | (bytes[i + j] & 0xff);
      }
      for (int shift = 35; shift >= 0; shift -= 5) {
        out.append(ALPHABET[(int) ((block >>> shift) & 31)]);
      }
    }
    return out.toString();
  }
}
