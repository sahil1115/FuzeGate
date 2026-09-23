package dev.fuzegate.testing;

import java.security.SecureRandom;

/** Generates throwaway credentials for disposable test infrastructure. Never reused or logged. */
public final class TestSecrets {

  private static final char[] ALPHABET =
      "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789".toCharArray();
  private static final SecureRandom RANDOM = new SecureRandom();

  private TestSecrets() {}

  /** Returns a random 40-character alphanumeric secret (safe to embed in SQL literals). */
  public static String randomSecret() {
    char[] out = new char[40];
    for (int i = 0; i < out.length; i++) {
      out[i] = ALPHABET[RANDOM.nextInt(ALPHABET.length)];
    }
    return new String(out);
  }
}
