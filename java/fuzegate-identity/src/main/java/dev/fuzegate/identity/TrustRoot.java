package dev.fuzegate.identity;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.interfaces.ECPublicKey;
import java.text.ParseException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * A pinned set of issuer verification keys, loaded from local trusted configuration. There is no
 * remote key discovery: an attacker who controls the network or a token header can never add a key.
 * Only public EC P-256 signing keys for ES256 are accepted, and a file that contains private key
 * material is refused so signing keys are not deployed to verifiers by mistake.
 */
public final class TrustRoot {

  static final int MAX_FILE_BYTES = 16 * 1024;
  static final int MAX_KEYS = 8;
  private static final Pattern KEY_ID = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,63}");

  private final Map<String, ECPublicKey> keys;

  private TrustRoot(Map<String, ECPublicKey> keys) {
    this.keys = Map.copyOf(keys);
  }

  /** Loads a pinned JWK Set file. Fails closed on anything unexpected. */
  public static TrustRoot load(Path file) {
    try (InputStream in = Files.newInputStream(file)) {
      byte[] bytes = in.readNBytes(MAX_FILE_BYTES + 1);
      if (bytes.length > MAX_FILE_BYTES) {
        throw new IllegalArgumentException("trust root file is too large");
      }
      return parse(new String(bytes, StandardCharsets.UTF_8));
    } catch (IOException e) {
      throw new UncheckedIOException("trust root file could not be read", e);
    }
  }

  /** Parses a JWK Set document holding public verification keys only. */
  public static TrustRoot parse(String jwkSetJson) {
    JWKSet set;
    try {
      set = JWKSet.parse(jwkSetJson);
    } catch (ParseException e) {
      throw new IllegalArgumentException("trust root is not a valid JWK Set", e);
    }
    return of(set);
  }

  /** Builds a trust root from a JWK Set, applying the same rules as {@link #load}. */
  public static TrustRoot of(JWKSet set) {
    if (set.getKeys().isEmpty() || set.getKeys().size() > MAX_KEYS) {
      throw new IllegalArgumentException("trust root must hold 1 to " + MAX_KEYS + " keys");
    }
    Map<String, ECPublicKey> keys = new LinkedHashMap<>();
    for (JWK jwk : set.getKeys()) {
      if (jwk.isPrivate()) {
        throw new IllegalArgumentException("trust root must not contain private key material");
      }
      if (!(jwk instanceof ECKey ec) || !Curve.P_256.equals(ec.getCurve())) {
        throw new IllegalArgumentException("trust root keys must be EC P-256");
      }
      if (!KeyUse.SIGNATURE.equals(ec.getKeyUse())
          || !JWSAlgorithm.ES256.equals(ec.getAlgorithm())) {
        throw new IllegalArgumentException("trust root keys must declare use=sig and alg=ES256");
      }
      String kid = ec.getKeyID();
      if (kid == null || !KEY_ID.matcher(kid).matches()) {
        throw new IllegalArgumentException("trust root keys need a simple key id");
      }
      try {
        if (keys.put(kid, ec.toECPublicKey()) != null) {
          throw new IllegalArgumentException("duplicate key id in trust root");
        }
      } catch (JOSEException e) {
        throw new IllegalArgumentException("trust root key is not a usable EC public key", e);
      }
    }
    return new TrustRoot(keys);
  }

  Optional<ECPublicKey> key(String keyId) {
    return Optional.ofNullable(keys.get(keyId));
  }

  public int size() {
    return keys.size();
  }
}
