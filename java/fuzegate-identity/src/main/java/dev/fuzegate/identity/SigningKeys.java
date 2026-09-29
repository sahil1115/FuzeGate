package dev.fuzegate.identity;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;

/** Generates ES256 signing keys with the vetted Nimbus generator (no custom key generation). */
public final class SigningKeys {

  private SigningKeys() {}

  /** A fresh private EC P-256 signing key with the given key id. */
  public static ECKey generate(String keyId) {
    try {
      return new ECKeyGenerator(Curve.P_256)
          .keyUse(KeyUse.SIGNATURE)
          .algorithm(JWSAlgorithm.ES256)
          .keyID(keyId)
          .generate();
    } catch (JOSEException e) {
      throw new IllegalStateException("EC key generation failed", e);
    }
  }

  /** The public JWK Set (trust root) for a key; never contains private material. */
  public static String publicJwkSet(ECKey key) {
    return new JWKSet(key.toPublicJWK()).toString(true);
  }

  /** The private JWK document for a key, for the issuing component's key file only. */
  public static String privateJwk(ECKey key) {
    return key.toJSONString();
  }
}
