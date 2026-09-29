package dev.fuzegate.testing;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * TEST-ONLY local OpenID Connect provider (ADR-0012). It serves a discovery document and a JWK Set
 * on loopback HTTP and issues RS256 tokens with whatever {@code amr}, {@code acr} and {@code
 * auth_time} a test chooses. Its MFA claims are simulated: nothing here authenticates anyone, and
 * the control plane records what it asserts as DEVELOPMENT_SIMULATED and refuses it outside DEV/CI.
 * It can also mint hostile tokens (another key, {@code alg=none}, HMAC with the public key,
 * embedded keys) for negative tests.
 */
@SuppressWarnings("JavaUtilDate") // Nimbus takes claim times as java.util.Date.
public final class DevIdentityProvider implements AutoCloseable {

  /** Claims for one token; every field can be removed or changed by a test. */
  public static final class Claims {
    public String subject = "idp-user";
    public List<String> audience = List.of("fuzegate-control");
    public String authorizedParty;
    public Instant issuedAt = Instant.now();
    public Instant expiresAt = Instant.now().plusSeconds(300);
    public Instant notBefore;
    public Instant authTime = Instant.now();
    public List<String> amr = List.of("pwd", "mfa");
    public String acr;
    public String issuer;
    public Map<String, Object> extra = Map.of();

    public Claims subject(String value) {
      subject = value;
      return this;
    }
  }

  private final HttpServer server;
  private final RSAKey key;
  private final RSAKey rogue;
  private final String issuer;

  public DevIdentityProvider() {
    try {
      key =
          new RSAKeyGenerator(2048)
              .keyID("dev-idp-" + UUID.randomUUID())
              .keyUse(KeyUse.SIGNATURE)
              .algorithm(JWSAlgorithm.RS256)
              .generate();
      rogue = new RSAKeyGenerator(2048).keyID(key.getKeyID()).generate();
      server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    } catch (JOSEException e) {
      throw new IllegalStateException(e);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
    issuer = "http://127.0.0.1:" + server.getAddress().getPort() + "/dev-idp";
    String jwks = new JWKSet(key.toPublicJWK()).toString(true);
    String discovery =
        "{\"issuer\":\""
            + issuer
            + "\",\"jwks_uri\":\""
            + issuer
            + "/jwks\",\"id_token_signing_alg_values_supported\":[\"RS256\"]}";
    serve("/dev-idp/.well-known/openid-configuration", discovery);
    serve("/dev-idp/jwks", jwks);
    server.start();
  }

  private void serve(String path, String body) {
    server.createContext(
        path,
        exchange -> {
          byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
          exchange.getResponseHeaders().add("Content-Type", "application/json");
          exchange.sendResponseHeaders(200, bytes.length);
          try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
          }
        });
  }

  public String issuer() {
    return issuer;
  }

  /** A token signed with the IdP's published key. */
  public String token(Claims claims) {
    return sign(claims, key, new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.getKeyID()));
  }

  /** A token for a subject with default claims (fresh auth, MFA asserted). */
  public String token(String subject) {
    return token(new Claims().subject(subject));
  }

  /** A token signed with an unpublished key that claims the published key id. */
  public String forgedToken(Claims claims) {
    return sign(claims, rogue, new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.getKeyID()));
  }

  /** A token that embeds its own verification key in the header. */
  public String embeddedKeyToken(Claims claims) {
    return sign(
        claims,
        rogue,
        new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.getKeyID()).jwk(rogue.toPublicJWK()));
  }

  /** An unsigned ({@code alg=none}) token. */
  public String unsignedToken(Claims claims) {
    return new PlainJWT(claims(claims)).serialize();
  }

  /** An HMAC token keyed with the public key's bytes (algorithm confusion). */
  public String hmacToken(Claims claims) {
    try {
      byte[] secret = new byte[64];
      byte[] modulus = key.getModulus().decode();
      System.arraycopy(modulus, 0, secret, 0, Math.min(modulus.length, secret.length));
      SignedJWT jwt =
          new SignedJWT(
              new JWSHeader.Builder(JWSAlgorithm.HS256).keyID(key.getKeyID()).build(),
              claims(claims));
      jwt.sign(new MACSigner(secret));
      return jwt.serialize();
    } catch (JOSEException e) {
      throw new IllegalStateException(e);
    }
  }

  private String sign(Claims claims, RSAKey signingKey, JWSHeader.Builder header) {
    try {
      SignedJWT jwt = new SignedJWT(header.type(JOSEObjectType.JWT).build(), claims(claims));
      jwt.sign(new RSASSASigner(signingKey));
      return jwt.serialize();
    } catch (JOSEException e) {
      throw new IllegalStateException(e);
    }
  }

  private JWTClaimsSet claims(Claims c) {
    JWTClaimsSet.Builder b =
        new JWTClaimsSet.Builder()
            .issuer(c.issuer == null ? issuer : c.issuer)
            .jwtID(UUID.randomUUID().toString());
    if (c.subject != null) {
      b.subject(c.subject);
    }
    if (c.audience != null) {
      b.audience(c.audience);
    }
    if (c.authorizedParty != null) {
      b.claim("azp", c.authorizedParty);
    }
    if (c.issuedAt != null) {
      b.issueTime(Date.from(c.issuedAt));
    }
    if (c.expiresAt != null) {
      b.expirationTime(Date.from(c.expiresAt));
    }
    if (c.notBefore != null) {
      b.notBeforeTime(Date.from(c.notBefore));
    }
    if (c.authTime != null) {
      b.claim("auth_time", c.authTime.getEpochSecond());
    }
    if (c.amr != null) {
      b.claim("amr", c.amr);
    }
    if (c.acr != null) {
      b.claim("acr", c.acr);
    }
    c.extra.forEach(b::claim);
    return b.build();
  }

  @Override
  public void close() {
    server.stop(0);
  }
}
