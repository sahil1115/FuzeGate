package dev.fuzegate.identity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** INV-03: trust roots are pinned local files holding public ES256 keys only. */
@Tag("INV-03")
@Tag("AT-ID-01")
class TrustRootTest {

  @Test
  void loadsAPinnedPublicKeySetFromAFile(@TempDir Path dir) throws IOException {
    ECKey key = SigningKeys.generate("wl-key-1");
    Path file = dir.resolve("jwks.json");
    Files.writeString(file, SigningKeys.publicJwkSet(key), StandardCharsets.UTF_8);
    assertThat(TrustRoot.load(file).size()).isEqualTo(1);
  }

  @Test
  void refusesPrivateKeyMaterial() {
    ECKey key = SigningKeys.generate("wl-key-1");
    String withPrivate = new JWKSet(key).toString(false);
    assertThatThrownBy(() -> TrustRoot.parse(withPrivate))
        .hasMessageContaining("private key material");
  }

  @Test
  void refusesNonEcOrUnconstrainedKeys() throws Exception {
    JWK rsa = new RSAKeyGenerator(2048).keyID("rsa-1").generate().toPublicJWK();
    assertThatThrownBy(() -> TrustRoot.of(new JWKSet(rsa))).hasMessageContaining("P-256");

    ECKey p384 =
        new ECKeyGenerator(Curve.P_384)
            .keyUse(KeyUse.SIGNATURE)
            .algorithm(JWSAlgorithm.ES384)
            .keyID("p384")
            .generate();
    assertThatThrownBy(() -> TrustRoot.of(new JWKSet(p384.toPublicJWK())))
        .hasMessageContaining("P-256");

    ECKey noUse = new ECKeyGenerator(Curve.P_256).keyID("no-use").generate();
    assertThatThrownBy(() -> TrustRoot.of(new JWKSet(noUse.toPublicJWK())))
        .hasMessageContaining("use=sig");

    ECKey noKid =
        new ECKeyGenerator(Curve.P_256)
            .keyUse(KeyUse.SIGNATURE)
            .algorithm(JWSAlgorithm.ES256)
            .generate();
    assertThatThrownBy(() -> TrustRoot.of(new JWKSet(noKid.toPublicJWK())))
        .hasMessageContaining("key id");
  }

  @Test
  void refusesEmptyOversizedAndDuplicateSets(@TempDir Path dir) throws IOException {
    assertThatThrownBy(() -> TrustRoot.of(new JWKSet(List.of()))).hasMessageContaining("1 to");
    List<JWK> many = new ArrayList<>();
    for (int i = 0; i <= TrustRoot.MAX_KEYS; i++) {
      many.add(SigningKeys.generate("k" + i).toPublicJWK());
    }
    assertThatThrownBy(() -> TrustRoot.of(new JWKSet(many))).hasMessageContaining("1 to");
    JWK a = SigningKeys.generate("same").toPublicJWK();
    JWK b = SigningKeys.generate("same").toPublicJWK();
    assertThatThrownBy(() -> TrustRoot.of(new JWKSet(List.of(a, b))))
        .hasMessageContaining("duplicate");

    Path big = dir.resolve("big.json");
    Files.writeString(big, " ".repeat(TrustRoot.MAX_FILE_BYTES + 1), StandardCharsets.UTF_8);
    assertThatThrownBy(() -> TrustRoot.load(big)).hasMessageContaining("too large");
  }

  @Test
  void issuerRefusesPublicKeysAndOverlongLifetimes() {
    ECKey key = SigningKeys.generate("svc-key-1");
    assertThatThrownBy(() -> new TokenIssuer(key.toPublicJWK(), TestIssuers.SERVICE_ISSUER))
        .hasMessageContaining("private");
    TokenIssuer issuer = new TokenIssuer(key, TestIssuers.SERVICE_ISSUER);
    TokenProfile profile = TokenProfile.executorService(TestIssuers.SERVICE_ISSUER);
    assertThatThrownBy(
            () ->
                issuer.issue(
                    profile, "fuzegate-broker", Duration.ofHours(1), Map.of(), Instant.now()))
        .hasMessageContaining("ttl");
    assertThatThrownBy(
            () ->
                issuer.issue(
                    TokenProfile.workload(TestIssuers.WORKLOAD_ISSUER),
                    "x",
                    Duration.ofMinutes(1),
                    Map.of(),
                    Instant.now()))
        .hasMessageContaining("issuer");
  }
}
