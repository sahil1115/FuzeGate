package dev.fuzegate.identity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * AT-ID-01 (workload part): forged, tampered, expired, wrong-audience, wrong-algorithm,
 * wrong-issuer and wrong-type tokens are rejected, and nothing in a token header can introduce a
 * key.
 */
@Tag("AT-ID-01")
@Tag("INV-03")
@SuppressWarnings("JavaUtilDate")
class TokenVerifierTest {

  private static final Instant NOW = Instant.parse("2026-09-23T10:00:00Z");

  private final TestIssuers.Pair workload = TestIssuers.workload("wl-key-1");
  private final TokenVerifier verifier =
      new TokenVerifier(workload.profile(), workload.trustRoot(), WorkloadIdentity.CLAIMS);

  private JWTClaimsSet.Builder validClaims() {
    return new JWTClaimsSet.Builder()
        .issuer(TestIssuers.WORKLOAD_ISSUER)
        .subject("wl-support-a")
        .audience(TokenProfile.WORKLOAD_AUDIENCE)
        .jwtID("jti-0123456789abcdef")
        .issueTime(Date.from(NOW))
        .expirationTime(Date.from(NOW.plus(Duration.ofMinutes(5))))
        .claim(WorkloadIdentity.CLAIM_TENANT, "tenant-acme")
        .claim(WorkloadIdentity.CLAIM_RUN, "run-a-0001");
  }

  private String signed(JWTClaimsSet claims) {
    return workload.issuer().sign(TokenProfile.WORKLOAD_TYPE, claims);
  }

  private void assertRejected(String token, Rejection expected) {
    assertThatThrownBy(() -> verifier.verify(token, NOW))
        .isInstanceOfSatisfying(
            IdentityRejectedException.class, e -> assertThat(e.rejection()).isEqualTo(expected));
  }

  @Test
  void acceptsAValidWorkloadTokenAndExposesOnlyVerifiedClaims() {
    String token = workload.workloadToken("wl-support-a", "tenant-acme", "run-a-0001", NOW);
    VerifiedToken verified = verifier.verify(token, NOW.plusSeconds(10));
    WorkloadIdentity identity = WorkloadIdentity.from(verified);
    assertThat(identity.workload().value()).isEqualTo("wl-support-a");
    assertThat(identity.tenant().value()).isEqualTo("tenant-acme");
    assertThat(identity.run().value()).isEqualTo("run-a-0001");
    assertThat(verified.audience()).isEqualTo(TokenProfile.WORKLOAD_AUDIENCE);
  }

  @Test
  void rejectsATokenSignedByAnotherKeyUnderAPinnedKeyId() {
    TestIssuers.Pair attacker = TestIssuers.workload("wl-key-1");
    String forged = attacker.workloadToken("wl-support-a", "tenant-acme", "run-a-0001", NOW);
    assertRejected(forged, Rejection.BAD_SIGNATURE);
  }

  @Test
  void rejectsAnUnknownKeyId() {
    TestIssuers.Pair other = TestIssuers.workload("wl-key-unknown");
    assertRejected(
        other.workloadToken("wl-support-a", "tenant-acme", "run-a-0001", NOW),
        Rejection.UNKNOWN_KEY);
  }

  @Test
  void rejectsATamperedPayload() {
    String token = workload.workloadToken("wl-support-a", "tenant-acme", "run-a-0001", NOW);
    String[] parts = token.split("\\.", -1);
    String payload =
        new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8)
            .replace("tenant-acme", "tenant-globx");
    String tampered =
        parts[0]
            + "."
            + Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(payload.getBytes(StandardCharsets.UTF_8))
            + "."
            + parts[2];
    assertRejected(tampered, Rejection.BAD_SIGNATURE);
  }

  @Test
  void rejectsUnsignedAndNonEs256Tokens() throws JOSEException {
    String payload =
        Base64.getUrlEncoder()
            .withoutPadding()
            .encodeToString(validClaims().build().toString().getBytes(StandardCharsets.UTF_8));
    String none =
        Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(
                    "{\"alg\":\"none\",\"typ\":\"fuzegate-workload+jwt\"}"
                        .getBytes(StandardCharsets.UTF_8))
            + "."
            + payload
            + ".";
    assertThatThrownBy(() -> verifier.verify(none, NOW))
        .isInstanceOfSatisfying(
            IdentityRejectedException.class,
            e ->
                assertThat(e.rejection())
                    .isIn(Rejection.MALFORMED, Rejection.UNSUPPORTED_ALGORITHM));

    // HMAC "signed" with a secret: a key-confusion attempt must fail on the algorithm alone.
    SignedJWT hmac =
        new SignedJWT(
            new JWSHeader.Builder(JWSAlgorithm.HS256)
                .type(new JOSEObjectType(TokenProfile.WORKLOAD_TYPE))
                .keyID("wl-key-1")
                .build(),
            validClaims().build());
    hmac.sign(new MACSigner(new byte[32]));
    assertRejected(hmac.serialize(), Rejection.UNSUPPORTED_ALGORITHM);

    RSAKey rsa = new RSAKeyGenerator(2048).keyID("wl-key-1").generate();
    SignedJWT rs256 =
        new SignedJWT(
            new JWSHeader.Builder(JWSAlgorithm.RS256)
                .type(new JOSEObjectType(TokenProfile.WORKLOAD_TYPE))
                .keyID("wl-key-1")
                .build(),
            validClaims().build());
    rs256.sign(new RSASSASigner(rsa));
    assertRejected(rs256.serialize(), Rejection.UNSUPPORTED_ALGORITHM);
  }

  @Test
  void rejectsHeadersThatCouldIntroduceOrLocateKeys() throws Exception {
    ECKey attacker = SigningKeys.generate("wl-key-1");
    List<JWSHeader> headers =
        List.of(
            new JWSHeader.Builder(JWSAlgorithm.ES256)
                .type(new JOSEObjectType(TokenProfile.WORKLOAD_TYPE))
                .keyID("wl-key-1")
                .jwk(attacker.toPublicJWK())
                .build(),
            new JWSHeader.Builder(JWSAlgorithm.ES256)
                .type(new JOSEObjectType(TokenProfile.WORKLOAD_TYPE))
                .keyID("wl-key-1")
                .jwkURL(URI.create("https://attacker.invalid/jwks.json"))
                .build(),
            new JWSHeader.Builder(JWSAlgorithm.ES256)
                .type(new JOSEObjectType(TokenProfile.WORKLOAD_TYPE))
                .keyID("wl-key-1")
                .customParam("fg_x", "1")
                .criticalParams(Set.of("fg_x"))
                .build());
    for (JWSHeader header : headers) {
      SignedJWT jwt = new SignedJWT(header, validClaims().build());
      jwt.sign(new ECDSASigner(attacker));
      assertRejected(jwt.serialize(), Rejection.FORBIDDEN_HEADER);
    }
  }

  @Test
  void rejectsWrongTypeIssuerAndAudience() {
    assertRejected(
        workload.issuer().sign(TokenProfile.SERVICE_TYPE, validClaims().build()),
        Rejection.WRONG_TYPE);
    assertRejected(
        signed(validClaims().issuer("https://other-issuer.fuzegate.test").build()),
        Rejection.WRONG_ISSUER);
    assertRejected(
        signed(validClaims().audience(TokenProfile.EXECUTOR_AUDIENCE).build()),
        Rejection.WRONG_AUDIENCE);
    assertRejected(
        signed(
            validClaims()
                .audience(List.of(TokenProfile.WORKLOAD_AUDIENCE, TokenProfile.EXECUTOR_AUDIENCE))
                .build()),
        Rejection.WRONG_AUDIENCE);
  }

  @Test
  void enforcesExpiryNotBeforeIssueTimeAndMaximumLifetime() {
    JWTClaimsSet expired =
        validClaims()
            .issueTime(Date.from(NOW.minus(Duration.ofMinutes(10))))
            .expirationTime(Date.from(NOW.minus(Duration.ofMinutes(1))))
            .build();
    assertRejected(signed(expired), Rejection.EXPIRED);

    JWTClaimsSet withinSkew =
        validClaims()
            .issueTime(Date.from(NOW.minus(Duration.ofMinutes(5))))
            .expirationTime(Date.from(NOW.minusSeconds(10)))
            .build();
    assertThat(verifier.verify(signed(withinSkew), NOW).subject()).isEqualTo("wl-support-a");

    JWTClaimsSet future =
        validClaims()
            .issueTime(Date.from(NOW.plus(Duration.ofMinutes(5))))
            .expirationTime(Date.from(NOW.plus(Duration.ofMinutes(10))))
            .build();
    assertRejected(signed(future), Rejection.NOT_YET_VALID);

    JWTClaimsSet notBefore =
        validClaims().notBeforeTime(Date.from(NOW.plus(Duration.ofMinutes(2)))).build();
    assertRejected(signed(notBefore), Rejection.NOT_YET_VALID);

    JWTClaimsSet tooLong =
        validClaims().expirationTime(Date.from(NOW.plus(Duration.ofHours(2)))).build();
    assertRejected(signed(tooLong), Rejection.LIFETIME_TOO_LONG);
  }

  @Test
  void requiresTokenIdSubjectAndTimes() {
    assertRejected(signed(validClaims().jwtID(null).build()), Rejection.MISSING_CLAIM);
    assertRejected(signed(validClaims().jwtID("short").build()), Rejection.INVALID_CLAIM);
    assertRejected(signed(validClaims().subject(null).build()), Rejection.MISSING_CLAIM);
    assertRejected(signed(validClaims().expirationTime(null).build()), Rejection.MISSING_CLAIM);
    assertRejected(signed(validClaims().issueTime(null).build()), Rejection.MISSING_CLAIM);
  }

  @Test
  @Tag("AT-ROOT-03")
  void rejectsUnexpectedAuthorityClaimsAndMalformedValues() {
    assertRejected(signed(validClaims().claim("role", "admin").build()), Rejection.INVALID_CLAIM);
    assertRejected(
        signed(validClaims().claim("fg_policy_mode", "permissive").build()),
        Rejection.INVALID_CLAIM);
    assertRejected(
        signed(validClaims().claim(WorkloadIdentity.CLAIM_TENANT, 42).build()),
        Rejection.INVALID_CLAIM);
    assertRejected(
        signed(validClaims().claim(WorkloadIdentity.CLAIM_TENANT, "tenant acme").build()),
        Rejection.INVALID_CLAIM);

    VerifiedToken missingRun =
        verifier.verify(signed(validClaims().claim(WorkloadIdentity.CLAIM_RUN, null).build()), NOW);
    assertThatThrownBy(() -> WorkloadIdentity.from(missingRun))
        .isInstanceOfSatisfying(
            IdentityRejectedException.class,
            e -> assertThat(e.rejection()).isEqualTo(Rejection.MISSING_CLAIM));
    VerifiedToken badTenant =
        verifier.verify(
            signed(validClaims().claim(WorkloadIdentity.CLAIM_TENANT, "-tenant").build()), NOW);
    assertThatThrownBy(() -> WorkloadIdentity.from(badTenant))
        .isInstanceOfSatisfying(
            IdentityRejectedException.class,
            e -> assertThat(e.rejection()).isEqualTo(Rejection.INVALID_CLAIM));
  }

  @Test
  void rejectsMissingOversizedAndMalformedInput() {
    assertRejected("", Rejection.MISSING_CREDENTIAL);
    assertRejected(null, Rejection.MISSING_CREDENTIAL);
    assertRejected("a".repeat(TokenVerifier.MAX_TOKEN_CHARS + 1), Rejection.MALFORMED);
    assertRejected("not.a.jwt", Rejection.MALFORMED);
  }

  @Test
  void aServiceTokenIsNeverAcceptedAsAWorkloadTokenAndViceVersa() {
    TestIssuers.Pair service = TestIssuers.executorService("svc-key-1");
    TokenVerifier executorVerifier =
        new TokenVerifier(service.profile(), service.trustRoot(), Set.of());
    String serviceToken =
        service
            .issuer()
            .issue(
                service.profile(),
                "fuzegate-broker",
                Duration.ofMinutes(1),
                java.util.Map.of(),
                NOW);
    assertThat(executorVerifier.verify(serviceToken, NOW).subject()).isEqualTo("fuzegate-broker");
    assertRejected(serviceToken, Rejection.WRONG_TYPE);

    String workloadToken = workload.workloadToken("wl-support-a", "tenant-acme", "run-a-0001", NOW);
    assertThatThrownBy(() -> executorVerifier.verify(workloadToken, NOW))
        .isInstanceOfSatisfying(
            IdentityRejectedException.class,
            e -> assertThat(e.rejection()).isEqualTo(Rejection.WRONG_TYPE));
  }
}
