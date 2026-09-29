package dev.fuzegate.identity;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Set;

/**
 * Authenticated detector signals (Phase 12, INV-12). An optional classifier (for example a Python
 * DLP or prompt-injection detector) signs its verdict about one content digest with its own pinned
 * key, as a short-lived token of its own profile. The token names the detector (subject), its
 * version, what it looked for, the exact content digest it judged, a level, a stable reason code
 * and a confidence. It carries no permission: the release path only ever uses it to raise risk,
 * hold or deny.
 */
public final class DetectorSignals {

  public static final String CLAIM_VERSION = "fg_version";
  public static final String CLAIM_KIND = "fg_kind";
  public static final String CLAIM_SUBJECT = "fg_subject";
  public static final String CLAIM_LEVEL = "fg_level";
  public static final String CLAIM_REASON = "fg_reason";
  public static final String CLAIM_CONFIDENCE = "fg_confidence";

  public static final Set<String> CLAIMS =
      Set.of(CLAIM_VERSION, CLAIM_KIND, CLAIM_SUBJECT, CLAIM_LEVEL, CLAIM_REASON, CLAIM_CONFIDENCE);

  public static final Duration TTL = Duration.ofSeconds(60);

  /**
   * A verified signal's claims, as strings (the release path validates their values).
   *
   * @param detector detector id (token subject)
   * @param version detector version
   * @param kind what it looked for
   * @param subject content digest it judged
   * @param level level
   * @param reason stable reason code
   * @param confidence confidence in thousandths
   * @param issuedAt issue time
   * @param expiresAt expiry
   */
  public record Claims(
      String detector,
      String version,
      String kind,
      String subject,
      String level,
      String reason,
      int confidence,
      Instant issuedAt,
      Instant expiresAt) {}

  private DetectorSignals() {}

  /** Issues a signal (used by detectors and their test fixtures). */
  public static String issue(
      TokenIssuer issuer,
      String detector,
      String version,
      String kind,
      String subjectDigest,
      String level,
      String reason,
      int confidence,
      Instant now) {
    return issuer.issue(
        TokenProfile.detectorSignal(issuer.issuer()),
        detector,
        TTL,
        Map.of(
            CLAIM_VERSION, version,
            CLAIM_KIND, kind,
            CLAIM_SUBJECT, subjectDigest,
            CLAIM_LEVEL, level,
            CLAIM_REASON, reason,
            CLAIM_CONFIDENCE, Integer.toString(confidence)),
        now);
  }

  /** Verifies a signal against the pinned detector keys; throws on any failure. */
  public static Claims verify(TokenVerifier verifier, String token, Instant now) {
    VerifiedToken t = verifier.verify(token, now);
    int confidence;
    try {
      confidence = Integer.parseInt(t.requiredClaim(CLAIM_CONFIDENCE));
    } catch (NumberFormatException e) {
      throw new IdentityRejectedException(Rejection.MISSING_CLAIM);
    }
    return new Claims(
        t.subject(),
        t.requiredClaim(CLAIM_VERSION),
        t.requiredClaim(CLAIM_KIND),
        t.requiredClaim(CLAIM_SUBJECT),
        t.requiredClaim(CLAIM_LEVEL),
        t.requiredClaim(CLAIM_REASON),
        confidence,
        t.issuedAt(),
        t.expiresAt());
  }
}
