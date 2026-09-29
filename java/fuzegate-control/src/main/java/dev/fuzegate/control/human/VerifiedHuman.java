package dev.fuzegate.control.human;

import java.time.Instant;

/**
 * A human's verified OIDC token. Tenant and principal are not in it: they come from the trusted
 * identity mapping ({@link HumanDirectory}), never from token claims.
 *
 * @param issuer verified issuer
 * @param subject verified subject
 * @param authTime when the human last authenticated at the IdP
 * @param mfa MFA assurance
 * @param expiresAt token expiry
 */
public record VerifiedHuman(
    String issuer, String subject, Instant authTime, MfaAssurance mfa, Instant expiresAt) {}
