package dev.fuzegate.contracts.action;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.ViolationCode;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.digest.Digests;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.ApprovalTier;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.GrantId;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.Sets;
import dev.fuzegate.contracts.model.Wire;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Timestamps;
import dev.fuzegate.contracts.schema.Types;
import java.time.Duration;
import java.time.Instant;
import java.util.List;

/**
 * Short-lived, single-use approval grant payload. It stays between trusted services and is never
 * returned to the agent. Phase 7 adds the signature over {@link #payloadDigest()} and the atomic
 * single-use consumption bound to one execution attempt.
 *
 * @param id grant id
 * @param envelope the exact-action approval envelope
 * @param envelopeDigest digest of {@code envelope}; must match on construction
 * @param approvers distinct approvers (a set); two for dual control
 * @param nonce 128-bit random nonce, lowercase hex
 * @param issuedAt issue time
 * @param expiresAt expiry, after issue and at most one hour later
 */
public record ApprovalGrant(
    GrantId id,
    ApprovalEnvelope envelope,
    Digest envelopeDigest,
    List<PrincipalId> approvers,
    String nonce,
    Instant issuedAt,
    Instant expiresAt) {

  public static final String SCHEMA_VERSION = "fuzegate.approval-grant.v1";
  public static final Duration MAX_LIFETIME = Duration.ofHours(1);

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("ApprovalGrant", "Short-lived single-use grant; never sent to agents.")
          .required("schema_version", Types.constant(SCHEMA_VERSION, "Contract version."))
          .required("grant_id", Types.identifier("Grant id."))
          .required("envelope", ApprovalEnvelope.SCHEMA)
          .required("envelope_digest", Types.digest("Digest of the envelope."))
          .required("approvers", Types.set(Types.identifier("Approver."), 1, 2, "Approvers."))
          .required("nonce", Types.nonce("128-bit random nonce."))
          .required("issued_at", Types.timestamp("Issue time."))
          .required("expires_at", Types.timestamp("Expiry (at most one hour after issue)."))
          .build();

  public ApprovalGrant {
    Checks.present(id, "grant_id");
    Checks.present(envelope, "envelope");
    Checks.present(envelopeDigest, "envelope_digest");
    if (!envelope.digest().equals(envelopeDigest)) {
      throw new ContractViolation(
          ViolationCode.DIGEST_MISMATCH, "/envelope_digest", "envelope digest does not match");
    }
    approvers = Sets.ofIds(Checks.present(approvers, "approvers"), "approvers");
    Checks.rule(!approvers.isEmpty() && approvers.size() <= 2, "approvers", "one or two approvers");
    if (envelope.tier() == ApprovalTier.DUAL_CONTROL) {
      Checks.rule(approvers.size() == 2, "approvers", "dual control needs two distinct approvers");
    }
    Checks.rule(nonce != null && Types.NONCE.matcher(nonce).matches(), "nonce", "format");
    Timestamps.requireMillis(Checks.present(issuedAt, "issued_at"), "issued_at");
    Timestamps.requireMillis(Checks.present(expiresAt, "expires_at"), "expires_at");
    Checks.rule(expiresAt.isAfter(issuedAt), "expires_at", "must expire after issue");
    Checks.rule(
        !expiresAt.isAfter(issuedAt.plus(MAX_LIFETIME)), "expires_at", "lifetime at most 1 hour");
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("schema_version", SCHEMA_VERSION)
        .put("grant_id", id.value())
        .put("envelope", envelope.toJson())
        .put("envelope_digest", envelopeDigest.value())
        .put("approvers", Wire.ids(approvers))
        .put("nonce", nonce)
        .put("issued_at", Timestamps.format(issuedAt))
        .put("expires_at", Timestamps.format(expiresAt))
        .build();
  }

  /** Digest of the grant payload; the Phase 7 signature covers exactly this. */
  public Digest payloadDigest() {
    return Digests.of(DigestDomain.APPROVAL_GRANT, toJson());
  }

  /** True only when this grant was issued for exactly the given current envelope. */
  public boolean binds(ApprovalEnvelope current) {
    return envelopeDigest.equals(current.digest());
  }

  public static ApprovalGrant fromFields(Fields f) {
    return new ApprovalGrant(
        new GrantId(f.string("grant_id")),
        f.object("envelope", ApprovalEnvelope::fromFields),
        new Digest(f.string("envelope_digest")),
        f.strings("approvers").stream().map(PrincipalId::new).toList(),
        f.string("nonce"),
        f.timestamp("issued_at"),
        f.timestamp("expires_at"));
  }
}
