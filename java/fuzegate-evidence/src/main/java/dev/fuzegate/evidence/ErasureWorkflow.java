package dev.fuzegate.evidence;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.List;
import java.util.Objects;

/**
 * The reviewed erasure of one sensitive evidence payload (Phase 14, ADR-0020). It connects as
 * {@code fuzegate_privacy}, which can only call the erasure functions; the database decides every
 * authorization: the requester must hold EVIDENCE_ERASURE_REQUESTER, a different reviewer must hold
 * EVIDENCE_ERASURE_REVIEWER, both mapped, ACTIVE and MFA-verified in the payload's tenant.
 *
 * <p>Execution removes the database copy and appends an immutable erasure record, then destroys the
 * export key in the key provider and records that too, with the number of key releases that remain
 * outside FuzeGate's control. Integrity verification is unaffected: the chain holds only the salted
 * digest. Backups and the immutable contract bytes are stated, not erased.
 *
 * <p>Human authentication happens before this class: {@link Actor} carries an identity the caller
 * verified (OIDC issuer and subject, and whether MFA was verified). No console route or service
 * exposes erasure yet; it is a library for a trusted privacy tool.
 */
public final class ErasureWorkflow {

  /**
   * A verified human.
   *
   * @param issuer the OIDC issuer
   * @param subject the OIDC subject
   * @param mfaVerified whether the caller verified multi-factor authentication
   */
  public record Actor(String issuer, String subject, boolean mfaVerified) {
    public Actor {
      Objects.requireNonNull(issuer, "issuer");
      Objects.requireNonNull(subject, "subject");
    }
  }

  /**
   * What an execution did.
   *
   * @param database the database result (EXECUTED, ALREADY_EXECUTED or a refusal)
   * @param keyRef the export key destroyed
   * @param keyDestroyed whether the key provider reports the key destroyed
   * @param releasedCopies authorized releases of the key before destruction
   * @param confirmation the database's confirmation (KEY_DESTROYED, ALREADY_CONFIRMED or a refusal)
   */
  public record Execution(
      String database,
      String keyRef,
      boolean keyDestroyed,
      int releasedCopies,
      String confirmation) {}

  private final EvidenceExporter.Connections db;
  private final PayloadKeyProvider keys;

  public ErasureWorkflow(EvidenceExporter.Connections privacyRole, PayloadKeyProvider keys) {
    this.db = privacyRole;
    this.keys = keys;
  }

  public String request(
      String requestId, String tenant, String payloadDigest, String reason, Actor requester)
      throws SQLException {
    return call(
        "select fuzegate.request_evidence_erasure(?, ?, ?, ?, ?, ?, ?)",
        requestId,
        tenant,
        payloadDigest,
        reason,
        requester.issuer(),
        requester.subject(),
        requester.mfaVerified());
  }

  public String review(String requestId, String tenant, boolean approve, Actor reviewer)
      throws SQLException {
    return call(
        "select fuzegate.review_evidence_erasure(?, ?, ?, ?, ?, ?)",
        requestId,
        tenant,
        approve ? "APPROVE" : "REJECT",
        reviewer.issuer(),
        reviewer.subject(),
        reviewer.mfaVerified());
  }

  public Execution execute(String requestId, String tenant) throws SQLException {
    String result = call("select fuzegate.execute_evidence_erasure(?, ?)", requestId, tenant);
    if (!result.equals("EXECUTED") && !result.equals("ALREADY_EXECUTED")) {
      return new Execution(result, "", false, 0, "NOT_ATTEMPTED");
    }
    String payload;
    try (Connection c = db.open()) {
      List<Object[]> rows =
          EvidenceExporter.rows(
              c,
              "select payload_digest from fuzegate.evidence_erasure_requests"
                  + " where request_id = ? and tenant_id = ?",
              requestId,
              tenant);
      payload = (String) rows.getFirst()[0];
    }
    String keyRef = PayloadSealer.keyRef(tenant, payload);
    int released = keys.releases(tenant, keyRef);
    boolean destroyed = keys.destroy(tenant, keyRef);
    String confirmation =
        destroyed
            ? call(
                "select fuzegate.confirm_erasure_key_destroyed(?, ?, ?, ?)",
                requestId,
                tenant,
                keyRef,
                released)
            : "KEY_NOT_DESTROYED";
    return new Execution(result, keyRef, destroyed, released, confirmation);
  }

  private String call(String sql, Object... args) throws SQLException {
    try (Connection c = db.open()) {
      c.setAutoCommit(true);
      return (String) EvidenceExporter.rows(c, sql, args).getFirst()[0];
    }
  }
}
