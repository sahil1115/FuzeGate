package dev.fuzegate.control.approval;

import static dev.fuzegate.control.ControlWorld.ALICE;
import static dev.fuzegate.control.ControlWorld.human;
import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.action.ApprovalGrant;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.model.ExecutorId;
import dev.fuzegate.contracts.model.GrantId;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.control.ControlWorld;
import dev.fuzegate.domain.approval.ApprovalFixture;
import dev.fuzegate.domain.approval.ApprovalRules.Decision;
import dev.fuzegate.domain.approval.ConfirmationField;
import dev.fuzegate.identity.grant.GrantKeys;
import dev.fuzegate.identity.grant.GrantVerifier;
import dev.fuzegate.identity.grant.SignedGrant;
import dev.fuzegate.testing.DbRole;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Checkpoint C1 on real PostgreSQL: a stored grant is unique per nonce and immutable in every
 * signed field; an altered payload blob or a replayed nonce under another grant is never claimed,
 * even when the forgery carries a valid signature by the trusted key (a valid signature alone never
 * suffices). The atomic claim then binds exactly one durable execution attempt (INV-06, ADV-06,
 * AT-APPR-03).
 */
@Tag("INV-06")
@Tag("ADV-06")
@Tag("AT-APPR-03")
class GrantStorageIT {

  private static final ControlWorld WORLD = new ControlWorld("c1_grants");
  private static final ExecutorId EXECUTOR = new ExecutorId(ControlWorld.EXECUTOR);

  /**
   * An approved refund and its stored grant.
   *
   * @param refund refund
   * @param grant signed grant as stored
   */
  record Approved(ApprovalFixture.Refund refund, SignedGrant grant) {}

  private static Approved approved() throws SQLException {
    ApprovalService approvals = WORLD.approvals();
    TaskContract task = WORLD.newActiveTask();
    ApprovalFixture.Refund refund = ControlWorld.fixture(task, 2).build();
    WORLD.awaitingApproval(refund);
    String id =
        approvals
            .open(
                new ApprovalService.OpenRequest(
                    refund.envelope(),
                    refund.action(),
                    refund.refund(),
                    refund.decision(),
                    Optional.empty()))
            .approvalId();
    approvals.decide(
        human(ALICE),
        id,
        Decision.APPROVE,
        refund.preview().digest(),
        Map.of(ConfirmationField.TARGET, "order-A-1", ConfirmationField.AMOUNT, "25.00 USD"));
    WORLD.moveAction(refund.action().actionId().value(), "READY");
    List<Object> row =
        WORLD
            .query(
                "select canonical_body, signing_key_id, signature from fuzegate.approval_grants"
                    + " where approval_id = ?",
                id)
            .get(0);
    return new Approved(
        refund,
        new SignedGrant(
            Contracts.parseTrusted(
                (byte[]) row.get(0), ApprovalGrant.SCHEMA, ApprovalGrant::fromFields),
            (String) row.get(1),
            (String) row.get(2)));
  }

  /** The SQLSTATE of an owner statement, or "OK". */
  private static String asOwner(String sql, Object... args) {
    try (Connection c = WORLD.connect(DbRole.MIGRATOR);
        PreparedStatement s = c.prepareStatement(sql)) {
      for (int i = 0; i < args.length; i++) {
        s.setObject(i + 1, args[i]);
      }
      s.executeUpdate();
      return "OK";
    } catch (SQLException e) {
      return e.getSQLState();
    }
  }

  private static String claim(String grantId, String payloadDigest, String attempt)
      throws SQLException {
    try (Connection c = WORLD.connect(DbRole.EXECUTOR);
        PreparedStatement s =
            c.prepareStatement("select outcome from fuzegate.claim_approval_grant(?, ?, ?, ?)")) {
      s.setString(1, grantId);
      s.setString(2, payloadDigest);
      s.setString(3, EXECUTOR.value());
      s.setString(4, attempt);
      try (ResultSet r = s.executeQuery()) {
        r.next();
        return r.getString(1);
      }
    }
  }

  @Test
  void aNonceIsUniqueAndEverySignedFieldIsImmutable() throws SQLException {
    Approved a = approved();
    Approved b = approved();
    assertThat(a.grant().grant().nonce()).isNotEqualTo(b.grant().grant().nonce());
    // The database keeps one grant per nonce.
    assertThat(
            WORLD.count(
                "select count(*) from pg_index i join pg_class t on t.oid = i.indrelid"
                    + " join pg_attribute c on c.attrelid = t.oid and c.attnum = any(i.indkey)"
                    + " where t.relname = 'approval_grants' and i.indisunique"
                    + " and i.indnatts = 1 and c.attname = 'nonce'"))
        .isEqualTo(1);
    String bId = b.grant().grant().id().value();
    // Reusing another grant's nonce, changing the body or re-spelling the signature: refused, even
    // by the owning role.
    assertThat(
            asOwner(
                "update fuzegate.approval_grants set nonce = ? where grant_id = ?",
                a.grant().grant().nonce(),
                bId))
        .isIn("23514", "23505");
    byte[] altered = CanonicalJson.bytes(b.grant().grant().toJson());
    altered[altered.length / 2] ^= 0x01;
    assertThat(
            asOwner(
                "update fuzegate.approval_grants set canonical_body = ?, payload_digest = ?"
                    + " where grant_id = ?",
                altered,
                "sha256:" + "0".repeat(64),
                bId))
        .isEqualTo("23514");
    assertThat(
            asOwner(
                "update fuzegate.approval_grants set signature = ? where grant_id = ?",
                "A".repeat(86),
                bId))
        .isEqualTo("23514");
    assertThat(
            WORLD.query(
                "select nonce, signature from fuzegate.approval_grants where grant_id = ?", bId))
        .containsExactly(List.of(b.grant().grant().nonce(), b.grant().signature()));
  }

  /**
   * An altered payload, and a forgery that reuses a grant's id and nonce for another action signed
   * with the trusted key, are refused by the verifier (binding) and by the claim (payload digest);
   * the genuine grant is then claimed exactly once.
   */
  @Test
  void anAlteredOrReplayedGrantIsNeverClaimed() throws SQLException {
    Approved a = approved();
    Approved b = approved();
    ApprovalGrant genuine = a.grant().grant();
    // Same grant id and nonce, bound to B's envelope, signed with the real control key.
    ApprovalGrant replayed =
        new ApprovalGrant(
            genuine.id(),
            b.refund().envelope(),
            b.refund().envelope().digest(),
            genuine.approvers(),
            genuine.nonce(),
            genuine.issuedAt(),
            genuine.expiresAt());
    SignedGrant forged =
        new GrantKeys.Signer(a.grant().keyId(), WORLD.grantKeys.getPrivate()).sign(replayed);
    GrantVerifier verifier = new GrantVerifier(WORLD.trust, Duration.ofSeconds(5));
    // Its signature is valid, but it is not the grant stored under that id ...
    assertThat(verifier.verify(forged, b.refund().envelope(), EXECUTOR, Instant.now()).valid())
        .isTrue();
    String attempt = "att-1-" + b.refund().action().actionId().value();
    assertThat(claim(genuine.id().value(), replayed.payloadDigest().value(), attempt))
        .isEqualTo("GRANT_MISMATCH");
    // ... and under a fresh id it is no grant at all.
    ApprovalGrant renamed =
        new ApprovalGrant(
            new GrantId("grant-forged-c1"),
            replayed.envelope(),
            replayed.envelopeDigest(),
            replayed.approvers(),
            replayed.nonce(),
            replayed.issuedAt(),
            replayed.expiresAt());
    assertThat(claim(renamed.id().value(), renamed.payloadDigest().value(), attempt))
        .isEqualTo("GRANT_UNKNOWN");
    // The genuine grant against B's envelope does not bind (cross-action replay).
    assertThat(
            verifier.verify(a.grant(), b.refund().envelope(), EXECUTOR, Instant.now()).rejection())
        .contains(GrantVerifier.Rejection.BINDING_MISMATCH);
    assertThat(
            WORLD.count(
                "select count(*) from fuzegate.execution_attempts where grant_id = ?",
                genuine.id().value()))
        .isZero();
    // The genuine grant, with its own payload digest, binds exactly one attempt.
    String own = GrantClaims.firstAttemptId(a.refund().action().actionId());
    assertThat(claim(genuine.id().value(), genuine.payloadDigest().value(), own))
        .isEqualTo("CLAIMED");
    assertThat(claim(genuine.id().value(), genuine.payloadDigest().value(), "att-2-replay"))
        .isEqualTo("GRANT_CONSUMED");
    assertThat(
            WORLD.count(
                "select count(*) from fuzegate.execution_attempts where grant_id = ?",
                genuine.id().value()))
        .isEqualTo(1);
  }
}
