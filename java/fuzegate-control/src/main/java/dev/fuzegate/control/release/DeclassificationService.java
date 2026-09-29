package dev.fuzegate.control.release;

import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.ResourceRef;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.control.approval.ControlRejectedException;
import dev.fuzegate.control.human.HumanDirectory.HumanPrincipal;
import dev.fuzegate.control.store.Sql;
import dev.fuzegate.control.store.Transactions;
import dev.fuzegate.domain.approval.ApprovalRejection;
import dev.fuzegate.domain.release.Declassification;
import dev.fuzegate.domain.release.TypedReference;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * Declassification as a separately authorized, recorded operation (Phase 12, source plan section
 * 9). A human with the DATA_DECLASSIFIER role in the reference's tenant, with verified MFA and not
 * the task's initiating principal, allows one typed reference of personal data to be released to
 * its own data subject through the customer channel, for that task, for at most a day. The rules
 * are checked here ({@link Declassification#admit}) and again by the database function, which also
 * records the evidence; agents, the broker and the executor cannot record one. Declassification
 * never approves a release: the reply still needs its own exact-action approval and every other
 * release check.
 */
public final class DeclassificationService {

  private final Transactions tx;

  public DeclassificationService(Transactions tx) {
    this.tx = tx;
  }

  /**
   * A recorded declassification.
   *
   * @param id its id
   * @param reference the reference it covers
   * @param recipient the one recipient it allows
   * @param expiresAt when it stops covering releases
   */
  public record Recorded(String id, String reference, String recipient, Instant expiresAt) {}

  public Recorded declassify(
      HumanPrincipal caller, String referenceId, String reasonCode, Duration ttl) {
    return tx.run(c -> declassify(c, caller, referenceId, reasonCode, ttl));
  }

  private Recorded declassify(
      Connection c, HumanPrincipal caller, String referenceId, String reasonCode, Duration ttl)
      throws SQLException {
    if (!TypedReference.ID.matcher(referenceId).matches()) {
      throw new ControlRejectedException(ApprovalRejection.NOT_FOUND);
    }
    Optional<Map<String, Object>> row =
        Sql.row(
            c,
            "select reference_id, tenant_id, run_id, task_id, field, subject_id, source_kind,"
                + " source_id, issued_at, expires_at from fuzegate.typed_references"
                + " where reference_id = ? and tenant_id = ?",
            referenceId,
            caller.tenant().value());
    if (row.isEmpty()) {
      throw new ControlRejectedException(ApprovalRejection.NOT_FOUND);
    }
    Map<String, Object> r = row.get();
    TypedReference ref =
        new TypedReference(
            (String) r.get("reference_id"),
            new TenantId((String) r.get("tenant_id")),
            new RunId((String) r.get("run_id")),
            new TaskId((String) r.get("task_id")),
            TypedReference.Field.ofWire((String) r.get("field")).orElseThrow(),
            new ResourceId((String) r.get("subject_id")),
            new ResourceRef(
                ResourceKind.valueOf((String) r.get("source_kind")),
                new ResourceId((String) r.get("source_id"))),
            Sql.instant(r.get("issued_at")),
            Sql.instant(r.get("expires_at")));
    boolean declassifier =
        Sql.bool(
            c,
            "select exists (select 1 from fuzegate.control_roles where tenant_id = ?"
                + " and principal_id = ? and role = 'DATA_DECLASSIFIER' and operation = '-'"
                + " and revoked_at is null)",
            caller.tenant().value(),
            caller.principal().value());
    Optional<Map<String, Object>> initiator =
        Sql.row(
            c,
            "select convert_from(v.canonical_body, 'UTF8')::jsonb ->> 'initiating_principal'"
                + " as initiator from fuzegate.tasks t join fuzegate.task_contract_versions v"
                + " on v.task_id = t.task_id and v.contract_version = t.current_contract_version"
                + " where t.task_id = ? and t.tenant_id = ?",
            ref.task().value(),
            caller.tenant().value());
    if (initiator.isEmpty() || initiator.get().get("initiator") == null) {
      throw new ControlRejectedException(ApprovalRejection.NOT_FOUND);
    }
    Instant now = Sql.now(c);
    Optional<Declassification.Rejection> refused =
        Declassification.admit(
            ref,
            caller.tenant(),
            caller.principal(),
            declassifier,
            caller.auth().mfa().present(),
            new PrincipalId((String) initiator.get().get("initiator")),
            DestinationClass.CUSTOMER_CHANNEL,
            ref.subject(),
            ttl,
            reasonCode,
            now);
    if (refused.isPresent()) {
      throw new ControlRejectedException(rejection(refused.get()));
    }
    String id = "dcl-" + UUID.randomUUID();
    Optional<Map<String, Object>> answer =
        Sql.row(
            c,
            "select fuzegate.record_declassification(?, ?, ?, ?, ?, ?, ?, ?) as answer",
            id,
            caller.tenant().value(),
            ref.task().value(),
            ref.id(),
            ref.subject().value(),
            caller.principal().value(),
            reasonCode,
            Math.toIntExact(ttl.toSeconds()));
    String recorded = answer.map(a -> (String) a.get("answer")).orElse("NOT_RECORDED");
    if (!"RECORDED".equals(recorded)) {
      throw new ControlRejectedException(
          switch (recorded) {
            case "NOT_A_DECLASSIFIER" -> ApprovalRejection.NOT_AUTHORIZED;
            case "SEPARATION_OF_DUTIES" -> ApprovalRejection.SELF_APPROVAL_FORBIDDEN;
            case "REFERENCE_UNKNOWN" -> ApprovalRejection.NOT_FOUND;
            default -> ApprovalRejection.POLICY_REFUSED;
          });
    }
    return new Recorded(id, ref.id(), ref.subject().value(), now.plus(ttl));
  }

  /** Revokes a declassification (the same role); it stops covering releases at once. */
  public String revoke(HumanPrincipal caller, String declassificationId) {
    return tx.run(
        c -> {
          boolean declassifier =
              Sql.bool(
                  c,
                  "select exists (select 1 from fuzegate.control_roles where tenant_id = ?"
                      + " and principal_id = ? and role = 'DATA_DECLASSIFIER'"
                      + " and operation = '-' and revoked_at is null)",
                  caller.tenant().value(),
                  caller.principal().value());
          if (!declassifier) {
            throw new ControlRejectedException(ApprovalRejection.NOT_AUTHORIZED);
          }
          return Sql.row(
                  c,
                  "select fuzegate.revoke_declassification(?, ?, ?) as answer",
                  declassificationId,
                  caller.tenant().value(),
                  caller.principal().value())
              .map(a -> (String) a.get("answer"))
              .orElse("UNKNOWN");
        });
  }

  static ApprovalRejection rejection(Declassification.Rejection r) {
    return switch (r) {
      case TENANT_MISMATCH -> ApprovalRejection.NOT_FOUND;
      case NOT_A_DECLASSIFIER -> ApprovalRejection.NOT_AUTHORIZED;
      case MFA_REQUIRED -> ApprovalRejection.MFA_REQUIRED;
      case SEPARATION_OF_DUTIES -> ApprovalRejection.SELF_APPROVAL_FORBIDDEN;
      case REFERENCE_EXPIRED -> ApprovalRejection.APPROVAL_EXPIRED;
      case TTL_INVALID, REASON_INVALID -> ApprovalRejection.TEMPLATE_BOUNDS;
      case SECRET_NOT_DECLASSIFIABLE, SUBJECT_NOT_RECIPIENT, DESTINATION_NOT_SUPPORTED ->
          ApprovalRejection.POLICY_REFUSED;
    };
  }
}
