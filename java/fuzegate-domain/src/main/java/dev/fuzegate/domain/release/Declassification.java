package dev.fuzegate.domain.release;

import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TenantId;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * A recorded, explicitly approved declassification (source plan section 9): one named human with
 * the declassifier role allows one typed reference to be released to one recipient through one
 * destination class, for one task, until it expires. It is a separate privileged operation from
 * exact-action approval: approving a reply never declassifies anything, and a declassification
 * never approves a reply. It cannot cover a secret, another data subject, another task or another
 * destination, and nothing an agent supplies can create one.
 *
 * @param id declassification id
 * @param tenant tenant
 * @param task task it is limited to
 * @param reference the typed reference it covers
 * @param destination destination class it allows
 * @param recipient the one recipient it allows (the reference's own data subject)
 * @param approvedBy the declassifying human
 * @param reasonCode stable reason code
 * @param createdAt when it was recorded
 * @param expiresAt when it stops covering releases
 * @param revoked whether it was revoked
 */
public record Declassification(
    String id,
    TenantId tenant,
    TaskId task,
    String reference,
    DestinationClass destination,
    ResourceId recipient,
    PrincipalId approvedBy,
    String reasonCode,
    Instant createdAt,
    Instant expiresAt,
    boolean revoked) {

  /** The longest a declassification may cover releases. */
  public static final Duration MAX_TTL = Duration.ofHours(24);

  private static final Pattern REASON = Pattern.compile("[A-Z][A-Z0-9_]{1,63}");

  public Declassification {
    Checks.present(id, "declassification_id");
    Checks.present(tenant, "tenant_id");
    Checks.present(task, "task_id");
    Checks.rule(
        reference != null && TypedReference.ID.matcher(reference).matches(),
        "reference_id",
        "format");
    Checks.present(destination, "destination_class");
    Checks.present(recipient, "recipient");
    Checks.present(approvedBy, "approved_by");
    Checks.rule(reasonCode != null && REASON.matcher(reasonCode).matches(), "reason", "code");
    Checks.present(createdAt, "created_at");
    Checks.present(expiresAt, "expires_at");
  }

  /** Why a declassification cannot be recorded. */
  public enum Rejection {
    TENANT_MISMATCH,
    NOT_A_DECLASSIFIER,
    MFA_REQUIRED,
    SEPARATION_OF_DUTIES,
    SECRET_NOT_DECLASSIFIABLE,
    SUBJECT_NOT_RECIPIENT,
    DESTINATION_NOT_SUPPORTED,
    TTL_INVALID,
    REASON_INVALID,
    REFERENCE_EXPIRED
  }

  /**
   * Whether a human may record this declassification. The declassifier must hold the role in the
   * reference's tenant, present verified MFA and not be the task's initiating principal (separation
   * of duties); only personal data may be declassified, only to its own data subject, only to the
   * customer channel and for at most a day.
   *
   * @param reference the reference to declassify
   * @param approverTenant the human's tenant
   * @param approver the human
   * @param declassifier whether the human holds the declassifier role
   * @param mfa whether the human presented verified MFA
   * @param taskInitiator the task's initiating principal
   * @param destination the destination class to allow
   * @param recipient the recipient to allow
   * @param ttl how long it should cover releases
   * @param reasonCode stable reason code
   * @param now trusted time
   */
  public static Optional<Rejection> admit(
      TypedReference reference,
      TenantId approverTenant,
      PrincipalId approver,
      boolean declassifier,
      boolean mfa,
      PrincipalId taskInitiator,
      DestinationClass destination,
      ResourceId recipient,
      Duration ttl,
      String reasonCode,
      Instant now) {
    if (!reference.tenant().equals(approverTenant)) {
      return Optional.of(Rejection.TENANT_MISMATCH);
    }
    if (!declassifier) {
      return Optional.of(Rejection.NOT_A_DECLASSIFIER);
    }
    if (!mfa) {
      return Optional.of(Rejection.MFA_REQUIRED);
    }
    if (approver.equals(taskInitiator)) {
      return Optional.of(Rejection.SEPARATION_OF_DUTIES);
    }
    if (reference.kind() == TypedReference.Kind.SECRET) {
      return Optional.of(Rejection.SECRET_NOT_DECLASSIFIABLE);
    }
    if (!reference.subject().equals(recipient)) {
      return Optional.of(Rejection.SUBJECT_NOT_RECIPIENT);
    }
    if (destination != DestinationClass.CUSTOMER_CHANNEL) {
      return Optional.of(Rejection.DESTINATION_NOT_SUPPORTED);
    }
    if (ttl.isNegative() || ttl.isZero() || ttl.compareTo(MAX_TTL) > 0) {
      return Optional.of(Rejection.TTL_INVALID);
    }
    if (reasonCode == null || !REASON.matcher(reasonCode).matches()) {
      return Optional.of(Rejection.REASON_INVALID);
    }
    if (!now.isBefore(reference.expiresAt())) {
      return Optional.of(Rejection.REFERENCE_EXPIRED);
    }
    return Optional.empty();
  }

  /** Whether this record covers releasing the reference now, for this task, recipient and class. */
  public boolean covers(
      TypedReference ref,
      TaskId releasingTask,
      DestinationClass releaseDestination,
      ResourceId releaseRecipient,
      Instant now) {
    return !revoked
        && tenant.equals(ref.tenant())
        && reference.equals(ref.id())
        && ref.kind() == TypedReference.Kind.PII
        && task.equals(releasingTask)
        && destination == releaseDestination
        && recipient.equals(releaseRecipient)
        && ref.subject().equals(releaseRecipient)
        && !now.isBefore(createdAt)
        && now.isBefore(expiresAt);
  }
}
