package dev.fuzegate.domain.release;

import java.util.List;
import java.util.Optional;

/**
 * The executor's read access to typed-reference and declassification records (Phase 12). Lookups
 * that fail throw; callers treat a failure as "unavailable" and release nothing.
 */
public interface ReferenceRecords {

  /** The reference with this handle, if one was issued (in any tenant; callers check binding). */
  Optional<TypedReference> reference(String id);

  /** Every declassification recorded for this reference (current or not; callers check). */
  List<Declassification> declassifications(String referenceId);

  /**
   * Why a stored reference cannot fill this slot for this release; empty when it can. The handle
   * must be of this tenant, issued to this run under this task, current, of the slot's field, a
   * personal-data reference and about the recipient. A handle of another tenant or run is reported
   * exactly like an unknown one.
   */
  static Optional<ReleaseRefusal> check(
      TypedReference ref,
      dev.fuzegate.contracts.model.TenantId tenant,
      dev.fuzegate.contracts.model.RunId run,
      dev.fuzegate.contracts.model.TaskId task,
      TypedReference.Field slotField,
      dev.fuzegate.contracts.model.ResourceId recipient,
      java.time.Instant now) {
    if (!ref.tenant().equals(tenant) || !ref.run().equals(run) || !ref.task().equals(task)) {
      return Optional.of(ReleaseRefusal.REFERENCE_UNKNOWN);
    }
    if (!now.isBefore(ref.expiresAt())) {
      return Optional.of(ReleaseRefusal.REFERENCE_EXPIRED);
    }
    if (ref.kind() == TypedReference.Kind.SECRET) {
      return Optional.of(ReleaseRefusal.SECRET_NEVER_RELEASED);
    }
    if (ref.field() != slotField) {
      return Optional.of(ReleaseRefusal.REFERENCE_TYPE_MISMATCH);
    }
    if (!ref.subject().equals(recipient)) {
      return Optional.of(ReleaseRefusal.SUBJECT_MISMATCH);
    }
    return Optional.empty();
  }
}
