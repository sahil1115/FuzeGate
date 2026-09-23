package dev.fuzegate.domain.action;

import dev.fuzegate.contracts.model.ActionState;
import dev.fuzegate.contracts.model.ReleaseStatus;

/**
 * Response-release status is separate from the execution outcome (ADR-0003). An effect can be
 * SUCCEEDED while its response is WITHHELD; withholding never changes or retries the effect, and a
 * client retry returns the existing action rather than executing again.
 */
public final class ReleaseRules {

  private ReleaseRules() {}

  /** Initial release status when an action reaches {@code state}. */
  public static ReleaseStatus initialFor(ActionState state) {
    return switch (state) {
      case SUCCEEDED, RECONCILED -> ReleaseStatus.PENDING;
      default -> ReleaseStatus.NOT_APPLICABLE;
    };
  }

  /**
   * Allowed release transitions: PENDING to RELEASED or WITHHELD; WITHHELD to RELEASED only after a
   * trusted, privileged declassification or a later passing output check. RELEASED is final.
   */
  public static boolean allowed(ReleaseStatus from, ReleaseStatus to, ActionState executionState) {
    boolean effectKnown =
        executionState == ActionState.SUCCEEDED || executionState == ActionState.RECONCILED;
    return switch (from) {
      case PENDING -> effectKnown && (to == ReleaseStatus.RELEASED || to == ReleaseStatus.WITHHELD);
      case WITHHELD -> effectKnown && to == ReleaseStatus.RELEASED;
      case NOT_APPLICABLE, RELEASED -> false;
    };
  }
}
