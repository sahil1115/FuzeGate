package dev.fuzegate.control.approval;

import dev.fuzegate.domain.approval.ApprovalRejection;

/** A control-plane request was refused; the transaction rolls back and nothing changes. */
public final class ControlRejectedException extends RuntimeException {
  private static final long serialVersionUID = 1L;
  private final ApprovalRejection rejection;

  public ControlRejectedException(ApprovalRejection rejection) {
    super(rejection.name());
    this.rejection = rejection;
  }

  public ApprovalRejection rejection() {
    return rejection;
  }
}
