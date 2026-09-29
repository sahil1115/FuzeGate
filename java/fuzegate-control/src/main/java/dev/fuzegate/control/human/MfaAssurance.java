package dev.fuzegate.control.human;

/**
 * What the verified token says about multi-factor authentication, as recorded with every vote and
 * review. FuzeGate verifies the IdP's signed claims; it does not itself perform or observe MFA.
 */
public enum MfaAssurance {
  /** The configured production IdP asserted MFA through its documented claims. */
  IDP_ASSERTED,
  /** A local development IdP issued the MFA claims: nothing was verified. */
  DEVELOPMENT_SIMULATED,
  /** No accepted MFA claim was present. */
  NONE;

  public boolean present() {
    return this != NONE;
  }
}
