package dev.fuzegate.domain.release;

/**
 * Why FuzeGate refused to release content (Phase 12, source plan section 9). Every refusal happens
 * before the first byte leaves: the codes are stable and carry no content. The agent sees only
 * {@link #agentFacingCode()}, which deliberately does not distinguish a canary from any other
 * content denial (a tripwire must not teach the agent what to avoid).
 */
public enum ReleaseRefusal {
  /** More than the one recipient the sink allows. */
  RECIPIENT_CAP("RELEASE_DENIED"),
  /** The rendered message exceeds the byte cap. */
  RENDERED_BYTES_CAP("RELEASE_DENIED"),
  /** A free-text slot exceeds its byte cap. */
  SLOT_BYTES_CAP("RELEASE_DENIED"),
  /** A slot the template does not declare. */
  SLOT_UNKNOWN("RELEASE_DENIED"),
  /** A required slot is missing. */
  SLOT_MISSING("RELEASE_DENIED"),
  /** A slot value does not have its declared type (an order id, a typed reference). */
  SLOT_INVALID("RELEASE_DENIED"),
  /** A link, URL, host name or other active reference in released text. */
  ACTIVE_CONTENT("RELEASE_DENIED"),
  /** A caller-chosen address (e-mail or similar) in released text. */
  ADDRESS_IN_CONTENT("RELEASE_DENIED"),
  /** HTML, entities or Markdown link/image syntax in released text. */
  MARKUP_IN_CONTENT("RELEASE_DENIED"),
  /** A header-like line (To:, Bcc:, Subject: ...) in released text. */
  HEADER_IN_CONTENT("RELEASE_DENIED"),
  /** The destination class is not allowed by the task or the company rules. */
  DESTINATION_NOT_ALLOWED("RELEASE_DENIED"),
  /** A released data class may not go to this destination. */
  DATA_CLASS_NOT_RELEASABLE("RELEASE_DENIED"),
  /** Released data concerns someone other than the recipient. */
  SUBJECT_MISMATCH("RELEASE_DENIED"),
  /** Private data and untrusted content together may not reach an unrestricted destination. */
  TRIFECTA_EGRESS_DENIED("RELEASE_DENIED"),
  /** The value needs a recorded declassification that does not exist or does not cover it. */
  DECLASSIFICATION_REQUIRED("RELEASE_DENIED"),
  /** Secret references are never released. */
  SECRET_NEVER_RELEASED("RELEASE_DENIED"),
  /** No such reference for this tenant and run (no existence oracle across tenants). */
  REFERENCE_UNKNOWN("RELEASE_DENIED"),
  /** The reference expired. */
  REFERENCE_EXPIRED("RELEASE_DENIED"),
  /** The reference's field is not the one the slot declares. */
  REFERENCE_TYPE_MISMATCH("RELEASE_DENIED"),
  /** The protected system's value cannot be rendered inertly. */
  REFERENCE_VALUE_UNSAFE("RELEASE_DENIED"),
  /** A tenant canary marker (whole, encoded or fragmented) is in the content. */
  CANARY_DETECTED("RELEASE_DENIED"),
  /** A cumulative egress window would be exceeded. */
  EGRESS_LIMIT_EXCEEDED("RELEASE_DENIED"),
  /** A detector required by policy gave no valid signal: the release is held. */
  CLASSIFIER_REQUIRED_UNAVAILABLE("RELEASE_HELD"),
  /** A detector signal blocks the release. */
  CLASSIFIER_BLOCKED("RELEASE_DENIED"),
  /** The risk now is higher than the risk the approval was given at. */
  RISK_RAISED_AFTER_APPROVAL("RELEASE_DENIED"),
  /** Material reply or label inputs differ from the approved execution binding. */
  APPROVAL_BINDING_CHANGED("RELEASE_DENIED"),
  /** A release tripwire is open for this run or tenant. */
  TRIPWIRE_OPEN("RELEASE_DENIED"),
  /** The run's sensitivity label cannot be read (fail closed). */
  LABEL_UNAVAILABLE("RELEASE_UNAVAILABLE");

  private final String agentFacingCode;

  ReleaseRefusal(String agentFacingCode) {
    this.agentFacingCode = agentFacingCode;
  }

  /** The sanitized code an agent may see. */
  public String agentFacingCode() {
    return agentFacingCode;
  }

  /** Whether waiting can change the answer (a held release), as opposed to a denial. */
  public boolean transientHold() {
    return this == CLASSIFIER_REQUIRED_UNAVAILABLE || this == LABEL_UNAVAILABLE;
  }
}
