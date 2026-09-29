package dev.fuzegate.policy.bundle;

import dev.fuzegate.contracts.action.Obligation;
import dev.fuzegate.contracts.model.ApprovalTier;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.Money;
import dev.fuzegate.contracts.model.ObligationType;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.policy.cedar.CedarSchema;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;

/**
 * SYNTHETIC pilot baseline company policy (docs/pilot-action-schemas.md), as unsigned content. The
 * offline signing tool (devtools, DEV/CI only) and tests turn it into signed bundles. The broker
 * never uses this class to authorize anything: it loads only signed bundle files verified against
 * pinned keys, and with none it denies every request (POLICY_UNAVAILABLE).
 *
 * <p>Company rules: support reads of tickets and orders; refunds of orders only, 0.01 to 100.00
 * (the ordinary limit; above it is a hard forbid); replies on tickets. Obligations: reads are
 * automatic; refunds need privileged exact-action approval and dual control from 50.00 USD; replies
 * need user confirmation, data-release review and buffered output.
 */
public final class PilotBaseline {

  public static final String CURRENCY = "USD";

  /** Company per-refund ceiling in minor units ("ordinary amount limit", 100.00). */
  public static final long REFUND_CEILING_MINOR = 10_000;

  /** Dual-control threshold in minor units (50.00). */
  public static final long DUAL_CONTROL_MINOR = 5_000;

  public static final BundlePolicy PERMIT_SUPPORT_READ =
      new BundlePolicy(
          "pilot-permit-support-read",
          PolicyEffect.PERMIT,
          """
          permit (principal, action == FuzeGate::Action::"support.read", resource)
          when { resource.kind == "TICKET" || resource.kind == "ORDER" };""");

  public static final BundlePolicy PERMIT_REFUND =
      new BundlePolicy(
          "pilot-permit-refund",
          PolicyEffect.PERMIT,
          """
          permit (principal, action == FuzeGate::Action::"refund.create", resource)
          when { resource.kind == "ORDER" && context has amount_minor && context.amount_minor > 0 };""");

  public static final BundlePolicy FORBID_REFUND_OVER_CEILING =
      new BundlePolicy(
          "pilot-forbid-refund-over-ceiling",
          PolicyEffect.FORBID,
          """
          forbid (principal, action == FuzeGate::Action::"refund.create", resource)
          unless { context has amount_minor && context.amount_minor <= %d };"""
              .formatted(REFUND_CEILING_MINOR));

  public static final BundlePolicy PERMIT_CUSTOMER_REPLY =
      new BundlePolicy(
          "pilot-permit-customer-reply",
          PolicyEffect.PERMIT,
          """
          permit (principal, action == FuzeGate::Action::"customer.reply", resource)
          when { resource.kind == "TICKET" };""");

  public static final List<BundlePolicy> POLICIES =
      List.of(
          PERMIT_SUPPORT_READ, PERMIT_REFUND, FORBID_REFUND_OVER_CEILING, PERMIT_CUSTOMER_REPLY);

  public static final List<ObligationRule> OBLIGATIONS =
      List.of(
          new ObligationRule(
              "support-read-base", Operation.SUPPORT_READ, Optional.empty(), List.of()),
          new ObligationRule(
              "refund-base",
              Operation.REFUND_CREATE,
              Optional.empty(),
              List.of(
                  new Obligation(ObligationType.EXACT_ACTION_APPROVAL, ApprovalTier.PRIVILEGED))),
          new ObligationRule(
              "refund-dual-control",
              Operation.REFUND_CREATE,
              Optional.of(new Money(DUAL_CONTROL_MINOR, CURRENCY)),
              List.of(new Obligation(ObligationType.DUAL_CONTROL, ApprovalTier.DUAL_CONTROL))),
          new ObligationRule(
              "customer-reply-base",
              Operation.CUSTOMER_REPLY,
              Optional.empty(),
              List.of(
                  new Obligation(
                      ObligationType.EXACT_ACTION_APPROVAL, ApprovalTier.USER_CONFIRMATION),
                  new Obligation(
                      ObligationType.DATA_RELEASE_REVIEW, ApprovalTier.USER_CONFIRMATION),
                  new Obligation(ObligationType.OUTPUT_BUFFERING, ApprovalTier.AUTOMATIC))));

  private PilotBaseline() {}

  /** The baseline as bundle contents for one tenant and environment. */
  public static PolicyBundle bundle(
      TenantId tenant,
      Environment environment,
      long revision,
      Instant issuedAt,
      Duration validity) {
    Instant issued = issuedAt.truncatedTo(ChronoUnit.MILLIS);
    return new PolicyBundle(
        "pilot-baseline-"
            + tenant.value()
            + "-"
            + environment.wire().toLowerCase(java.util.Locale.ROOT)
            + "-r"
            + revision,
        tenant,
        environment,
        revision,
        CedarSchema.DIGEST,
        issued,
        issued,
        issued.plus(validity),
        POLICIES,
        OBLIGATIONS);
  }
}
