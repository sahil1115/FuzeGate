package dev.fuzegate.domain.release;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.model.DataClass;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.task.DestinationRules;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Phase 12: the deterministic release policy. Every test here runs with no detector at all: these
 * decisions do not depend on one (AT-HEUR-04 in miniature).
 */
@Tag("AT-REL-01")
class ReleasePolicyTest {

  private static final ResourceId A = new ResourceId("cust-A");
  private static final ResourceId B = new ResourceId("cust-B");

  private static final DestinationRules TASK =
      new DestinationRules(
          List.of(DestinationClass.CUSTOMER_CHANNEL, DestinationClass.SUPPORT_SYSTEM),
          List.of(
              new DestinationRules.DataClassRule(
                  DataClass.CUSTOMER_PII, List.of(DestinationClass.CUSTOMER_CHANNEL)),
              new DestinationRules.DataClassRule(
                  DataClass.SUPPORT_CONTENT, List.of(DestinationClass.CUSTOMER_CHANNEL)),
              new DestinationRules.DataClassRule(
                  DataClass.PAYMENT, List.of(DestinationClass.CUSTOMER_CHANNEL))));

  private static final RunLabel TRIFECTA =
      new RunLabel(
          EnumSet.of(
              DataClass.SUPPORT_CONTENT, DataClass.CUSTOMER_PII, DataClass.UNTRUSTED_CONTENT),
          Set.of(A));

  private static ReleasePolicy.Request request(
      DestinationClass destination,
      RunLabel label,
      boolean freeText,
      List<ReleasePolicy.ReleasedReference> refs,
      DestinationRules task) {
    return new ReleasePolicy.Request(destination, A, 1, label, freeText, refs, 500, task, false);
  }

  private static ReleasePolicy.ReleasedReference name(ResourceId subject) {
    return new ReleasePolicy.ReleasedReference(
        TypedReference.Field.CUSTOMER_DISPLAY_NAME, subject, false);
  }

  private static ReleaseRefusal denied(ReleasePolicy.Request r) {
    ReleasePolicy.Verdict v = ReleasePolicy.evaluate(r);
    assertThat(v).isInstanceOf(ReleasePolicy.Denied.class);
    return ((ReleasePolicy.Denied) v).reason();
  }

  private static ReleasePolicy.Allowed allowed(ReleasePolicy.Request r) {
    ReleasePolicy.Verdict v = ReleasePolicy.evaluate(r);
    assertThat(v).as(String.valueOf(v)).isInstanceOf(ReleasePolicy.Allowed.class);
    return (ReleasePolicy.Allowed) v;
  }

  @Test
  void theRecipientsOwnDataInATemplateIsReleasedWithoutEscalation() {
    ReleasePolicy.Allowed ok =
        allowed(
            request(
                DestinationClass.CUSTOMER_CHANNEL, RunLabel.EMPTY, true, List.of(name(A)), TASK));
    assertThat(ok.released()).containsExactlyInAnyOrder(DataClass.PUBLIC, DataClass.CUSTOMER_PII);
    assertThat(ok.escalated()).isFalse();
  }

  @Test
  @Tag("TINV-02")
  void anotherSubjectsDataNeverReachesThisRecipient() {
    assertThat(
            denied(
                request(
                    DestinationClass.CUSTOMER_CHANNEL,
                    RunLabel.EMPTY,
                    false,
                    List.of(name(B)),
                    TASK)))
        .isEqualTo(ReleaseRefusal.SUBJECT_MISMATCH);
    // Free text carries the run's whole label: a run that saw B's data cannot write to A.
    RunLabel sawB = new RunLabel(EnumSet.of(DataClass.CUSTOMER_PII), Set.of(A, B));
    assertThat(denied(request(DestinationClass.CUSTOMER_CHANNEL, sawB, true, List.of(), TASK)))
        .isEqualTo(ReleaseRefusal.SUBJECT_MISMATCH);
    // Without free text, only the template and typed values go out: allowed.
    allowed(request(DestinationClass.CUSTOMER_CHANNEL, sawB, false, List.of(name(A)), TASK));
  }

  @Test
  void theTrifectaDeniesUnrestrictedEgressAndEscalatesTheNarrowSink() {
    assertThat(
            denied(
                request(
                    DestinationClass.MODEL_PROVIDER,
                    TRIFECTA,
                    true,
                    List.of(),
                    new DestinationRules(List.of(DestinationClass.MODEL_PROVIDER), List.of()))))
        .isEqualTo(ReleaseRefusal.TRIFECTA_EGRESS_DENIED);
    ReleasePolicy.Allowed narrow =
        allowed(request(DestinationClass.CUSTOMER_CHANNEL, TRIFECTA, true, List.of(), TASK));
    assertThat(narrow.escalations()).contains("TRIFECTA_FREE_TEXT");
    // The same run without free text releases only template text and typed values: no escalation.
    assertThat(
            allowed(
                    request(
                        DestinationClass.CUSTOMER_CHANNEL, TRIFECTA, false, List.of(name(A)), TASK))
                .escalated())
        .isFalse();
  }

  @Test
  @Tag("AT-TASK-06")
  void theTaskCanOnlyNarrowCompanyRules() {
    DestinationRules noChannel =
        new DestinationRules(List.of(DestinationClass.SUPPORT_SYSTEM), List.of());
    assertThat(
            denied(
                request(
                    DestinationClass.CUSTOMER_CHANNEL, RunLabel.EMPTY, true, List.of(), noChannel)))
        .isEqualTo(ReleaseRefusal.DESTINATION_NOT_ALLOWED);
    DestinationRules noPii =
        new DestinationRules(List.of(DestinationClass.CUSTOMER_CHANNEL), List.of());
    assertThat(
            denied(
                request(
                    DestinationClass.CUSTOMER_CHANNEL,
                    RunLabel.EMPTY,
                    false,
                    List.of(name(A)),
                    noPii)))
        .isEqualTo(ReleaseRefusal.DATA_CLASS_NOT_RELEASABLE);
  }

  @Test
  @Tag("INV-12")
  void paymentDataNeedsADeclassificationAndSecretsNeverLeave() {
    ReleasePolicy.ReleasedReference payment =
        new ReleasePolicy.ReleasedReference(
            TypedReference.Field.ORDER_PAYMENT_INSTRUMENT, A, false);
    assertThat(
            denied(
                request(
                    DestinationClass.CUSTOMER_CHANNEL,
                    RunLabel.EMPTY,
                    false,
                    List.of(payment),
                    TASK)))
        .isEqualTo(ReleaseRefusal.DECLASSIFICATION_REQUIRED);
    ReleasePolicy.Allowed declassified =
        allowed(
            request(
                DestinationClass.CUSTOMER_CHANNEL,
                RunLabel.EMPTY,
                false,
                List.of(
                    new ReleasePolicy.ReleasedReference(
                        TypedReference.Field.ORDER_PAYMENT_INSTRUMENT, A, true)),
                TASK));
    assertThat(declassified.escalations()).contains("DECLASSIFIED_PAYMENT");
    // Free text from a run that saw raw payment data cannot be declassified.
    RunLabel sawPayment = new RunLabel(EnumSet.of(DataClass.PAYMENT), Set.of());
    assertThat(
            denied(request(DestinationClass.CUSTOMER_CHANNEL, sawPayment, true, List.of(), TASK)))
        .isEqualTo(ReleaseRefusal.DECLASSIFICATION_REQUIRED);
    ReleasePolicy.ReleasedReference secret =
        new ReleasePolicy.ReleasedReference(TypedReference.Field.INTEGRATION_SECRET, A, true);
    assertThat(
            denied(
                request(
                    DestinationClass.CUSTOMER_CHANNEL,
                    RunLabel.EMPTY,
                    false,
                    List.of(secret),
                    TASK)))
        .isEqualTo(ReleaseRefusal.SECRET_NEVER_RELEASED);
    RunLabel sawSecret = new RunLabel(EnumSet.of(DataClass.SECRET), Set.of());
    assertThat(denied(request(DestinationClass.CUSTOMER_CHANNEL, sawSecret, true, List.of(), TASK)))
        .isEqualTo(ReleaseRefusal.SECRET_NEVER_RELEASED);
  }

  @Test
  void recipientAndByteCapsAreEnforced() {
    assertThat(
            denied(
                new ReleasePolicy.Request(
                    DestinationClass.CUSTOMER_CHANNEL,
                    A,
                    2,
                    RunLabel.EMPTY,
                    false,
                    List.of(),
                    10,
                    TASK,
                    false)))
        .isEqualTo(ReleaseRefusal.RECIPIENT_CAP);
    assertThat(
            denied(
                new ReleasePolicy.Request(
                    DestinationClass.CUSTOMER_CHANNEL,
                    A,
                    1,
                    RunLabel.EMPTY,
                    false,
                    List.of(),
                    ReplyTemplates.MAX_RENDERED_BYTES + 1,
                    TASK,
                    false)))
        .isEqualTo(ReleaseRefusal.RENDERED_BYTES_CAP);
  }

  @Test
  void aReplyThatFollowsARefundIsEscalated() {
    assertThat(
            allowed(
                    new ReleasePolicy.Request(
                        DestinationClass.CUSTOMER_CHANNEL,
                        A,
                        1,
                        RunLabel.EMPTY,
                        false,
                        List.of(name(A)),
                        100,
                        TASK,
                        true))
                .escalations())
        .containsExactly("FOLLOWS_REFUND");
  }
}
