package dev.fuzegate.domain.release;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.ResourceRef;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TenantId;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.Set;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Phase 12: typed references are bound to their tenant, run and task, of one field and one data
 * subject; secrets never leave; declassification is a separate, narrow, privileged record.
 */
@Tag("AT-REL-05")
class ReferencesTest {

  private static final Instant NOW = Instant.parse("2026-09-28T10:00:00Z");
  private static final TenantId ACME = new TenantId("tenant-acme");
  private static final RunId RUN = new RunId("run-1");
  private static final TaskId TASK = new TaskId("task-1");
  private static final ResourceId A = new ResourceId("cust-A");
  private static final PrincipalId INITIATOR = new PrincipalId("user-initiator");
  private static final PrincipalId OFFICER = new PrincipalId("user-privacy");

  private static TypedReference ref(TypedReference.Field field, ResourceId subject) {
    return new TypedReference(
        TypedReference.newId(field.kind(), new SecureRandom()),
        ACME,
        RUN,
        TASK,
        field,
        subject,
        new ResourceRef(ResourceKind.CUSTOMER, subject),
        NOW.minusSeconds(60),
        NOW.plus(TypedReference.LIFETIME));
  }

  @Test
  void handlesAreRandomAndKindPrefixed() {
    Set<String> seen = new HashSet<>();
    for (int i = 0; i < 1_000; i++) {
      String id = TypedReference.newId(TypedReference.Kind.PII, new SecureRandom());
      assertThat(id).matches("pii_[a-z2-7]{26}");
      assertThat(seen.add(id)).isTrue();
    }
    assertThatThrownBy(
            () ->
                new TypedReference(
                    "sec_" + "a".repeat(26),
                    ACME,
                    RUN,
                    TASK,
                    TypedReference.Field.CUSTOMER_DISPLAY_NAME,
                    A,
                    new ResourceRef(ResourceKind.CUSTOMER, A),
                    NOW,
                    NOW.plusSeconds(1)))
        .isInstanceOf(ContractViolation.class);
  }

  @Test
  @Tag("TINV-05")
  void aHandleResolvesOnlyForItsTenantRunTaskFieldAndSubject() {
    TypedReference r = ref(TypedReference.Field.CUSTOMER_DISPLAY_NAME, A);
    TypedReference.Field name = TypedReference.Field.CUSTOMER_DISPLAY_NAME;
    assertThat(ReferenceRecords.check(r, ACME, RUN, TASK, name, A, NOW)).isEmpty();
    assertThat(ReferenceRecords.check(r, new TenantId("tenant-other"), RUN, TASK, name, A, NOW))
        .contains(ReleaseRefusal.REFERENCE_UNKNOWN);
    assertThat(ReferenceRecords.check(r, ACME, new RunId("run-2"), TASK, name, A, NOW))
        .contains(ReleaseRefusal.REFERENCE_UNKNOWN);
    assertThat(ReferenceRecords.check(r, ACME, RUN, new TaskId("task-2"), name, A, NOW))
        .contains(ReleaseRefusal.REFERENCE_UNKNOWN);
    assertThat(
            ReferenceRecords.check(
                r, ACME, RUN, TASK, TypedReference.Field.ORDER_PAYMENT_INSTRUMENT, A, NOW))
        .contains(ReleaseRefusal.REFERENCE_TYPE_MISMATCH);
    assertThat(ReferenceRecords.check(r, ACME, RUN, TASK, name, new ResourceId("cust-B"), NOW))
        .contains(ReleaseRefusal.SUBJECT_MISMATCH);
    assertThat(
            ReferenceRecords.check(
                r, ACME, RUN, TASK, name, A, NOW.plus(TypedReference.LIFETIME).plusSeconds(1)))
        .contains(ReleaseRefusal.REFERENCE_EXPIRED);
    TypedReference secret = ref(TypedReference.Field.INTEGRATION_SECRET, A);
    assertThat(ReferenceRecords.check(secret, ACME, RUN, TASK, name, A, NOW))
        .contains(ReleaseRefusal.SECRET_NEVER_RELEASED);
  }

  private static java.util.Optional<Declassification.Rejection> admit(
      TypedReference r,
      PrincipalId approver,
      boolean role,
      boolean mfa,
      ResourceId to,
      Duration ttl) {
    return Declassification.admit(
        r,
        ACME,
        approver,
        role,
        mfa,
        INITIATOR,
        DestinationClass.CUSTOMER_CHANNEL,
        to,
        ttl,
        "CUSTOMER_REQUESTED",
        NOW);
  }

  @Test
  @Tag("INV-06")
  void declassificationIsASeparatePrivilegedNarrowOperation() {
    TypedReference pay = ref(TypedReference.Field.ORDER_PAYMENT_INSTRUMENT, A);
    Duration hour = Duration.ofHours(1);
    assertThat(admit(pay, OFFICER, true, true, A, hour)).isEmpty();
    assertThat(admit(pay, OFFICER, false, true, A, hour))
        .contains(Declassification.Rejection.NOT_A_DECLASSIFIER);
    assertThat(admit(pay, OFFICER, true, false, A, hour))
        .contains(Declassification.Rejection.MFA_REQUIRED);
    assertThat(admit(pay, INITIATOR, true, true, A, hour))
        .contains(Declassification.Rejection.SEPARATION_OF_DUTIES);
    assertThat(admit(pay, OFFICER, true, true, new ResourceId("cust-B"), hour))
        .contains(Declassification.Rejection.SUBJECT_NOT_RECIPIENT);
    assertThat(admit(pay, OFFICER, true, true, A, Duration.ofHours(25)))
        .contains(Declassification.Rejection.TTL_INVALID);
    assertThat(admit(ref(TypedReference.Field.INTEGRATION_SECRET, A), OFFICER, true, true, A, hour))
        .contains(Declassification.Rejection.SECRET_NOT_DECLASSIFIABLE);
    assertThat(
            Declassification.admit(
                pay,
                new TenantId("tenant-other"),
                OFFICER,
                true,
                true,
                INITIATOR,
                DestinationClass.CUSTOMER_CHANNEL,
                A,
                hour,
                "CUSTOMER_REQUESTED",
                NOW))
        .contains(Declassification.Rejection.TENANT_MISMATCH);
    assertThat(
            Declassification.admit(
                pay,
                ACME,
                OFFICER,
                true,
                true,
                INITIATOR,
                DestinationClass.MODEL_PROVIDER,
                A,
                hour,
                "CUSTOMER_REQUESTED",
                NOW))
        .contains(Declassification.Rejection.DESTINATION_NOT_SUPPORTED);
  }

  @Test
  void aDeclassificationCoversOnlyItsReferenceTaskRecipientAndWindow() {
    TypedReference pay = ref(TypedReference.Field.ORDER_PAYMENT_INSTRUMENT, A);
    Declassification d =
        new Declassification(
            "dcl-1",
            ACME,
            TASK,
            pay.id(),
            DestinationClass.CUSTOMER_CHANNEL,
            A,
            OFFICER,
            "CUSTOMER_REQUESTED",
            NOW.minusSeconds(10),
            NOW.plusSeconds(3_600),
            false);
    assertThat(d.covers(pay, TASK, DestinationClass.CUSTOMER_CHANNEL, A, NOW)).isTrue();
    assertThat(d.covers(pay, new TaskId("task-2"), DestinationClass.CUSTOMER_CHANNEL, A, NOW))
        .isFalse();
    assertThat(d.covers(pay, TASK, DestinationClass.CUSTOMER_CHANNEL, A, NOW.plusSeconds(3_601)))
        .isFalse();
    assertThat(
            d.covers(
                ref(TypedReference.Field.ORDER_PAYMENT_INSTRUMENT, A),
                TASK,
                DestinationClass.CUSTOMER_CHANNEL,
                A,
                NOW))
        .isFalse();
    Declassification revoked =
        new Declassification(
            "dcl-1",
            ACME,
            TASK,
            pay.id(),
            DestinationClass.CUSTOMER_CHANNEL,
            A,
            OFFICER,
            "CUSTOMER_REQUESTED",
            NOW.minusSeconds(10),
            NOW.plusSeconds(3_600),
            true);
    assertThat(revoked.covers(pay, TASK, DestinationClass.CUSTOMER_CHANNEL, A, NOW)).isFalse();
  }

  @Test
  void theModelGatewayIsDisabled() {
    ModelCalls.CallSpec spec =
        new ModelCalls.CallSpec(
            new dev.fuzegate.contracts.model.DestinationId("dest-model"),
            "fixture-model",
            1_000,
            100,
            new dev.fuzegate.contracts.model.Money(10, "USD"),
            Duration.ofSeconds(10),
            java.util.List.of(dev.fuzegate.contracts.model.DataClass.UNTRUSTED_CONTENT));
    assertThat(ModelCalls.DISABLED.generate(spec, "anything"))
        .isEqualTo(new ModelCalls.Refused("UNSUPPORTED"));
    assertThatThrownBy(
            () ->
                new ModelCalls.CallSpec(
                    new dev.fuzegate.contracts.model.DestinationId("dest-model"),
                    "fixture-model",
                    1_000,
                    100,
                    new dev.fuzegate.contracts.model.Money(10, "USD"),
                    Duration.ofSeconds(10),
                    java.util.List.of()))
        .isInstanceOf(ContractViolation.class);
  }
}
