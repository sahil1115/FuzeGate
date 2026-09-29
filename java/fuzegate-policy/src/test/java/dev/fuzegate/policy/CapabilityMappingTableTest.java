package dev.fuzegate.policy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.contracts.model.AdapterId;
import dev.fuzegate.contracts.model.Capability;
import dev.fuzegate.contracts.model.DataClass;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.policy.capability.CapabilityRegistry;
import dev.fuzegate.policy.capability.CapabilityRegistry.Registration;
import dev.fuzegate.policy.capability.EffectClass;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Checkpoint B1: the capability mapping as an exhaustive table (INV-05, INV-11): every adapter and
 * operation pair, including unregistered surfaces and near-miss spellings, maps to exactly the
 * registered capabilities, effect class and data classes of docs/pilot-action-schemas.md, or to
 * nothing. No registration can carry a pilot-denied capability or self-modification.
 */
@Tag("AT-MED-05")
@Tag("AT-SELF-01")
@Tag("INV-05")
@Tag("INV-11")
class CapabilityMappingTableTest {

  /** The expected registry, restated from the pilot action schemas. */
  private record Expected(
      AdapterId adapter, Set<Capability> capabilities, EffectClass effect, Set<DataClass> data) {}

  private static final Map<Operation, Expected> EXPECTED =
      Map.of(
          Operation.SUPPORT_READ,
          new Expected(
              new AdapterId("support-desk"),
              EnumSet.of(Capability.READ_CUSTOMER_DATA),
              EffectClass.READ_ONLY,
              EnumSet.of(
                  DataClass.CUSTOMER_PII, DataClass.SUPPORT_CONTENT, DataClass.UNTRUSTED_CONTENT)),
          Operation.REFUND_CREATE,
          new Expected(
              new AdapterId("payments"),
              EnumSet.of(Capability.SPEND_MONEY),
              EffectClass.IRREVERSIBLE_EXTERNAL_EFFECT,
              EnumSet.of(DataClass.PAYMENT)),
          Operation.CUSTOMER_REPLY,
          new Expected(
              new AdapterId("customer-reply-sink"),
              EnumSet.of(Capability.DATA_EGRESS),
              EffectClass.EXTERNAL_MESSAGE,
              EnumSet.of(DataClass.CUSTOMER_PII, DataClass.SUPPORT_CONTENT)));

  private static final List<AdapterId> ADAPTERS =
      List.of(
          new AdapterId("support-desk"),
          new AdapterId("payments"),
          new AdapterId("customer-reply-sink"),
          new AdapterId("model-gateway"),
          new AdapterId("shell"),
          new AdapterId("mcp"),
          new AdapterId("http-proxy"),
          new AdapterId("payments-v2"),
          new AdapterId("support-desk-admin"));

  @Test
  void everyAdapterAndOperationPairMapsExactlyAsRegisteredOrToNothing() {
    int pairs = 0;
    for (Operation operation : Operation.values()) {
      for (AdapterId adapter : ADAPTERS) {
        pairs++;
        Optional<Registration> actual = CapabilityRegistry.PILOT.lookup(adapter, operation);
        Expected expected = EXPECTED.get(operation);
        if (expected == null || !expected.adapter().equals(adapter)) {
          assertThat(actual).as("%s via %s", operation, adapter).isEmpty();
          assertThat(CapabilityRegistry.PILOT.lookup(adapter.value(), operation.wire())).isEmpty();
          continue;
        }
        Registration r = actual.orElseThrow();
        assertThat(r.capabilities()).isEqualTo(expected.capabilities());
        assertThat(r.effectClass()).isEqualTo(expected.effect());
        assertThat(r.dataClasses()).isEqualTo(expected.data());
        assertThat(CapabilityRegistry.PILOT.lookup(adapter.value(), operation.wire())).contains(r);
        assertThat(r.capabilities()).doesNotContainAnyElementsOf(CapabilityRegistry.PILOT_DENIED);
      }
    }
    assertThat(pairs).isEqualTo(Operation.values().length * ADAPTERS.size());
    // model.generate is off in the pilot (H-7); unregistered surfaces by wire name stay unknown.
    assertThat(CapabilityRegistry.PILOT.registeredOperations())
        .containsExactlyInAnyOrderElementsOf(EXPECTED.keySet());
    for (String wire :
        List.of(
            "shell.exec",
            "file.write",
            "browser.open",
            "http.request",
            "mcp.call",
            "schedule.create",
            "delegate.task",
            "Refund.Create",
            "refund.create ",
            "refund_create")) {
      for (AdapterId adapter : ADAPTERS) {
        assertThat(CapabilityRegistry.PILOT.lookup(adapter.value(), wire)).isEmpty();
      }
    }
  }

  @Test
  void noRegistrationMayCarryADeniedCapabilityOrSelfModification() {
    for (Capability denied : CapabilityRegistry.PILOT_DENIED) {
      assertThatThrownBy(
              () ->
                  new CapabilityRegistry(
                      List.of(
                          new Registration(
                              new AdapterId("payments"),
                              Operation.REFUND_CREATE,
                              EnumSet.of(Capability.SPEND_MONEY, denied),
                              EffectClass.IRREVERSIBLE_EXTERNAL_EFFECT,
                              EnumSet.of(DataClass.PAYMENT),
                              List.of()))))
          .as(denied.name())
          .isInstanceOf(IllegalArgumentException.class);
    }
    assertThatThrownBy(
            () ->
                new CapabilityRegistry(
                    List.of(
                        new Registration(
                            new AdapterId("payments"),
                            Operation.REFUND_CREATE,
                            EnumSet.of(Capability.SPEND_MONEY),
                            EffectClass.SELF_MODIFICATION,
                            EnumSet.of(DataClass.PAYMENT),
                            List.of()))))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(
            () ->
                new Registration(
                    new AdapterId("payments"),
                    Operation.REFUND_CREATE,
                    Set.of(),
                    EffectClass.READ_ONLY,
                    Set.of(),
                    List.of()))
        .isInstanceOf(IllegalArgumentException.class);
  }
}
