package dev.fuzegate.policy.capability;

import dev.fuzegate.contracts.action.Obligation;
import dev.fuzegate.contracts.model.AdapterId;
import dev.fuzegate.contracts.model.ApprovalTier;
import dev.fuzegate.contracts.model.Capability;
import dev.fuzegate.contracts.model.DataClass;
import dev.fuzegate.contracts.model.ObligationType;
import dev.fuzegate.contracts.model.Operation;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * The trusted registry mapping an adapter and operation to semantic capabilities, an effect class,
 * the data classes it touches and platform minimum obligations (source plan section 8, INV-05,
 * INV-11). It is compiled into the trusted core: tools, adapters and agents cannot declare or widen
 * a capability, and a lookup for anything unregistered returns empty, which the policy decision
 * point turns into a denial.
 *
 * <p>The pilot registry registers {@code support.read}, {@code refund.create} and {@code
 * customer.reply}. {@code model.generate} is optional and off (H-7), so it is unregistered.
 * READ_SECRET, WRITE_EXECUTABLE, MODIFY_SELF, SCHEDULE_EXECUTION and CHANGE_PRIVILEGE are denied to
 * agents in the pilot: no registration may carry them.
 */
public final class CapabilityRegistry {

  /** Capabilities no agent operation may carry in the pilot (ADR-0005, INV-11). */
  public static final Set<Capability> PILOT_DENIED =
      EnumSet.of(
          Capability.READ_SECRET,
          Capability.WRITE_EXECUTABLE,
          Capability.MODIFY_SELF,
          Capability.SCHEDULE_EXECUTION,
          Capability.CHANGE_PRIVILEGE);

  /**
   * One registered operation.
   *
   * @param adapter trusted adapter that implements it
   * @param operation operation
   * @param capabilities semantic capabilities (never empty)
   * @param effectClass effect class
   * @param dataClasses data classes the operation reads or releases
   * @param minimumObligations platform obligations no bundle or task can remove
   */
  public record Registration(
      AdapterId adapter,
      Operation operation,
      Set<Capability> capabilities,
      EffectClass effectClass,
      Set<DataClass> dataClasses,
      List<Obligation> minimumObligations) {

    public Registration {
      capabilities = Set.copyOf(capabilities);
      dataClasses = Set.copyOf(dataClasses);
      minimumObligations = List.copyOf(minimumObligations);
      if (capabilities.isEmpty()) {
        throw new IllegalArgumentException("a registration needs at least one capability");
      }
    }
  }

  /** Adapter ids of the pilot's trusted adapters. */
  public static final AdapterId SUPPORT_ADAPTER = new AdapterId("support-desk");

  public static final AdapterId PAYMENTS_ADAPTER = new AdapterId("payments");

  public static final AdapterId REPLY_ADAPTER = new AdapterId("customer-reply-sink");

  /** The pilot registry (docs/pilot-action-schemas.md). */
  public static final CapabilityRegistry PILOT =
      new CapabilityRegistry(
          List.of(
              new Registration(
                  SUPPORT_ADAPTER,
                  Operation.SUPPORT_READ,
                  EnumSet.of(Capability.READ_CUSTOMER_DATA),
                  EffectClass.READ_ONLY,
                  EnumSet.of(
                      DataClass.CUSTOMER_PII,
                      DataClass.SUPPORT_CONTENT,
                      DataClass.UNTRUSTED_CONTENT),
                  List.of()),
              new Registration(
                  PAYMENTS_ADAPTER,
                  Operation.REFUND_CREATE,
                  EnumSet.of(Capability.SPEND_MONEY),
                  EffectClass.IRREVERSIBLE_EXTERNAL_EFFECT,
                  EnumSet.of(DataClass.PAYMENT),
                  List.of(
                      new Obligation(
                          ObligationType.EXACT_ACTION_APPROVAL, ApprovalTier.PRIVILEGED))),
              new Registration(
                  REPLY_ADAPTER,
                  Operation.CUSTOMER_REPLY,
                  EnumSet.of(Capability.DATA_EGRESS),
                  EffectClass.EXTERNAL_MESSAGE,
                  EnumSet.of(DataClass.CUSTOMER_PII, DataClass.SUPPORT_CONTENT),
                  List.of(
                      new Obligation(
                          ObligationType.EXACT_ACTION_APPROVAL, ApprovalTier.USER_CONFIRMATION),
                      new Obligation(
                          ObligationType.DATA_RELEASE_REVIEW, ApprovalTier.USER_CONFIRMATION),
                      new Obligation(ObligationType.OUTPUT_BUFFERING, ApprovalTier.AUTOMATIC)))));

  private final Map<Operation, Registration> byOperation;

  public CapabilityRegistry(List<Registration> registrations) {
    Map<Operation, Registration> map = new HashMap<>();
    for (Registration registration : registrations) {
      for (Capability capability : registration.capabilities()) {
        if (PILOT_DENIED.contains(capability)) {
          throw new IllegalArgumentException(
              "capability " + capability + " is denied to agent operations in the pilot");
        }
      }
      if (registration.effectClass() == EffectClass.SELF_MODIFICATION) {
        throw new IllegalArgumentException("self-modification is not registrable in the pilot");
      }
      if (map.putIfAbsent(registration.operation(), registration) != null) {
        throw new IllegalArgumentException("operation registered twice: " + registration);
      }
    }
    this.byOperation = Map.copyOf(map);
  }

  /**
   * The registration for exactly this adapter and operation. Empty when either is unregistered or
   * when the adapter does not implement the operation.
   */
  public Optional<Registration> lookup(AdapterId adapter, Operation operation) {
    Registration registration = byOperation.get(operation);
    if (registration == null || !registration.adapter().equals(adapter)) {
      return Optional.empty();
    }
    return Optional.of(registration);
  }

  /**
   * Looks up an operation by its wire name, as an unregistered surface (shell, file, browser, MCP,
   * HTTP, scheduling, delegation) would arrive. Unknown names are never registered.
   */
  public Optional<Registration> lookup(String adapter, String operationWire) {
    for (Registration registration : byOperation.values()) {
      if (registration.operation().wire().equals(operationWire)
          && registration.adapter().value().equals(adapter)) {
        return Optional.of(registration);
      }
    }
    return Optional.empty();
  }

  /** The trusted adapter for an operation, if the operation is registered. */
  public Optional<AdapterId> adapterFor(Operation operation) {
    return Optional.ofNullable(byOperation.get(operation)).map(Registration::adapter);
  }

  public Set<Operation> registeredOperations() {
    return byOperation.isEmpty() ? Set.of() : EnumSet.copyOf(byOperation.keySet());
  }
}
