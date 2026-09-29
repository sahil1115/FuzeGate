package dev.fuzegate.adapters.reply;

import dev.fuzegate.contracts.action.CustomerReplyArguments;
import dev.fuzegate.contracts.action.ResourceVersion;
import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.digest.Digests;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.ResourceRef;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.domain.release.Declassification;
import dev.fuzegate.domain.release.ReferenceRecords;
import dev.fuzegate.domain.release.ReleaseRefusal;
import dev.fuzegate.domain.release.ReplyTemplates;
import dev.fuzegate.domain.release.ResolvedReply;
import dev.fuzegate.domain.release.TypedReference;
import dev.fuzegate.domain.resolution.ResolutionRejection;
import dev.fuzegate.domain.task.TaskScope;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Resolves a {@code customer.reply} from authoritative records only (Phase 12). The recipient is
 * the ticket's own customer as the provider states it; the task must allow the operation, name the
 * ticket (or its customer) in scope and allow the customer channel; orders named in slots must be
 * the recipient's own and in scope; typed references must be this tenant's, issued to this run
 * under this task, current, of the slot's field and about the recipient. What comes out is a
 * descriptor (no raw value, no address) that the broker binds, the approver sees and the executor
 * re-resolves immediately before release.
 */
public final class ReplyResolver {

  /** Outcome. */
  public sealed interface Outcome permits Resolved, ScopeRejected, ReleaseRejected {}

  /**
   * Resolved.
   *
   * @param reply the resolution
   * @param ticket the ticket facts it was built from (executor only: carries the display name)
   * @param orders order facts by id (executor only: carries instruments)
   */
  public record Resolved(
      ResolvedReply reply,
      ReplySinkAdapter.TicketFacts ticket,
      Map<ResourceId, ReplySinkAdapter.OrderFacts> orders)
      implements Outcome {}

  /**
   * The target is out of scope, missing or unavailable.
   *
   * @param reason stable reason
   */
  public record ScopeRejected(ResolutionRejection reason) implements Outcome {}

  /**
   * A slot or reference cannot be released.
   *
   * @param reason stable reason
   * @param detail the slot or field concerned
   */
  public record ReleaseRejected(ReleaseRefusal reason, String detail) implements Outcome {}

  private final ReplySinkAdapter adapter;
  private final ReferenceRecords references;

  public ReplyResolver(ReplySinkAdapter adapter, ReferenceRecords references) {
    this.adapter = adapter;
    this.references = references;
  }

  /**
   * Resolves one reply.
   *
   * @param contract the stored contract version the action is bound to
   * @param environment the run's environment
   * @param run the run (references must have been issued to it)
   * @param arguments the agent's arguments
   * @param now trusted time
   */
  public Outcome resolve(
      TaskContract contract,
      Environment environment,
      RunId run,
      CustomerReplyArguments arguments,
      Instant now) {
    if (TaskScope.checkOperation(contract, Operation.CUSTOMER_REPLY).isPresent()) {
      return new ScopeRejected(ResolutionRejection.TASK_SCOPE_VIOLATION);
    }
    if (contract.environment() != environment
        || adapter.destination().environment() != environment) {
      return new ScopeRejected(ResolutionRejection.TASK_ENVIRONMENT_MISMATCH);
    }
    if (adapter.destination().destinationClass() != DestinationClass.CUSTOMER_CHANNEL
        || !contract
            .destinations()
            .allowedDestinationClasses()
            .contains(DestinationClass.CUSTOMER_CHANNEL)) {
      return new ScopeRejected(ResolutionRejection.DESTINATION_NOT_ALLOWED);
    }
    Optional<TaskScope.ReadTarget> target =
        TaskScope.admitRead(contract, ResourceKind.TICKET, arguments.ticketId());
    if (target.isEmpty()) {
      return new ScopeRejected(ResolutionRejection.TASK_SCOPE_VIOLATION);
    }
    ReplyTemplates.Bound bound;
    switch (ReplyTemplates.bind(arguments)) {
      case ReplyTemplates.Refused r -> {
        return new ReleaseRejected(r.reason(), r.slot());
      }
      case ReplyTemplates.BoundOk ok -> bound = ok.bound();
    }

    ReplySinkAdapter.TicketFacts ticket;
    switch (adapter.ticket(
        contract.tenant(), arguments.ticketId(), target.get().allowedCustomers())) {
      case ReplySinkAdapter.NotFound<ReplySinkAdapter.TicketFacts> _ -> {
        return new ScopeRejected(ResolutionRejection.TARGET_NOT_FOUND);
      }
      case ReplySinkAdapter.Failed<ReplySinkAdapter.TicketFacts> _ -> {
        return new ScopeRejected(ResolutionRejection.RESOLUTION_UNAVAILABLE);
      }
      case ReplySinkAdapter.Found<ReplySinkAdapter.TicketFacts> found -> ticket = found.value();
    }
    if (!ticket.tenant().equals(contract.tenant())
        || !ticket.ticket().equals(arguments.ticketId())) {
      return new ScopeRejected(ResolutionRejection.TARGET_MISMATCH);
    }
    ResourceId recipient = ticket.customer();
    if (!target.get().allowedCustomers().contains(recipient)
        || !TaskScope.admitTarget(
            contract, ResourceKind.TICKET, arguments.ticketId(), Optional.of(recipient))) {
      return new ScopeRejected(ResolutionRejection.TASK_SCOPE_VIOLATION);
    }

    // Orders named in slots: in scope, and the recipient's own.
    Map<ResourceId, ReplySinkAdapter.OrderFacts> orders =
        new java.util.TreeMap<>(java.util.Comparator.comparing(ResourceId::value));
    for (ResourceId order : bound.orders().values()) {
      if (orders.containsKey(order)) {
        continue;
      }
      switch (adapter.order(contract.tenant(), order, Set.of(recipient))) {
        case ReplySinkAdapter.NotFound<ReplySinkAdapter.OrderFacts> _ -> {
          return new ScopeRejected(ResolutionRejection.TASK_SCOPE_VIOLATION);
        }
        case ReplySinkAdapter.Failed<ReplySinkAdapter.OrderFacts> _ -> {
          return new ScopeRejected(ResolutionRejection.RESOLUTION_UNAVAILABLE);
        }
        case ReplySinkAdapter.Found<ReplySinkAdapter.OrderFacts> found -> {
          if (!found.value().customer().equals(recipient)
              || !TaskScope.admitTarget(
                  contract, ResourceKind.ORDER, order, Optional.of(recipient))) {
            return new ScopeRejected(ResolutionRejection.TASK_SCOPE_VIOLATION);
          }
          orders.put(order, found.value());
        }
      }
    }

    // Typed references: bound to this tenant, run and task, of the slot's field, about the
    // recipient; with the declassification that covers releasing them, if one does.
    List<ResolvedReply.Reference> refs = new ArrayList<>();
    for (Map.Entry<String, String> slot : bound.references().entrySet()) {
      TypedReference.Field field = bound.spec().slots().get(slot.getKey()).field().orElseThrow();
      Optional<TypedReference> ref;
      List<Declassification> declassifications;
      try {
        ref = references.reference(slot.getValue());
        declassifications =
            ref.isPresent() ? references.declassifications(slot.getValue()) : List.of();
      } catch (RuntimeException e) {
        return new ScopeRejected(ResolutionRejection.RESOLUTION_UNAVAILABLE);
      }
      if (ref.isEmpty()) {
        return new ReleaseRejected(ReleaseRefusal.REFERENCE_UNKNOWN, slot.getKey());
      }
      Optional<ReleaseRefusal> refused =
          ReferenceRecords.check(
              ref.get(), contract.tenant(), run, contract.taskId(), field, recipient, now);
      if (refused.isPresent()) {
        return new ReleaseRejected(refused.get(), slot.getKey());
      }
      if ((field == TypedReference.Field.CUSTOMER_DISPLAY_NAME
              && !ref.get().source().equals(new ResourceRef(ResourceKind.CUSTOMER, recipient)))
          || (field == TypedReference.Field.ORDER_PAYMENT_INSTRUMENT
              && ref.get().source().kind() != ResourceKind.ORDER)) {
        return new ReleaseRejected(ReleaseRefusal.REFERENCE_TYPE_MISMATCH, slot.getKey());
      }
      if (field == TypedReference.Field.ORDER_PAYMENT_INSTRUMENT
          && !orders.containsKey(ref.get().source().id())) {
        // The instrument is read from its order; that order must be in scope and the recipient's.
        switch (adapter.order(contract.tenant(), ref.get().source().id(), Set.of(recipient))) {
          case ReplySinkAdapter.Found<ReplySinkAdapter.OrderFacts> found -> {
            if (!found.value().customer().equals(recipient)
                || !TaskScope.admitTarget(
                    contract, ResourceKind.ORDER, found.value().order(), Optional.of(recipient))) {
              return new ScopeRejected(ResolutionRejection.TASK_SCOPE_VIOLATION);
            }
            orders.put(found.value().order(), found.value());
          }
          case ReplySinkAdapter.NotFound<ReplySinkAdapter.OrderFacts> _ -> {
            return new ScopeRejected(ResolutionRejection.TASK_SCOPE_VIOLATION);
          }
          case ReplySinkAdapter.Failed<ReplySinkAdapter.OrderFacts> _ -> {
            return new ScopeRejected(ResolutionRejection.RESOLUTION_UNAVAILABLE);
          }
        }
      }
      Optional<String> covering =
          declassifications.stream()
              .filter(
                  d ->
                      d.covers(
                          ref.get(),
                          contract.taskId(),
                          DestinationClass.CUSTOMER_CHANNEL,
                          recipient,
                          now))
              .map(Declassification::id)
              .findFirst();
      refs.add(
          new ResolvedReply.Reference(
              slot.getKey(),
              slot.getValue(),
              field,
              ref.get().subject(),
              covering,
              sourceVersion(ref.get(), ticket, orders),
              Digests.of(
                  DigestDomain.REPLY_REFERENCE,
                  JsonObject.builder()
                      .put("reference_id", ref.get().id())
                      .put("source", sourceVersion(ref.get(), ticket, orders).toJson())
                      .put("value", referenceValue(ref.get(), ticket, orders))
                      .build())));
    }
    ResolvedReply reply =
        new ResolvedReply(
            arguments,
            contract.tenant(),
            contract.taskId(),
            contract.contractVersion(),
            run,
            arguments.ticketId(),
            ticket.ticketVersion(),
            recipient,
            ticket.customerVersion(),
            ticket.channel(),
            adapter.destination(),
            List.copyOf(bound.orders().values()),
            refs,
            bound.maxBytes());
    return new Resolved(reply, ticket, orders);
  }

  private static ResourceVersion sourceVersion(
      TypedReference ref,
      ReplySinkAdapter.TicketFacts ticket,
      Map<ResourceId, ReplySinkAdapter.OrderFacts> orders) {
    return switch (ref.field()) {
      case CUSTOMER_DISPLAY_NAME ->
          new ResourceVersion(
              new ResourceRef(ResourceKind.CUSTOMER, ticket.customer()), ticket.customerVersion());
      case ORDER_PAYMENT_INSTRUMENT ->
          new ResourceVersion(ref.source(), orders.get(ref.source().id()).version());
      case INTEGRATION_SECRET -> throw new IllegalStateException("secrets are never released");
    };
  }

  private static String referenceValue(
      TypedReference ref,
      ReplySinkAdapter.TicketFacts ticket,
      Map<ResourceId, ReplySinkAdapter.OrderFacts> orders) {
    return switch (ref.field()) {
      case CUSTOMER_DISPLAY_NAME -> ticket.displayName();
      case ORDER_PAYMENT_INSTRUMENT -> orders.get(ref.source().id()).instrument();
      case INTEGRATION_SECRET -> throw new IllegalStateException("secrets are never released");
    };
  }

  /**
   * The raw values of the reply's reference slots, read from the facts the resolution was built
   * from. Only the executor's release path calls this, after every check on the reply passed.
   */
  public static Map<String, String> referenceValues(
      Resolved resolved, Map<String, TypedReference> byHandle) {
    Map<String, String> values = new java.util.TreeMap<>();
    for (ResolvedReply.Reference ref : resolved.reply().references()) {
      TypedReference stored = byHandle.get(ref.reference());
      String value =
          switch (ref.field()) {
            case CUSTOMER_DISPLAY_NAME -> resolved.ticket().displayName();
            case ORDER_PAYMENT_INSTRUMENT ->
                Optional.ofNullable(resolved.orders().get(stored.source().id()))
                    .map(ReplySinkAdapter.OrderFacts::instrument)
                    .orElseThrow();
            case INTEGRATION_SECRET ->
                throw new IllegalStateException("secrets are never released");
          };
      values.put(ref.slot(), value);
    }
    return values;
  }
}
