package dev.fuzegate.domain.release;

import dev.fuzegate.contracts.Contracts;
import dev.fuzegate.contracts.action.CustomerReplyArguments;
import dev.fuzegate.contracts.action.ResolvedAction;
import dev.fuzegate.contracts.action.ResolvedDestination;
import dev.fuzegate.contracts.action.ResourceVersion;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.digest.Digests;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.DestinationId;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.ResourceRef;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.Wire;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Types;
import dev.fuzegate.domain.resolution.RegisteredDestination;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * A {@code customer.reply} resolved by the credential-owning executor from authoritative records
 * (Phase 12): the ticket, its one customer (the sole recipient), that customer's registered channel
 * and the versions an approval binds, the in-scope orders the slots name, and a descriptor of each
 * typed reference (field, data subject, covering declassification). It never carries a raw
 * reference value or a recipient address: those stay in the executor and the provider.
 *
 * @param arguments the agent's canonical arguments
 * @param tenant tenant
 * @param task bound task
 * @param contractVersion bound contract version
 * @param run the run the references must have been issued to
 * @param ticket the ticket replied to
 * @param ticketVersion the ticket's version
 * @param recipient the ticket's customer: the one recipient
 * @param recipientVersion the customer's contact-record version
 * @param channel the customer's registered channel kind (for example EMAIL)
 * @param destination the registered reply sink
 * @param orders orders named by ORDER_ID slots, each in scope and the recipient's own
 * @param references descriptors of the reference slots
 * @param maxBytes upper bound of the rendered size
 */
public record ResolvedReply(
    CustomerReplyArguments arguments,
    TenantId tenant,
    TaskId task,
    long contractVersion,
    RunId run,
    ResourceId ticket,
    String ticketVersion,
    ResourceId recipient,
    String recipientVersion,
    String channel,
    RegisteredDestination destination,
    List<ResourceId> orders,
    List<Reference> references,
    long maxBytes) {

  public static final String SCHEMA_VERSION = "fuzegate.resolved-reply.v1";

  private static final Pattern CHANNEL = Pattern.compile("[A-Z][A-Z0-9_]{1,31}");

  /**
   * One reference slot as resolved: never the value.
   *
   * @param slot slot name
   * @param reference the handle
   * @param field its field
   * @param subject its data subject
   * @param declassification the declassification covering this release, if any
   */
  public record Reference(
      String slot,
      String reference,
      TypedReference.Field field,
      ResourceId subject,
      Optional<String> declassification,
      ResourceVersion source,
      Digest valueBinding) {

    static final ObjectSpec SCHEMA =
        ObjectSpec.builder("ResolvedReplyReference", "A resolved reference slot (no value).")
            .required("slot", Types.identifier(32, "Slot."))
            .required("reference_id", Types.identifier(30, "Handle."))
            .required("field", Types.identifier("Field."))
            .required("subject", Types.identifier("Data subject."))
            .optional("declassification_id", Types.identifier("Covering declassification."))
            .required("source", ResourceVersion.SCHEMA)
            .required("value_binding", Types.digest("Immutable source/value binding."))
            .build();

    public Reference {
      Checks.present(slot, "slot");
      Checks.rule(
          reference != null && TypedReference.ID.matcher(reference).matches(),
          "reference_id",
          "format");
      Checks.present(field, "field");
      Checks.present(subject, "subject");
      Checks.present(declassification, "declassification_id");
      Checks.present(source, "source");
      Checks.present(valueBinding, "value_binding");
    }

    JsonObject toJson() {
      return JsonObject.builder()
          .put("slot", slot)
          .put("reference_id", reference)
          .put("field", field.wire())
          .put("subject", subject.value())
          .putIfPresent("declassification_id", declassification, JsonString::new)
          .put("source", source.toJson())
          .put("value_binding", valueBinding.value())
          .build();
    }

    static Reference fromFields(Fields f) {
      return new Reference(
          f.string("slot"),
          f.string("reference_id"),
          TypedReference.Field.ofWire(f.string("field"))
              .orElseThrow(() -> new IllegalArgumentException("unknown field")),
          new ResourceId(f.string("subject")),
          f.optString("declassification_id"),
          f.object("source", ResourceVersion::fromFields),
          new Digest(f.string("value_binding")));
    }

    public ReleasePolicy.ReleasedReference released() {
      return new ReleasePolicy.ReleasedReference(field, subject, declassification.isPresent());
    }
  }

  private static final ObjectSpec DESTINATION =
      ObjectSpec.builder("ResolvedReplyDestination", "Registered reply sink.")
          .required("destination_id", Types.identifier("Destination id."))
          .required("destination_class", Types.enumOf(DestinationClass.class, "Class."))
          .required("environment", Types.enumOf(Environment.class, "Environment."))
          .build();

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("ResolvedReply", "A reply resolved by the executor (internal).")
          .required("schema_version", Types.constant(SCHEMA_VERSION, "Wire version."))
          .required("arguments", CustomerReplyArguments.SCHEMA)
          .required("tenant_id", Types.identifier("Tenant."))
          .required("task_id", Types.identifier("Task."))
          .required("contract_version", Types.integer(1, Integer.MAX_VALUE, "Version."))
          .required("run_id", Types.identifier("Run."))
          .required("ticket_id", Types.identifier("Ticket."))
          .required("ticket_version", Types.opaqueVersion("Ticket version."))
          .required("recipient", Types.identifier("Recipient customer."))
          .required("recipient_version", Types.opaqueVersion("Contact-record version."))
          .required("channel", Types.reasonCode("Channel kind."))
          .required("destination", DESTINATION)
          .required("orders", Types.list(Types.identifier("Order."), 0, 8, "Named orders."))
          .required("references", Types.list(Reference.SCHEMA, 0, 8, "Reference slots."))
          .required("max_bytes", Types.integer(1, ReplyTemplates.MAX_RENDERED_BYTES, "Bound."))
          .build();

  public ResolvedReply {
    Checks.present(arguments, "arguments");
    Checks.present(tenant, "tenant_id");
    Checks.present(task, "task_id");
    Checks.range(contractVersion, 1, Integer.MAX_VALUE, "contract_version");
    Checks.present(run, "run_id");
    Checks.present(ticket, "ticket_id");
    Checks.rule(
        ticketVersion != null && Types.OPAQUE_VERSION.matcher(ticketVersion).matches(),
        "ticket_version",
        "format");
    Checks.present(recipient, "recipient");
    Checks.rule(
        recipientVersion != null && Types.OPAQUE_VERSION.matcher(recipientVersion).matches(),
        "recipient_version",
        "format");
    Checks.rule(channel != null && CHANNEL.matcher(channel).matches(), "channel", "code");
    Checks.present(destination, "destination");
    Checks.rule(
        destination.destinationClass() == DestinationClass.CUSTOMER_CHANNEL,
        "destination",
        "the reply sink is a customer channel");
    orders = orders.stream().sorted(Comparator.comparing(ResourceId::value)).distinct().toList();
    references = references.stream().sorted(Comparator.comparing(Reference::slot)).toList();
    Checks.range(maxBytes, 1, ReplyTemplates.MAX_RENDERED_BYTES, "max_bytes");
    Checks.rule(
        arguments.ticketId().equals(ticket), "ticket_id", "resolution is for another ticket");
  }

  /** Immutable resolved targets: the ticket, its customer and any named orders. */
  public List<ResourceRef> targets() {
    List<ResourceRef> out = new ArrayList<>();
    out.add(new ResourceRef(ResourceKind.TICKET, ticket));
    out.add(new ResourceRef(ResourceKind.CUSTOMER, recipient));
    orders.forEach(o -> out.add(new ResourceRef(ResourceKind.ORDER, o)));
    return out;
  }

  /** The versions an approval and the provider's precondition bind to. */
  public List<ResourceVersion> resourceVersions() {
    List<ResourceVersion> versions =
        new ArrayList<>(
            List.of(
                new ResourceVersion(new ResourceRef(ResourceKind.TICKET, ticket), ticketVersion),
                new ResourceVersion(
                    new ResourceRef(ResourceKind.CUSTOMER, recipient), recipientVersion)));
    references.forEach(r -> versions.add(r.source()));
    return versions.stream().distinct().toList();
  }

  /** Complete approval material, including the label's subjects, not merely its risk level. */
  public Digest binding(RunLabel label) {
    return Digests.of(
        DigestDomain.REPLY_BINDING,
        JsonObject.builder()
            .put("reply", toJson())
            .putArray("label_classes", label.classNames(), JsonString::new)
            .putArray("label_subjects", label.subjectIds(), JsonString::new)
            .build());
  }

  /** Every byte carrying a private class consumes the sensitive cap, including typed values. */
  public boolean sensitive(RunLabel label) {
    boolean freeText =
        ((ReplyTemplates.BoundOk) ReplyTemplates.bind(arguments)).bound().hasFreeText();
    return (freeText && label.privateData())
        || references.stream().anyMatch(r -> RunLabel.PRIVATE.contains(r.field().dataClass()));
  }

  public ResolvedDestination resolvedDestination() {
    return destination.resolved();
  }

  public List<ReleasePolicy.ReleasedReference> released() {
    return references.stream().map(Reference::released).toList();
  }

  /** Whether this is the resolution of {@code action} (arguments, tenant, task, targets, sink). */
  public boolean matches(ResolvedAction action) {
    return action.arguments().equals(arguments)
        && action.identity().tenant().equals(tenant)
        && action.identity().run().equals(run)
        && action.task().taskId().equals(task)
        && action.task().contractVersion() == contractVersion
        && Set.copyOf(action.targets()).equals(Set.copyOf(targets()))
        && action.destination().equals(Optional.of(resolvedDestination()));
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("schema_version", SCHEMA_VERSION)
        .put("arguments", arguments.toJson())
        .put("tenant_id", tenant.value())
        .put("task_id", task.value())
        .put("contract_version", contractVersion)
        .put("run_id", run.value())
        .put("ticket_id", ticket.value())
        .put("ticket_version", ticketVersion)
        .put("recipient", recipient.value())
        .put("recipient_version", recipientVersion)
        .put("channel", channel)
        .put(
            "destination",
            JsonObject.builder()
                .put("destination_id", destination.id().value())
                .put("destination_class", destination.destinationClass().wire())
                .put("environment", destination.environment().wire())
                .build())
        .putArray("orders", orders.stream().map(ResourceId::value).toList(), JsonString::new)
        .put("references", Wire.objects(references, Reference::toJson))
        .put("max_bytes", maxBytes)
        .build();
  }

  public byte[] bytes() {
    return CanonicalJson.bytes(toJson());
  }

  public static ResolvedReply parse(byte[] document) {
    return Contracts.parseTrusted(document, SCHEMA, ResolvedReply::fromFields);
  }

  public static ResolvedReply fromFields(Fields f) {
    RegisteredDestination destination =
        f.object(
            "destination",
            d ->
                new RegisteredDestination(
                    new DestinationId(d.string("destination_id")),
                    d.enumValue("destination_class", DestinationClass.class),
                    d.enumValue("environment", Environment.class)));
    return new ResolvedReply(
        f.object("arguments", CustomerReplyArguments::fromFields),
        new TenantId(f.string("tenant_id")),
        new TaskId(f.string("task_id")),
        f.integer("contract_version"),
        new RunId(f.string("run_id")),
        new ResourceId(f.string("ticket_id")),
        f.string("ticket_version"),
        new ResourceId(f.string("recipient")),
        f.string("recipient_version"),
        f.string("channel"),
        destination,
        f.strings("orders").stream().map(ResourceId::new).toList(),
        f.objects("references", Reference::fromFields),
        f.integer("max_bytes"));
  }
}
