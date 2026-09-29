package dev.fuzegate.domain.release;

import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.DataClass;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.task.DestinationRules;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * The data-release decision (Phase 12, source plan section 9), deterministic and independent of any
 * detector. Company rules say which data classes may reach which destination classes; the task's
 * destination rules can only narrow them (TINV-02); and three structural rules apply on top:
 *
 * <ul>
 *   <li><b>Own subject.</b> Personal data may reach a customer channel only when the recipient is
 *       its data subject. Agent-authored text carries the run's whole label (the agent may have
 *       copied anything it has seen), so a run that has seen another customer's data cannot send
 *       free text to this customer.
 *   <li><b>Trifecta.</b> A run holding private data and untrusted content never reaches an
 *       unrestricted destination; its free text reaches the narrow customer sink only through
 *       privileged review (the decision is escalated), with the other rules and the canary, egress
 *       and detector checks still applying.
 *   <li><b>Declassification.</b> Payment data reaches a customer only as a typed reference that a
 *       recorded declassification covers. Secrets never leave. Free text cannot be declassified.
 * </ul>
 */
public final class ReleasePolicy {

  /** How freely a destination class lets content out. */
  public enum Egress {
    /** One authoritative recipient who is the data subject, fixed templates (the reply sink). */
    NARROW_SUBJECT_CHANNEL,
    /** A system of record receiving structured fields only. */
    SYSTEM_OF_RECORD,
    /** An external processor receiving free-form content (e.g. a model provider). */
    UNRESTRICTED
  }

  /** Company baseline: data class to the destination classes it may reach (pilot, synthetic). */
  public static final Map<DataClass, Set<DestinationClass>> COMPANY;

  static {
    Map<DataClass, Set<DestinationClass>> m = new EnumMap<>(DataClass.class);
    m.put(DataClass.PUBLIC, EnumSet.allOf(DestinationClass.class));
    m.put(
        DataClass.UNTRUSTED_CONTENT,
        EnumSet.of(DestinationClass.CUSTOMER_CHANNEL, DestinationClass.SUPPORT_SYSTEM));
    m.put(
        DataClass.SUPPORT_CONTENT,
        EnumSet.of(DestinationClass.CUSTOMER_CHANNEL, DestinationClass.SUPPORT_SYSTEM));
    m.put(
        DataClass.CUSTOMER_PII,
        EnumSet.of(
            DestinationClass.CUSTOMER_CHANNEL,
            DestinationClass.SUPPORT_SYSTEM,
            DestinationClass.PAYMENT_PROVIDER));
    m.put(DataClass.PAYMENT, EnumSet.of(DestinationClass.PAYMENT_PROVIDER));
    m.put(DataClass.INTERNAL, EnumSet.of(DestinationClass.SUPPORT_SYSTEM));
    m.put(DataClass.SECRET, EnumSet.noneOf(DestinationClass.class));
    COMPANY = Collections.unmodifiableMap(m);
  }

  /** Classes that concern a data subject (released only to that subject). */
  static final Set<DataClass> PERSONAL =
      EnumSet.of(DataClass.CUSTOMER_PII, DataClass.SUPPORT_CONTENT);

  private ReleasePolicy() {}

  public static Egress egress(DestinationClass destination) {
    return switch (destination) {
      case CUSTOMER_CHANNEL -> Egress.NARROW_SUBJECT_CHANNEL;
      case PAYMENT_PROVIDER, SUPPORT_SYSTEM -> Egress.SYSTEM_OF_RECORD;
      case MODEL_PROVIDER -> Egress.UNRESTRICTED;
    };
  }

  /**
   * A typed reference as released: its field, its data subject and whether a recorded
   * declassification covers this release.
   *
   * @param field the field
   * @param subject its data subject
   * @param declassified whether a current declassification covers it
   */
  public record ReleasedReference(
      TypedReference.Field field, ResourceId subject, boolean declassified) {}

  /**
   * One proposed release, all from trusted sources.
   *
   * @param destination destination class of the registered sink
   * @param recipient the one recipient (derived from the authoritative record)
   * @param recipients how many recipients the release reaches
   * @param label the run's current label
   * @param freeText whether agent-authored text is released
   * @param references typed references released
   * @param bytes rendered size (or its upper bound before rendering)
   * @param taskRules the task's destination rules
   * @param followsRefund whether the reply follows a refund in the same task (pilot schema: then
   *     privileged)
   */
  public record Request(
      DestinationClass destination,
      ResourceId recipient,
      int recipients,
      RunLabel label,
      boolean freeText,
      List<ReleasedReference> references,
      long bytes,
      DestinationRules taskRules,
      boolean followsRefund) {
    public Request {
      Checks.present(destination, "destination");
      Checks.present(recipient, "recipient");
      Checks.present(label, "label");
      references = List.copyOf(references);
      Checks.present(taskRules, "task_rules");
    }
  }

  /** The decision. */
  public sealed interface Verdict permits Allowed, Denied {}

  /**
   * The release may proceed (subject to approval, canary, egress and detector checks).
   *
   * @param released data classes the release carries
   * @param escalations why the approval must be privileged (empty when it need not be)
   */
  public record Allowed(Set<DataClass> released, List<String> escalations) implements Verdict {
    public Allowed {
      released =
          released.isEmpty() ? Set.of() : Collections.unmodifiableSet(EnumSet.copyOf(released));
      escalations = List.copyOf(escalations);
    }

    public boolean escalated() {
      return !escalations.isEmpty();
    }
  }

  /**
   * The release is refused.
   *
   * @param reason reason
   * @param detail stable detail (a class, field or window name)
   */
  public record Denied(ReleaseRefusal reason, String detail) implements Verdict {}

  public static Verdict evaluate(Request r) {
    if (r.recipients() != 1) {
      return new Denied(ReleaseRefusal.RECIPIENT_CAP, String.valueOf(r.recipients()));
    }
    if (r.bytes() > ReplyTemplates.MAX_RENDERED_BYTES) {
      return new Denied(ReleaseRefusal.RENDERED_BYTES_CAP, String.valueOf(r.bytes()));
    }
    if (!r.taskRules().allowedDestinationClasses().contains(r.destination())) {
      return new Denied(ReleaseRefusal.DESTINATION_NOT_ALLOWED, r.destination().wire());
    }
    if (r.label().trifecta() && egress(r.destination()) == Egress.UNRESTRICTED) {
      return new Denied(ReleaseRefusal.TRIFECTA_EGRESS_DENIED, r.destination().wire());
    }

    EnumSet<DataClass> released = EnumSet.of(DataClass.PUBLIC);
    List<String> escalations = new ArrayList<>();

    // Agent-authored text carries everything the run has seen.
    if (r.freeText()) {
      RunLabel label = r.label();
      if (label.dataClasses().contains(DataClass.SECRET)) {
        return new Denied(ReleaseRefusal.SECRET_NEVER_RELEASED, "FREE_TEXT");
      }
      if (label.dataClasses().contains(DataClass.PAYMENT)) {
        return new Denied(ReleaseRefusal.DECLASSIFICATION_REQUIRED, "FREE_TEXT_PAYMENT");
      }
      boolean personal = label.dataClasses().stream().anyMatch(PERSONAL::contains);
      if (personal && !Set.of(r.recipient()).containsAll(label.subjects())) {
        return new Denied(ReleaseRefusal.SUBJECT_MISMATCH, "FREE_TEXT");
      }
      released.addAll(label.dataClasses());
      if (label.trifecta()) {
        escalations.add("TRIFECTA_FREE_TEXT");
      }
    }

    // Typed references: resolved values of one field and one subject each.
    for (ReleasedReference ref : r.references()) {
      if (ref.field().kind() == TypedReference.Kind.SECRET) {
        return new Denied(ReleaseRefusal.SECRET_NEVER_RELEASED, ref.field().wire());
      }
      if (!ref.subject().equals(r.recipient())) {
        return new Denied(ReleaseRefusal.SUBJECT_MISMATCH, ref.field().wire());
      }
      DataClass c = ref.field().dataClass();
      boolean companyAllows = COMPANY.getOrDefault(c, Set.of()).contains(r.destination());
      if (!companyAllows) {
        if (!ref.declassified()) {
          return new Denied(ReleaseRefusal.DECLASSIFICATION_REQUIRED, ref.field().wire());
        }
        escalations.add("DECLASSIFIED_" + c.wire());
      }
      released.add(c);
    }

    // Company rules and the task's narrower data-class rules for every released class.
    for (DataClass c : released) {
      if (c == DataClass.PUBLIC) {
        continue;
      }
      boolean declassifiedOnly =
          r.references().stream()
              .anyMatch(ref -> ref.field().dataClass() == c && ref.declassified());
      boolean company =
          COMPANY.getOrDefault(c, Set.of()).contains(r.destination()) || declassifiedOnly;
      if (!company) {
        return new Denied(ReleaseRefusal.DATA_CLASS_NOT_RELEASABLE, c.wire());
      }
      if (c == DataClass.UNTRUSTED_CONTENT) {
        continue; // provenance, not privacy: rendered inertly, governed by the rules above
      }
      Optional<DestinationRules.DataClassRule> rule =
          r.taskRules().dataClassRules().stream().filter(x -> x.dataClass() == c).findFirst();
      if (rule.isEmpty() || !rule.get().allowedDestinationClasses().contains(r.destination())) {
        return new Denied(ReleaseRefusal.DATA_CLASS_NOT_RELEASABLE, "TASK_" + c.wire());
      }
    }
    if (r.followsRefund()) {
      escalations.add("FOLLOWS_REFUND");
    }
    return new Allowed(released, escalations);
  }
}
