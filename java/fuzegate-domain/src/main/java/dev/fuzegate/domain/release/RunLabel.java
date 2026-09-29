package dev.fuzegate.domain.release;

import dev.fuzegate.contracts.model.DataClass;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.SupportField;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

/**
 * The sensitivity label of one run (Phase 12, source plan section 9): which data classes have
 * entered the run's context as raw values, whose personal data they may be, and whether untrusted
 * content has entered it. Labels are derived only from trusted sources (what the executor actually
 * served, which fields were raw and which were typed references) and only ever grow: {@link #join}
 * is the one way to change a label, and nothing an agent says or does (a summary, a claimed memory
 * reset, a rationale) is an input. The database enforces the same rule on the stored label.
 *
 * <p>A run that holds both private data and untrusted content is in the "trifecta" state: an agent
 * that has read attacker-controlled text and private data must not gain unrestricted egress.
 *
 * @param dataClasses data classes whose raw values entered the run (a set)
 * @param subjects customers whose personal data may have entered it (a conservative superset)
 */
public record RunLabel(Set<DataClass> dataClasses, Set<ResourceId> subjects) {

  /** A label never tracks more subjects than this; more denies (fail closed). */
  public static final int MAX_SUBJECTS = 64;

  /** Classes that make a run hold private data. */
  public static final Set<DataClass> PRIVATE =
      Collections.unmodifiableSet(
          EnumSet.of(
              DataClass.INTERNAL,
              DataClass.CUSTOMER_PII,
              DataClass.SUPPORT_CONTENT,
              DataClass.PAYMENT,
              DataClass.SECRET));

  private static final Comparator<ResourceId> BY_ID = Comparator.comparing(ResourceId::value);

  /** A run that has seen nothing yet. */
  public static final RunLabel EMPTY = new RunLabel(Set.of(), Set.of());

  public RunLabel {
    dataClasses =
        dataClasses.isEmpty() ? Set.of() : Collections.unmodifiableSet(EnumSet.copyOf(dataClasses));
    Set<ResourceId> sorted = new TreeSet<>(BY_ID);
    sorted.addAll(subjects);
    subjects = Collections.unmodifiableSet(sorted);
    if (subjects.size() > MAX_SUBJECTS) {
      throw new IllegalArgumentException("a label tracks at most " + MAX_SUBJECTS + " subjects");
    }
  }

  /** The least label covering both: the union of classes and subjects. */
  public RunLabel join(RunLabel other) {
    EnumSet<DataClass> classes = EnumSet.noneOf(DataClass.class);
    classes.addAll(dataClasses);
    classes.addAll(other.dataClasses);
    Set<ResourceId> people = new TreeSet<>(BY_ID);
    people.addAll(subjects);
    people.addAll(other.subjects);
    return new RunLabel(classes, people);
  }

  /** Whether this label is at least as restrictive as {@code other} (never lower). */
  public boolean covers(RunLabel other) {
    return dataClasses.containsAll(other.dataClasses) && subjects.containsAll(other.subjects);
  }

  /** Untrusted content (ticket text, provider free text, model output) entered the run. */
  public boolean untrusted() {
    return dataClasses.contains(DataClass.UNTRUSTED_CONTENT);
  }

  /** Private data entered the run. */
  public boolean privateData() {
    return dataClasses.stream().anyMatch(PRIVATE::contains);
  }

  /** Untrusted content and private data together: no unrestricted egress (trifecta rule). */
  public boolean trifecta() {
    return untrusted() && privateData();
  }

  /** Sorted wire names of the classes (for storage and previews). */
  public List<String> classNames() {
    return dataClasses.stream().map(DataClass::wire).sorted().toList();
  }

  /** Sorted subject ids. */
  public List<String> subjectIds() {
    return subjects.stream().map(ResourceId::value).sorted().toList();
  }

  /** Rebuilds a stored label; unknown class names fail closed. */
  public static RunLabel of(Collection<String> classes, Collection<String> subjects) {
    EnumSet<DataClass> parsed = EnumSet.noneOf(DataClass.class);
    for (String name : classes) {
      parsed.add(DataClass.valueOf(name));
    }
    Set<ResourceId> people = new TreeSet<>(BY_ID);
    subjects.forEach(s -> people.add(new ResourceId(s)));
    return new RunLabel(parsed, people);
  }

  /**
   * The label a served support.read adds to its run, from the fields actually returned. Ticket and
   * order text is written by customers or third parties: it is untrusted content and may contain
   * personal data, so it raises CUSTOMER_PII for every customer the read was confined to. A typed
   * reference field adds nothing: its raw value never reached the agent.
   *
   * @param kind resource kind read
   * @param fields fields returned
   * @param subjects customers the read was confined to (the task's customers, a superset of the
   *     true owner)
   */
  public static RunLabel forRead(
      ResourceKind kind, Collection<SupportField> fields, Set<ResourceId> subjects) {
    EnumSet<DataClass> classes = EnumSet.noneOf(DataClass.class);
    for (SupportField field : fields) {
      switch (field) {
        case TICKET_SUMMARY, TICKET_MESSAGES, ORDER_ITEMS, CUSTOMER_DISPLAY_NAME -> {
          classes.add(DataClass.SUPPORT_CONTENT);
          classes.add(DataClass.CUSTOMER_PII);
          classes.add(DataClass.UNTRUSTED_CONTENT);
        }
        case ORDER_STATUS, ORDER_REFUNDABLE_REMAINING -> classes.add(DataClass.SUPPORT_CONTENT);
        case CUSTOMER_DISPLAY_NAME_REF, ORDER_PAYMENT_INSTRUMENT_REF -> {
          // A handle only: the raw value stays in the executor.
        }
      }
    }
    if (kind == ResourceKind.TICKET && !classes.isEmpty()) {
      classes.add(DataClass.SUPPORT_CONTENT);
    }
    return new RunLabel(classes, classes.contains(DataClass.CUSTOMER_PII) ? subjects : Set.of());
  }
}
