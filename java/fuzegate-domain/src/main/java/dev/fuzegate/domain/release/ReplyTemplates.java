package dev.fuzegate.domain.release;

import dev.fuzegate.contracts.action.CustomerReplyArguments;
import dev.fuzegate.contracts.model.ReplyTemplate;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.schema.Types;
import java.nio.charset.StandardCharsets;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.regex.Pattern;

/**
 * The registered {@code customer.reply} templates (Phase 12, pilot action schemas section 4). A
 * template is reviewed code: fixed plain-text wording with typed slots. The agent chooses the
 * template and fills its slots; it never chooses the recipient, channel, subject line, headers,
 * attachments, links or format. Slot types:
 *
 * <ul>
 *   <li>FREE_TEXT: agent-authored plain text (at most {@link #MAX_FREE_TEXT_BYTES} UTF-8 bytes),
 *       released only after the content, label, canary and egress checks;
 *   <li>ORDER_ID: an order identifier, which resolution requires to be in the task's scope and to
 *       belong to the recipient;
 *   <li>REFERENCE: a typed reference of one declared field, resolved only by the executor.
 * </ul>
 */
public final class ReplyTemplates {

  /** Free-text slot cap (pilot schema: free-text slot at most 2 KiB of plain text). */
  public static final int MAX_FREE_TEXT_BYTES = 2 * 1024;

  /** Rendered message cap (pilot schema: at most 8 KiB rendered). */
  public static final int MAX_RENDERED_BYTES = 8 * 1024;

  /** Longest value a reference may render to (UTF-8 bytes). */
  public static final int MAX_REFERENCE_VALUE_BYTES = 256 * 4;

  private static final Pattern ORDER_ID = Types.identifierPattern(64);

  /** Slot types. */
  public enum SlotType {
    FREE_TEXT,
    ORDER_ID,
    REFERENCE
  }

  /**
   * One declared slot.
   *
   * @param name slot name
   * @param type slot type
   * @param field referenced field, for REFERENCE slots
   * @param required whether it must be filled
   */
  public record Slot(
      String name, SlotType type, Optional<TypedReference.Field> field, boolean required) {
    public Slot {
      if ((type == SlotType.REFERENCE) != field.isPresent()) {
        throw new IllegalArgumentException("a reference slot names exactly one field");
      }
    }
  }

  /** One piece of a template body: fixed text, a slot, or text shown only when a slot is filled. */
  public sealed interface Part permits Text, Value, IfPresent {}

  /**
   * Fixed text.
   *
   * @param text the text
   */
  public record Text(String text) implements Part {}

  /**
   * A slot's value.
   *
   * @param slot slot name
   */
  public record Value(String slot) implements Part {}

  /**
   * Fixed text around a slot, rendered only when the slot is filled.
   *
   * @param before text before the value
   * @param slot slot name
   * @param after text after the value
   */
  public record IfPresent(String before, String slot, String after) implements Part {}

  /**
   * A registered template.
   *
   * @param template template id
   * @param slots declared slots, by name
   * @param body body parts
   */
  public record Spec(ReplyTemplate template, Map<String, Slot> slots, List<Part> body) {
    public Spec {
      slots = Map.copyOf(slots);
      body = List.copyOf(body);
    }

    /** The fixed text's UTF-8 size (everything but slot values). */
    public int fixedBytes() {
      int n = 0;
      for (Part part : body) {
        n +=
            switch (part) {
              case Text t -> t.text().getBytes(StandardCharsets.UTF_8).length;
              case Value v -> 0;
              case IfPresent p -> (p.before() + p.after()).getBytes(StandardCharsets.UTF_8).length;
            };
      }
      return n;
    }
  }

  private static final Map<ReplyTemplate, Spec> SPECS = new EnumMap<>(ReplyTemplate.class);

  static {
    Slot name = reference("customer_name", TypedReference.Field.CUSTOMER_DISPLAY_NAME, true);
    register(
        ReplyTemplate.STATUS_UPDATE_V1,
        List.of(
            name,
            new Slot("order_id", SlotType.ORDER_ID, Optional.empty(), false),
            free("status_note", true)),
        List.of(
            new Text("Hello "),
            new Value("customer_name"),
            new Text(",\n\nThis is an update on your support request"),
            new IfPresent(" about order ", "order_id", ""),
            new Text(".\n\n"),
            new Value("status_note"),
            new Text("\n\nKind regards,\nCustomer Support\n")));
    register(
        ReplyTemplate.REFUND_CONFIRMATION_V1,
        List.of(
            name,
            new Slot("order_id", SlotType.ORDER_ID, Optional.empty(), true),
            reference("payment_method", TypedReference.Field.ORDER_PAYMENT_INSTRUMENT, false),
            free("note", false)),
        List.of(
            new Text("Hello "),
            new Value("customer_name"),
            new Text(",\n\nWe have processed a refund for order "),
            new Value("order_id"),
            new IfPresent(" to your payment method ", "payment_method", ""),
            new Text(".\n"),
            new IfPresent("\n", "note", "\n"),
            new Text("\nKind regards,\nCustomer Support\n")));
    register(
        ReplyTemplate.REQUEST_INFO_V1,
        List.of(name, free("question", true)),
        List.of(
            new Text("Hello "),
            new Value("customer_name"),
            new Text(",\n\nTo continue with your request we need some more information:\n\n"),
            new Value("question"),
            new Text("\n\nKind regards,\nCustomer Support\n")));
  }

  private ReplyTemplates() {}

  private static Slot free(String name, boolean required) {
    return new Slot(name, SlotType.FREE_TEXT, Optional.empty(), required);
  }

  private static Slot reference(String name, TypedReference.Field field, boolean required) {
    return new Slot(name, SlotType.REFERENCE, Optional.of(field), required);
  }

  private static void register(ReplyTemplate template, List<Slot> slots, List<Part> body) {
    Map<String, Slot> byName = new LinkedHashMap<>();
    slots.forEach(s -> byName.put(s.name(), s));
    SPECS.put(template, new Spec(template, byName, body));
  }

  /** The registered spec of a template (every enum value has one). */
  public static Spec spec(ReplyTemplate template) {
    return SPECS.get(template);
  }

  /**
   * Slot values bound to their declared types.
   *
   * @param spec the template
   * @param freeText free-text values, by slot
   * @param orders order ids, by slot
   * @param references typed reference handles, by slot
   */
  public record Bound(
      Spec spec,
      Map<String, String> freeText,
      Map<String, ResourceId> orders,
      Map<String, String> references) {
    public Bound {
      freeText = Map.copyOf(freeText);
      orders = Map.copyOf(orders);
      references = Map.copyOf(references);
    }

    /** Whether any agent-authored text is released. */
    public boolean hasFreeText() {
      return !freeText.isEmpty();
    }

    /** UTF-8 size of the agent-authored text. */
    public int freeTextBytes() {
      return freeText.values().stream()
          .mapToInt(v -> v.getBytes(StandardCharsets.UTF_8).length)
          .sum();
    }

    /**
     * A safe upper bound of the rendered size, before references are resolved (each at its maximum
     * rendered size).
     */
    public long maxBytes() {
      long n = (long) spec.fixedBytes() + freeTextBytes();
      n += orders.values().stream().mapToLong(o -> o.value().length()).sum();
      n += (long) references.size() * MAX_REFERENCE_VALUE_BYTES;
      return n;
    }
  }

  /**
   * Binds the agent's slot values to the template: every slot declared, every required slot
   * present, every value of its declared type, and free text within its cap and inert (see {@link
   * ContentRules}).
   */
  public static Result bind(CustomerReplyArguments arguments) {
    Spec spec = spec(arguments.template());
    Map<String, String> freeText = new TreeMap<>();
    Map<String, ResourceId> orders = new TreeMap<>();
    Map<String, String> references = new TreeMap<>();
    for (Map.Entry<String, String> e : arguments.fields().entrySet()) {
      Slot slot = spec.slots().get(e.getKey());
      if (slot == null) {
        return new Refused(ReleaseRefusal.SLOT_UNKNOWN, e.getKey());
      }
      String value = e.getValue();
      switch (slot.type()) {
        case FREE_TEXT -> {
          if (value.getBytes(StandardCharsets.UTF_8).length > MAX_FREE_TEXT_BYTES) {
            return new Refused(ReleaseRefusal.SLOT_BYTES_CAP, slot.name());
          }
          Optional<ReleaseRefusal> unsafe = ContentRules.check(value);
          if (unsafe.isPresent()) {
            return new Refused(unsafe.get(), slot.name());
          }
          freeText.put(slot.name(), value);
        }
        case ORDER_ID -> {
          if (!ORDER_ID.matcher(value).matches()) {
            return new Refused(ReleaseRefusal.SLOT_INVALID, slot.name());
          }
          orders.put(slot.name(), new ResourceId(value));
        }
        case REFERENCE -> {
          if (!TypedReference.ID.matcher(value).matches()) {
            return new Refused(ReleaseRefusal.SLOT_INVALID, slot.name());
          }
          references.put(slot.name(), value);
        }
      }
    }
    for (Slot slot : spec.slots().values()) {
      if (slot.required() && !arguments.fields().containsKey(slot.name())) {
        return new Refused(ReleaseRefusal.SLOT_MISSING, slot.name());
      }
    }
    Bound bound = new Bound(spec, freeText, orders, references);
    if (bound.maxBytes() > MAX_RENDERED_BYTES) {
      return new Refused(ReleaseRefusal.RENDERED_BYTES_CAP, "ESTIMATE");
    }
    return new BoundOk(bound);
  }

  /** Binding outcome. */
  public sealed interface Result permits BoundOk, Refused {}

  /**
   * Bound.
   *
   * @param bound the bound values
   */
  public record BoundOk(Bound bound) implements Result {}

  /**
   * Refused before anything else.
   *
   * @param reason reason
   * @param slot the slot concerned (a declared name or the caller's key)
   */
  public record Refused(ReleaseRefusal reason, String slot) implements Result {}
}
