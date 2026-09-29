package dev.fuzegate.domain.release;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.digest.Digests;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.ActionId;
import dev.fuzegate.contracts.model.DestinationId;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Map;
import java.util.Optional;

/**
 * Renders a bound reply into the complete message, in memory, before anything is sent (Phase 12:
 * "buffer high-risk output until policy and DLP checks complete"). The result is plain UTF-8 text
 * for a fixed text/plain sink; there is no streaming and no partial send. Every piece is checked:
 * the agent's free text was checked when it was bound; each resolved reference value (untrusted
 * protected-system content) must be one inert line; and the whole message is checked again and
 * capped at {@link ReplyTemplates#MAX_RENDERED_BYTES}.
 */
public final class ReplyRenderer {

  private ReplyRenderer() {}

  /**
   * A buffered message.
   *
   * @param text the message
   */
  public record Rendered(String text) {
    public byte[] bytes() {
      return text.getBytes(StandardCharsets.UTF_8);
    }

    public int size() {
      return bytes().length;
    }

    /** The release-content digest binding the message to its action and destination. */
    public Digest digest(ActionId action, DestinationId destination) {
      return Digests.of(
          DigestDomain.RELEASE_CONTENT,
          JsonObject.builder()
              .put("action_id", action.value())
              .put("destination_id", destination.value())
              .put("content", text)
              .build());
    }

    @Override
    public boolean equals(Object o) {
      return o instanceof Rendered r && Arrays.equals(bytes(), r.bytes());
    }

    @Override
    public int hashCode() {
      return Arrays.hashCode(bytes());
    }

    /** Never prints the content (it may carry personal data). */
    @Override
    public String toString() {
      return "Rendered[" + size() + " bytes]";
    }
  }

  /** Rendering outcome. */
  public sealed interface Result permits Ok, Refused {}

  /**
   * Rendered.
   *
   * @param rendered the buffered message
   */
  public record Ok(Rendered rendered) implements Result {}

  /**
   * Refused; nothing was sent.
   *
   * @param reason reason
   * @param slot the slot concerned, or {@code MESSAGE}
   */
  public record Refused(ReleaseRefusal reason, String slot) implements Result {}

  /**
   * Renders the message.
   *
   * @param bound the bound slots
   * @param referenceValues resolved values of the reference slots (executor only)
   */
  public static Result render(ReplyTemplates.Bound bound, Map<String, String> referenceValues) {
    if (!referenceValues.keySet().equals(bound.references().keySet())) {
      return new Refused(ReleaseRefusal.REFERENCE_UNKNOWN, "MESSAGE");
    }
    for (Map.Entry<String, String> e : referenceValues.entrySet()) {
      if (!ContentRules.safeReferenceValue(e.getValue())) {
        return new Refused(ReleaseRefusal.REFERENCE_VALUE_UNSAFE, e.getKey());
      }
    }
    StringBuilder b = new StringBuilder();
    for (ReplyTemplates.Part part : bound.spec().body()) {
      switch (part) {
        case ReplyTemplates.Text t -> b.append(t.text());
        case ReplyTemplates.Value v -> value(bound, referenceValues, v.slot()).ifPresent(b::append);
        case ReplyTemplates.IfPresent p ->
            value(bound, referenceValues, p.slot())
                .ifPresent(value -> b.append(p.before()).append(value).append(p.after()));
      }
    }
    Rendered rendered = new Rendered(b.toString());
    if (rendered.size() > ReplyTemplates.MAX_RENDERED_BYTES) {
      return new Refused(ReleaseRefusal.RENDERED_BYTES_CAP, "MESSAGE");
    }
    Optional<ReleaseRefusal> unsafe = ContentRules.check(rendered.text());
    if (unsafe.isPresent()) {
      return new Refused(unsafe.get(), "MESSAGE");
    }
    return new Ok(rendered);
  }

  private static Optional<String> value(
      ReplyTemplates.Bound bound, Map<String, String> references, String slot) {
    if (bound.freeText().containsKey(slot)) {
      return Optional.of(bound.freeText().get(slot));
    }
    if (bound.orders().containsKey(slot)) {
      return Optional.of(bound.orders().get(slot).value());
    }
    return Optional.ofNullable(references.get(slot));
  }
}
