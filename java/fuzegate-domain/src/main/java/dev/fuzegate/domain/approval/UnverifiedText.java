package dev.fuzegate.domain.approval;

import dev.fuzegate.contracts.schema.TextRules;
import java.text.Normalizer;
import java.util.Optional;

/**
 * Agent-supplied rationale, kept apart from the trusted preview and always shown under {@link
 * #LABEL}. It is sanitized for display (forbidden control, bidi and invisible code points and
 * unpaired surrogates become U+FFFD; NFC; bounded length), never parsed, and never an input to the
 * preview, its digest or the approval requirement: harmless-sounding wording cannot lower what an
 * approver must see or do.
 *
 * @param text sanitized text
 * @param truncated whether the original was longer than {@link #MAX_CODE_POINTS}
 */
public record UnverifiedText(String text, boolean truncated) {

  public static final String LABEL =
      "UNVERIFIED: supplied by the agent; FuzeGate has not checked it and it grants nothing";

  public static final int MAX_CODE_POINTS = 1_000;

  private static final int REPLACEMENT = 0xFFFD;

  /** Sanitizes raw agent text; empty stays empty. */
  public static Optional<UnverifiedText> of(Optional<String> raw) {
    if (raw.isEmpty() || raw.get().isEmpty()) {
      return Optional.empty();
    }
    String normalized = Normalizer.normalize(raw.get(), Normalizer.Form.NFC);
    StringBuilder out = new StringBuilder();
    int count = 0;
    boolean truncated = false;
    for (int i = 0; i < normalized.length(); ) {
      int cp = normalized.codePointAt(i);
      i += Character.charCount(cp);
      if (count == MAX_CODE_POINTS) {
        truncated = true;
        break;
      }
      // An unpaired surrogate is not text (it has no UTF-8 encoding): replaced like the rest
      // (C1-D3).
      out.appendCodePoint(
          TextRules.forbidden(cp)
                  || Character.getType(cp) == Character.UNASSIGNED
                  || Character.getType(cp) == Character.SURROGATE
              ? REPLACEMENT
              : cp);
      count++;
    }
    return Optional.of(new UnverifiedText(out.toString(), truncated));
  }
}
