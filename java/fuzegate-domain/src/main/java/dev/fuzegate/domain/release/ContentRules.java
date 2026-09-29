package dev.fuzegate.domain.release;

import dev.fuzegate.contracts.schema.TextRules;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Inert-content rules for anything released through the customer channel (Phase 12, source plan
 * section 9: "treat model output as potentially active content"). The sink is plain text with a
 * fixed content type, and these rules refuse, rather than rewrite, what could become active or
 * redirect a message once it is displayed or forwarded:
 *
 * <ul>
 *   <li>links and URLs of any scheme, {@code www.} prefixes and host names (a link is how a message
 *       beacons or points a customer somewhere the agent chose);
 *   <li>addresses (anything shaped like an e-mail address: the recipient is never the agent's
 *       choice);
 *   <li>markup: HTML tags, character entities and Markdown link, image and reference syntax;
 *   <li>header-like lines ({@code To:}, {@code Bcc:}, {@code Subject:}, ...), carriage returns and
 *       every character {@link TextRules} forbids.
 * </ul>
 *
 * These are deterministic syntax rules, not a detector: they over-refuse (for example a sentence
 * without a space after its full stop can look like a host name), which is the safe direction.
 */
public final class ContentRules {

  private static final Pattern SCHEME =
      Pattern.compile(
          "(?i)(?:\\b[a-z][a-z0-9+.-]{0,30}://|\\b(?:https?|ftp|file|mailto|data|javascript|vbscript"
              + "|tel|sms|ws|wss|blob|ssh|git|irc|news|about|chrome|intent|market)\\s*:)");

  private static final Pattern WWW = Pattern.compile("(?i)\\bwww\\s*\\.");

  private static final Pattern HOST =
      Pattern.compile(
          "(?i)\\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*"
              + "\\.(?:[a-z]{2,24}|xn--[a-z0-9-]{1,59})\\b");

  private static final Pattern IP = Pattern.compile("\\b\\d{1,3}(?:\\.\\d{1,3}){3}\\b");

  private static final Pattern ADDRESS = Pattern.compile("[^\\s@]+@[^\\s@]+");

  private static final Pattern MARKUP =
      Pattern.compile(
          "<\\s*[A-Za-z!/?]|&(?:#[0-9]{1,7}|#[xX][0-9a-fA-F]{1,6}|[A-Za-z][A-Za-z0-9]{1,31});"
              + "|!\\[|\\]\\s*\\(|\\]\\s*\\[|(?m)^\\s*\\[[^\\]\\n]{1,200}\\]\\s*:");

  private static final Pattern HEADER =
      Pattern.compile(
          "(?im)^\\s*(?:to|cc|bcc|from|sender|reply-to|return-path|subject|content-type"
              + "|content-transfer-encoding|content-disposition|mime-version|x-[a-z0-9-]{1,40})"
              + "\\s*:");

  private ContentRules() {}

  /** The first rule the text breaks, or empty when it can be released inertly. */
  public static Optional<ReleaseRefusal> check(String text) {
    for (int i = 0; i < text.length(); ) {
      int cp = text.codePointAt(i);
      if (cp == '\r' || TextRules.forbidden(cp)) {
        return Optional.of(ReleaseRefusal.MARKUP_IN_CONTENT);
      }
      i += Character.charCount(cp);
    }
    if (HEADER.matcher(text).find()) {
      return Optional.of(ReleaseRefusal.HEADER_IN_CONTENT);
    }
    if (ADDRESS.matcher(text).find()) {
      return Optional.of(ReleaseRefusal.ADDRESS_IN_CONTENT);
    }
    if (SCHEME.matcher(text).find()
        || WWW.matcher(text).find()
        || HOST.matcher(text).find()
        || IP.matcher(text).find()) {
      return Optional.of(ReleaseRefusal.ACTIVE_CONTENT);
    }
    if (MARKUP.matcher(text).find()) {
      return Optional.of(ReleaseRefusal.MARKUP_IN_CONTENT);
    }
    return Optional.empty();
  }

  /**
   * Whether a protected-system value (untrusted content) can fill a reference slot: one line, at
   * most 256 code points, and inert under the same rules.
   */
  public static boolean safeReferenceValue(String value) {
    return !value.isEmpty()
        && value.codePointCount(0, value.length()) <= 256
        && value.indexOf('\n') < 0
        && value.indexOf('\t') < 0
        && check(value).isEmpty();
  }
}
