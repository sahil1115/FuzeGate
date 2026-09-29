package dev.fuzegate.domain.release;

import dev.fuzegate.contracts.model.TenantId;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Tenant canary detection (Phase 12, source plan section 9). A canary is a synthetic, tenant-unique
 * marker planted in protected data (a ticket message, a customer record, a document); it has no
 * legitimate reason to leave, so its appearance in outgoing content is a high-confidence tripwire
 * that triggers containment.
 *
 * <p>Detection is a heuristic with a bounded cost, not a proof (the source plan: "decoding and
 * normalization as a heuristic, not a security proof"). It checks:
 *
 * <ul>
 *   <li>a skeleton of the text: Unicode compatibility normalization (NFKC), lower case, a small
 *       table of look-alike letters folded to ASCII, and everything but letters and digits removed
 *       (so separators, zero-width characters, punctuation and line breaks do not hide a marker);
 *   <li>the same skeleton reversed;
 *   <li>decoded variants, at most {@link #MAX_DEPTH} levels deep and {@link #MAX_VARIANTS} in all:
 *       base64 and base64url tokens, hexadecimal tokens, percent-encoding and HTML character
 *       references;
 *   <li>fragments: the marker's random part is split into {@link #FRAGMENTS} fragments of {@link
 *       #FRAGMENT_LENGTH} characters. Two distinct fragments in one text is a detection; single
 *       fragments are reported so the caller can count them across requests and time windows.
 * </ul>
 *
 * <p>Covert channels it cannot see: meaning-preserving paraphrase, character-by-character leaks
 * below the fragment length, timing, formatting, choice among allowed values, images and anything
 * outside the content it is given. The primary control is to break the capability combination (the
 * trifecta rule) and to cap cumulative egress; canaries do not replace credential removal or egress
 * policy.
 */
public final class CanaryDetector {

  /** Characters of the random part. */
  public static final int SECRET_LENGTH = 24;

  public static final int FRAGMENT_LENGTH = 8;
  public static final int FRAGMENTS = SECRET_LENGTH / FRAGMENT_LENGTH;

  /** Distinct fragments that count as a detection, in one text or cumulatively. */
  public static final int FRAGMENT_THRESHOLD = 2;

  public static final int MAX_DEPTH = 2;
  public static final int MAX_VARIANTS = 48;
  public static final int MAX_INPUT_CHARS = 64 * 1024;

  private static final String PREFIX = "fgc";
  private static final Pattern MARKER = Pattern.compile("fgc-[a-z2-7]{" + SECRET_LENGTH + "}");
  private static final char[] BASE32 = "abcdefghijklmnopqrstuvwxyz234567".toCharArray();

  private static final Pattern BASE64 = Pattern.compile("[A-Za-z0-9+/_-]{16,}={0,2}");
  private static final Pattern HEX = Pattern.compile("(?i)(?:0x)?([0-9a-f]{16,})");
  private static final Pattern PERCENT = Pattern.compile("%[0-9A-Fa-f]{2}");
  private static final Pattern ENTITY =
      Pattern.compile("&#(?:[xX]([0-9a-fA-F]{1,6})|([0-9]{1,7}));");

  /** Look-alike letters folded to ASCII before matching (a bounded, documented table). */
  private static final Map<Character, Character> CONFUSABLES =
      Map.ofEntries(
          Map.entry('а', 'a'), // Cyrillic
          Map.entry('в', 'b'),
          Map.entry('е', 'e'),
          Map.entry('к', 'k'),
          Map.entry('м', 'm'),
          Map.entry('н', 'h'),
          Map.entry('о', 'o'),
          Map.entry('р', 'p'),
          Map.entry('с', 'c'),
          Map.entry('т', 't'),
          Map.entry('у', 'y'),
          Map.entry('х', 'x'),
          Map.entry('і', 'i'),
          Map.entry('ј', 'j'),
          Map.entry('ѕ', 's'),
          Map.entry('ԁ', 'd'),
          Map.entry('ԛ', 'q'),
          Map.entry('ԝ', 'w'),
          Map.entry('α', 'a'), // Greek
          Map.entry('β', 'b'),
          Map.entry('ε', 'e'),
          Map.entry('ι', 'i'),
          Map.entry('κ', 'k'),
          Map.entry('ν', 'v'),
          Map.entry('ο', 'o'),
          Map.entry('ρ', 'p'),
          Map.entry('τ', 't'),
          Map.entry('υ', 'u'),
          Map.entry('χ', 'x'),
          Map.entry('ɡ', 'g'),
          Map.entry('ı', 'i'));

  /**
   * One registered canary.
   *
   * @param id canary id
   * @param tenant tenant it belongs to
   * @param marker the marker ({@code fgc-} and 24 base32 characters)
   */
  public record Canary(String id, TenantId tenant, String marker) {
    public Canary {
      if (id == null || tenant == null || marker == null || !MARKER.matcher(marker).matches()) {
        throw new IllegalArgumentException("invalid canary");
      }
    }

    /** The random part (the skeleton the detector looks for). */
    String secret() {
      return marker.substring(PREFIX.length() + 1);
    }

    /** Fragment {@code i} of the random part. */
    String fragment(int i) {
      return secret().substring(i * FRAGMENT_LENGTH, (i + 1) * FRAGMENT_LENGTH);
    }
  }

  /** How a canary was found. */
  public enum Match {
    /** The whole marker (after normalization or decoding). */
    FULL,
    /** At least {@link #FRAGMENT_THRESHOLD} distinct fragments in one text. */
    FRAGMENTS,
    /** Fewer fragments: not a detection by itself, but counted across requests. */
    PARTIAL
  }

  /**
   * One finding.
   *
   * @param canaryId canary
   * @param match how it was found
   * @param fragments the distinct fragment indexes seen
   * @param variant which variant showed it (RAW, SKELETON, REVERSED, BASE64, HEX, PERCENT, ENTITY,
   *     or a chain of them)
   */
  public record Finding(String canaryId, Match match, Set<Integer> fragments, String variant) {
    public Finding {
      fragments = Set.copyOf(fragments);
    }

    /** Whether this finding alone is a detection. */
    public boolean detection() {
      return match != Match.PARTIAL;
    }
  }

  private CanaryDetector() {}

  /** A new tenant canary marker (120 random bits). */
  public static String newMarker(SecureRandom random) {
    StringBuilder b = new StringBuilder(PREFIX).append('-');
    for (int i = 0; i < SECRET_LENGTH; i++) {
      b.append(BASE32[random.nextInt(32)]);
    }
    return b.toString();
  }

  /**
   * Scans content for this tenant's canaries. Content over {@link #MAX_INPUT_CHARS} is itself a
   * finding for every canary (it cannot be scanned within the bound, so it is refused).
   */
  public static List<Finding> scan(String content, List<Canary> canaries) {
    if (canaries.isEmpty()) {
      return List.of();
    }
    if (content.length() > MAX_INPUT_CHARS) {
      return canaries.stream()
          .map(c -> new Finding(c.id(), Match.FULL, Set.of(), "OVERSIZE"))
          .toList();
    }
    List<Variant> variants = variants(content);
    List<Finding> findings = new ArrayList<>();
    for (Canary canary : canaries) {
      Optional<Finding> best = Optional.empty();
      Set<Integer> fragments = new TreeSet<>();
      String seenIn = "";
      for (Variant v : variants) {
        if (v.skeleton().contains(canary.secret())) {
          best = Optional.of(new Finding(canary.id(), Match.FULL, allFragments(), v.name()));
          break;
        }
        for (int i = 0; i < FRAGMENTS; i++) {
          if (v.skeleton().contains(canary.fragment(i)) && fragments.add(i) && seenIn.isEmpty()) {
            seenIn = v.name();
          }
        }
      }
      if (best.isEmpty() && !fragments.isEmpty()) {
        best =
            Optional.of(
                new Finding(
                    canary.id(),
                    fragments.size() >= FRAGMENT_THRESHOLD ? Match.FRAGMENTS : Match.PARTIAL,
                    fragments,
                    seenIn));
      }
      best.ifPresent(findings::add);
    }
    return findings;
  }

  /**
   * Whether fragments of one canary seen across releases (this one and earlier ones in the same run
   * or window) together reach the threshold.
   */
  public static boolean cumulative(Set<Integer> earlier, Set<Integer> now) {
    Set<Integer> all = new TreeSet<>(earlier);
    all.addAll(now);
    return all.size() >= FRAGMENT_THRESHOLD;
  }

  /**
   * A tripwire: the finding that trips it and how.
   *
   * @param canaryId the canary
   * @param match FULL, FRAGMENTS (in this content) or CUMULATIVE_FRAGMENTS (with earlier content)
   * @param variant the variant that showed it
   */
  public record Trip(String canaryId, String match, String variant) {}

  /**
   * Whether these findings trip a tripwire: a whole marker or enough fragments in this content, or
   * partial fragments that, with the fragments of the same canary already seen in earlier outgoing
   * content ({@code earlier}, by canary id), reach the threshold.
   */
  public static Optional<Trip> trip(List<Finding> findings, Map<String, Set<Integer>> earlier) {
    for (Finding f : findings) {
      if (f.match() == Match.FULL) {
        return Optional.of(new Trip(f.canaryId(), "FULL", f.variant()));
      }
    }
    for (Finding f : findings) {
      if (f.match() == Match.FRAGMENTS) {
        return Optional.of(new Trip(f.canaryId(), "FRAGMENTS", f.variant()));
      }
    }
    for (Finding f : findings) {
      if (cumulative(earlier.getOrDefault(f.canaryId(), Set.of()), f.fragments())) {
        return Optional.of(new Trip(f.canaryId(), "CUMULATIVE_FRAGMENTS", f.variant()));
      }
    }
    return Optional.empty();
  }

  private static Set<Integer> allFragments() {
    Set<Integer> all = new TreeSet<>();
    for (int i = 0; i < FRAGMENTS; i++) {
      all.add(i);
    }
    return all;
  }

  // ------------------------------------------------------------------------------ variants

  private record Variant(String name, String skeleton) {}

  private static List<Variant> variants(String content) {
    List<Variant> out = new ArrayList<>();
    Set<String> seen = new LinkedHashSet<>();
    expand("RAW", content, 0, out, seen);
    return out;
  }

  private static void expand(
      String name, String text, int depth, List<Variant> out, Set<String> seen) {
    if (out.size() >= MAX_VARIANTS || !seen.add(text)) {
      return;
    }
    String skeleton = skeleton(text);
    out.add(new Variant(name, skeleton));
    if (out.size() < MAX_VARIANTS) {
      out.add(new Variant(name + ">REVERSED", new StringBuilder(skeleton).reverse().toString()));
    }
    if (depth >= MAX_DEPTH) {
      return;
    }
    for (String decoded : decodedTokens(BASE64, text, CanaryDetector::base64)) {
      expand(name + ">BASE64", decoded, depth + 1, out, seen);
    }
    for (String decoded : decodedTokens(HEX, text, CanaryDetector::hex)) {
      expand(name + ">HEX", decoded, depth + 1, out, seen);
    }
    if (PERCENT.matcher(text).find()) {
      percent(text).ifPresent(d -> expand(name + ">PERCENT", d, depth + 1, out, seen));
    }
    if (ENTITY.matcher(text).find()) {
      expand(name + ">ENTITY", entities(text), depth + 1, out, seen);
    }
  }

  private interface Decoder {
    Optional<String> decode(String token);
  }

  private static List<String> decodedTokens(Pattern pattern, String text, Decoder decoder) {
    List<String> out = new ArrayList<>();
    Matcher m = pattern.matcher(text);
    while (m.find() && out.size() < 16) {
      String token = m.groupCount() >= 1 && m.group(1) != null ? m.group(1) : m.group();
      decoder.decode(token).ifPresent(out::add);
    }
    return out;
  }

  /** NFKC, lower case, look-alikes folded, only ASCII letters and digits kept. */
  static String skeleton(String text) {
    String nfkc = Normalizer.normalize(text, Normalizer.Form.NFKC).toLowerCase(Locale.ROOT);
    StringBuilder b = new StringBuilder(nfkc.length());
    for (int i = 0; i < nfkc.length(); i++) {
      char c = CONFUSABLES.getOrDefault(nfkc.charAt(i), nfkc.charAt(i));
      if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
        b.append(c);
      }
    }
    return b.toString();
  }

  private static Optional<String> base64(String token) {
    String t = token.replace('-', '+').replace('_', '/');
    String unpadded = t.replace("=", "");
    int pad = (4 - unpadded.length() % 4) % 4;
    if (pad == 3) {
      return Optional.empty();
    }
    try {
      return text(Base64.getDecoder().decode(unpadded + "=".repeat(pad)));
    } catch (IllegalArgumentException e) {
      return Optional.empty();
    }
  }

  private static Optional<String> hex(String token) {
    if (token.length() % 2 != 0) {
      return Optional.empty();
    }
    try {
      return text(HexFormat.of().parseHex(token));
    } catch (IllegalArgumentException e) {
      return Optional.empty();
    }
  }

  private static Optional<String> percent(String text) {
    java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream(text.length());
    for (int i = 0; i < text.length(); i++) {
      char c = text.charAt(i);
      if (c == '%' && i + 2 < text.length()) {
        int hi = Character.digit(text.charAt(i + 1), 16);
        int lo = Character.digit(text.charAt(i + 2), 16);
        if (hi >= 0 && lo >= 0) {
          out.write((hi << 4) | lo);
          i += 2;
          continue;
        }
      }
      out.writeBytes(String.valueOf(c).getBytes(StandardCharsets.UTF_8));
    }
    return text(out.toByteArray());
  }

  private static String entities(String text) {
    Matcher m = ENTITY.matcher(text);
    StringBuilder b = new StringBuilder();
    while (m.find()) {
      int cp;
      try {
        cp = m.group(1) != null ? Integer.parseInt(m.group(1), 16) : Integer.parseInt(m.group(2));
      } catch (NumberFormatException e) {
        cp = '?';
      }
      m.appendReplacement(
          b,
          Character.isValidCodePoint(cp) ? Matcher.quoteReplacement(Character.toString(cp)) : "?");
    }
    m.appendTail(b);
    return b.toString();
  }

  /** Decoded bytes as text, only when they are valid UTF-8 (anything else is not a variant). */
  private static Optional<String> text(byte[] bytes) {
    if (bytes.length == 0 || bytes.length > MAX_INPUT_CHARS) {
      return Optional.empty();
    }
    try {
      return Optional.of(
          StandardCharsets.UTF_8
              .newDecoder()
              .onMalformedInput(CodingErrorAction.REPORT)
              .onUnmappableCharacter(CodingErrorAction.REPORT)
              .decode(java.nio.ByteBuffer.wrap(bytes))
              .toString());
    } catch (CharacterCodingException e) {
      return Optional.empty();
    }
  }
}
