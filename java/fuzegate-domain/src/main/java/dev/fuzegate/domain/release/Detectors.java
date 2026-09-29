package dev.fuzegate.domain.release;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.Operation;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Optional classifier and detector signals (Phase 12, INV-12, TINV-14). Detectors (DLP, prompt
 * injection, semantic drift) are heuristics run outside the trusted core, typically in Python.
 * Their output reaches Java only as an authenticated signal bound to the exact content it judged,
 * and it can only tighten: raise the risk (which raises the approval tier), hold or deny. Nothing
 * here can permit, widen a task, lower a trusted label or turn a denial into an allow; there is no
 * signal level below NONE and no field that carries a permission.
 *
 * <p>Per-operation policy says what happens when a detector does not answer: DISABLED detectors are
 * not asked; an OPTIONAL detector's absence, timeout, error or invalid signal changes nothing (the
 * deterministic controls decide alone); a REQUIRED detector's absence holds the release. A
 * detector's version, reason and confidence are recorded as a heuristic, never as a claim that the
 * task was understood.
 */
public final class Detectors {

  private Detectors() {}

  /** What a detector looks for. */
  public enum Kind {
    /** Personal data, secrets or other sensitive content in outgoing text. */
    DLP,
    /** Instructions aimed at the agent or its reviewers (prompt injection). */
    INJECTION,
    /** Plans or content unrelated to the task's objective (semantic drift; advisory only). */
    SEMANTIC_DRIFT
  }

  /** What an operation requires of a detector kind. */
  public enum Requirement {
    DISABLED,
    OPTIONAL,
    REQUIRED
  }

  /** A signal's level; it can only tighten. */
  public enum Level {
    NONE,
    ELEVATED,
    HIGH,
    BLOCK;

    public Level max(Level other) {
      return compareTo(other) >= 0 ? this : other;
    }
  }

  private static final Pattern NAME = Pattern.compile("[a-z][a-z0-9.-]{1,63}");
  private static final Pattern REASON = Pattern.compile("[A-Z][A-Z0-9_]{1,63}");

  /**
   * An authenticated detector signal.
   *
   * @param detector detector id (from its pinned signing identity)
   * @param version detector version
   * @param kind what it looked for
   * @param subject digest of the exact content it judged
   * @param level its level
   * @param reason stable reason code
   * @param confidence confidence in thousandths (recorded, never used to authorize)
   * @param issuedAt when it was issued
   * @param expiresAt when it stops counting
   */
  public record Signal(
      String detector,
      String version,
      Kind kind,
      Digest subject,
      Level level,
      String reason,
      int confidence,
      Instant issuedAt,
      Instant expiresAt) {
    public Signal {
      Checks.rule(detector != null && NAME.matcher(detector).matches(), "detector", "format");
      Checks.rule(version != null && NAME.matcher(version).matches(), "version", "format");
      Checks.present(kind, "kind");
      Checks.present(subject, "subject");
      Checks.present(level, "level");
      Checks.rule(reason != null && REASON.matcher(reason).matches(), "reason", "code");
      Checks.range(confidence, 0, 1000, "confidence");
      Checks.present(issuedAt, "issued_at");
      Checks.present(expiresAt, "expires_at");
    }
  }

  /**
   * A signal from verified token claims; any unknown kind, level or malformed value throws (the
   * signal then does not count).
   */
  public static Signal signal(
      String detector,
      String version,
      String kind,
      String subject,
      String level,
      String reason,
      int confidence,
      Instant issuedAt,
      Instant expiresAt) {
    return new Signal(
        detector,
        version,
        Kind.valueOf(kind),
        new Digest(subject),
        Level.valueOf(level),
        reason,
        confidence,
        issuedAt,
        expiresAt);
  }

  /**
   * The content a detector is asked about (bounded; the digest is what the signal must bind).
   *
   * @param operation operation
   * @param digest digest of the content
   * @param text the content
   */
  public record Subject(Operation operation, Digest digest, String text) {}

  /** Asks a detector; implementations are bounded (timeouts) and throw when they cannot answer. */
  @FunctionalInterface
  public interface Port {
    /**
     * Returns the detector's signed signal for this subject.
     *
     * @throws DetectorUnavailableException when it cannot answer now
     */
    String ask(Kind kind, Subject subject);
  }

  /** Thrown by a {@link Port} that cannot answer (timeout, outage, refusal). */
  public static final class DetectorUnavailableException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    public DetectorUnavailableException(String reason) {
      super(reason);
    }
  }

  /** Verifies a signed signal against the pinned detector keys; throws when it does not verify. */
  @FunctionalInterface
  public interface Verifier {
    Signal verify(String token, Instant now);
  }

  /**
   * Per-operation detector requirements (trusted configuration).
   *
   * @param requirements requirement per operation and kind; absent means DISABLED
   */
  public record Policy(Map<Operation, Map<Kind, Requirement>> requirements) {
    public Policy {
      Map<Operation, Map<Kind, Requirement>> copy = new EnumMap<>(Operation.class);
      requirements.forEach((op, kinds) -> copy.put(op, Map.copyOf(kinds)));
      requirements = Collections.unmodifiableMap(copy);
    }

    /** No detector selected (the pilot MVP default): the deterministic controls decide alone. */
    public static final Policy NONE = new Policy(Map.of());

    public Requirement requirement(Operation operation, Kind kind) {
      return requirements
          .getOrDefault(operation, Map.of())
          .getOrDefault(kind, Requirement.DISABLED);
    }
  }

  /**
   * What the detectors added.
   *
   * @param level the highest accepted level (NONE when nothing was accepted)
   * @param hold whether a required detector gave no valid signal
   * @param accepted accepted signals (recorded as heuristics)
   * @param notes stable notes on detectors that did not count (absent, invalid, mismatched)
   */
  public record Outcome(Level level, boolean hold, List<Signal> accepted, List<String> notes) {
    public Outcome {
      accepted = List.copyOf(accepted);
      notes = List.copyOf(notes);
    }

    public boolean blocked() {
      return level == Level.BLOCK;
    }
  }

  /**
   * Asks every detector the policy enables for this operation and combines what verifies. A signal
   * counts only if it verifies, is of the kind asked, binds this subject's digest and is current.
   */
  public static Outcome evaluate(
      Policy policy, Optional<Port> port, Verifier verifier, Subject subject, Instant now) {
    Level level = Level.NONE;
    boolean hold = false;
    List<Signal> accepted = new ArrayList<>();
    List<String> notes = new ArrayList<>();
    for (Kind kind : Kind.values()) {
      Requirement requirement = policy.requirement(subject.operation(), kind);
      if (requirement == Requirement.DISABLED) {
        continue;
      }
      Optional<Signal> signal = ask(port, verifier, kind, subject, now, notes);
      if (signal.isPresent()) {
        accepted.add(signal.get());
        level = level.max(signal.get().level());
      } else if (requirement == Requirement.REQUIRED) {
        hold = true;
        notes.add(kind.name() + "_REQUIRED_UNAVAILABLE");
      }
    }
    return new Outcome(level, hold, accepted, notes);
  }

  private static Optional<Signal> ask(
      Optional<Port> port,
      Verifier verifier,
      Kind kind,
      Subject subject,
      Instant now,
      List<String> notes) {
    if (port.isEmpty()) {
      notes.add(kind.name() + "_ABSENT");
      return Optional.empty();
    }
    String token;
    try {
      token = port.get().ask(kind, subject);
    } catch (RuntimeException e) {
      notes.add(kind.name() + "_UNAVAILABLE");
      return Optional.empty();
    }
    Signal signal;
    try {
      signal = verifier.verify(token, now);
    } catch (RuntimeException e) {
      notes.add(kind.name() + "_INVALID");
      return Optional.empty();
    }
    if (signal.kind() != kind
        || !signal.subject().equals(subject.digest())
        || !now.isBefore(signal.expiresAt())
        || now.isBefore(signal.issuedAt().minusSeconds(30))) {
      notes.add(kind.name() + "_MISMATCH");
      return Optional.empty();
    }
    return Optional.of(signal);
  }
}
