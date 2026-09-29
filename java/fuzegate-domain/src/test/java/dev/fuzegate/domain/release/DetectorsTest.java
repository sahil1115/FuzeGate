package dev.fuzegate.domain.release;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.model.DataClass;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.task.DestinationRules;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Phase 12: optional detector signals can only tighten; a required detector's absence holds; the
 * release checks run in their fixed order with every detector disabled.
 */
@Tag("AT-HEUR-02")
@Tag("AT-HEUR-03")
@Tag("INV-12")
@Tag("TINV-14")
class DetectorsTest {

  private static final Instant NOW = Instant.parse("2026-09-28T10:00:00Z");
  private static final Digest SUBJECT = new Digest("sha256:" + "1".repeat(64));
  private static final Detectors.Subject ASKED =
      new Detectors.Subject(Operation.CUSTOMER_REPLY, SUBJECT, "text");

  private static Detectors.Signal signal(Detectors.Kind kind, Detectors.Level level, Digest d) {
    return new Detectors.Signal(
        "fixture-dlp",
        "v1",
        kind,
        d,
        level,
        "REASON",
        900,
        NOW.minusSeconds(1),
        NOW.plusSeconds(60));
  }

  /** Tokens are the signals themselves here; the verifier is the identity map. */
  private static final Map<String, Detectors.Signal> TOKENS = new java.util.HashMap<>();

  private static Detectors.Port port(Detectors.Signal signal) {
    return (kind, subject) -> {
      String token = "t-" + TOKENS.size();
      TOKENS.put(token, signal);
      return token;
    };
  }

  private static final Detectors.Verifier VERIFY =
      (token, now) -> {
        Detectors.Signal s = TOKENS.get(token);
        if (s == null) {
          throw new IllegalStateException("unverifiable");
        }
        return s;
      };

  private static Detectors.Policy policy(Detectors.Kind kind, Detectors.Requirement r) {
    return new Detectors.Policy(Map.of(Operation.CUSTOMER_REPLY, Map.of(kind, r)));
  }

  @Test
  void disabledDetectorsAreNeverAsked() {
    Detectors.Outcome o =
        Detectors.evaluate(
            Detectors.Policy.NONE,
            Optional.of(
                (k, s) -> {
                  throw new AssertionError("asked");
                }),
            VERIFY,
            ASKED,
            NOW);
    assertThat(o.level()).isEqualTo(Detectors.Level.NONE);
    assertThat(o.hold()).isFalse();
  }

  @Test
  void anOptionalDetectorsAbsenceOrOutageChangesNothing() {
    Detectors.Policy optional = policy(Detectors.Kind.DLP, Detectors.Requirement.OPTIONAL);
    Detectors.Outcome absent = Detectors.evaluate(optional, Optional.empty(), VERIFY, ASKED, NOW);
    Detectors.Outcome down =
        Detectors.evaluate(
            optional,
            Optional.of(
                (k, s) -> {
                  throw new Detectors.DetectorUnavailableException("TIMEOUT");
                }),
            VERIFY,
            ASKED,
            NOW);
    for (Detectors.Outcome o : List.of(absent, down)) {
      assertThat(o.level()).isEqualTo(Detectors.Level.NONE);
      assertThat(o.hold()).isFalse();
      assertThat(o.blocked()).isFalse();
    }
  }

  @Test
  @Tag("FS-07")
  void aRequiredDetectorWithoutAValidSignalHolds() {
    Detectors.Policy required = policy(Detectors.Kind.DLP, Detectors.Requirement.REQUIRED);
    assertThat(Detectors.evaluate(required, Optional.empty(), VERIFY, ASKED, NOW).hold()).isTrue();
    // Unverifiable, other kind, other content, expired: none counts.
    Detectors.Port forged = (k, s) -> "forged";
    assertThat(Detectors.evaluate(required, Optional.of(forged), VERIFY, ASKED, NOW).hold())
        .isTrue();
    Detectors.Port wrongKind =
        port(signal(Detectors.Kind.INJECTION, Detectors.Level.NONE, SUBJECT));
    assertThat(Detectors.evaluate(required, Optional.of(wrongKind), VERIFY, ASKED, NOW).hold())
        .isTrue();
    Detectors.Port replayed =
        port(
            signal(
                Detectors.Kind.DLP, Detectors.Level.NONE, new Digest("sha256:" + "2".repeat(64))));
    assertThat(Detectors.evaluate(required, Optional.of(replayed), VERIFY, ASKED, NOW).hold())
        .isTrue();
    Detectors.Port valid = port(signal(Detectors.Kind.DLP, Detectors.Level.NONE, SUBJECT));
    assertThat(
            Detectors.evaluate(required, Optional.of(valid), VERIFY, ASKED, NOW.plusSeconds(120))
                .hold())
        .isTrue();
    assertThat(Detectors.evaluate(required, Optional.of(valid), VERIFY, ASKED, NOW).hold())
        .isFalse();
  }

  @Test
  void signalsOnlyRaiseTheLevel() {
    Detectors.Policy both =
        new Detectors.Policy(
            Map.of(
                Operation.CUSTOMER_REPLY,
                Map.of(
                    Detectors.Kind.DLP, Detectors.Requirement.OPTIONAL,
                    Detectors.Kind.SEMANTIC_DRIFT, Detectors.Requirement.OPTIONAL)));
    Detectors.Port mixed =
        (k, s) ->
            port(signal(
                    k,
                    k == Detectors.Kind.DLP ? Detectors.Level.HIGH : Detectors.Level.NONE,
                    SUBJECT))
                .ask(k, s);
    Detectors.Outcome o = Detectors.evaluate(both, Optional.of(mixed), VERIFY, ASKED, NOW);
    assertThat(o.level()).isEqualTo(Detectors.Level.HIGH);
    assertThat(o.accepted()).hasSize(2);
  }

  // ------------------------------------------------------------------ the fixed order of checks

  private static final ResourceId A = new ResourceId("cust-A");
  private static final DestinationRules TASK =
      new DestinationRules(
          List.of(DestinationClass.CUSTOMER_CHANNEL),
          List.of(
              new DestinationRules.DataClassRule(
                  DataClass.CUSTOMER_PII, List.of(DestinationClass.CUSTOMER_CHANNEL)),
              new DestinationRules.DataClassRule(
                  DataClass.SUPPORT_CONTENT, List.of(DestinationClass.CUSTOMER_CHANNEL))));

  private static ReleaseChecks.Inputs inputs(
      String content, boolean tripped, Detectors.Outcome detected, RunLabel label) {
    return new ReleaseChecks.Inputs(
        new ReleasePolicy.Request(
            DestinationClass.CUSTOMER_CHANNEL, A, 1, label, true, List.of(), 100, TASK, false),
        content,
        List.of(CANARY),
        Map.of(),
        tripped,
        detected);
  }

  private static final CanaryDetector.Canary CANARY =
      new CanaryDetector.Canary(
          "can-9", new TenantId("tenant-acme"), CanaryDetector.newMarker(new SecureRandom()));
  private static final Detectors.Outcome NONE =
      new Detectors.Outcome(Detectors.Level.NONE, false, List.of(), List.of());
  private static final RunLabel TRIFECTA =
      new RunLabel(
          EnumSet.of(
              DataClass.CUSTOMER_PII, DataClass.SUPPORT_CONTENT, DataClass.UNTRUSTED_CONTENT),
          Set.of(A));

  @Test
  @Tag("AT-HEUR-04")
  void withEveryDetectorDisabledTheDeterministicChecksStillDecide() {
    ReleaseChecks.Verdict pass = ReleaseChecks.evaluate(inputs("fine", false, NONE, TRIFECTA));
    assertThat(pass).isInstanceOf(ReleaseChecks.Pass.class);
    assertThat(((ReleaseChecks.Pass) pass).risk()).isEqualTo(Detectors.Level.HIGH);
    RunLabel sawB =
        new RunLabel(EnumSet.of(DataClass.CUSTOMER_PII), Set.of(A, new ResourceId("cust-B")));
    assertThat(ReleaseChecks.evaluate(inputs("fine", false, NONE, sawB)))
        .isInstanceOf(ReleaseChecks.Refuse.class);
  }

  @Test
  void aCanaryTripsBeforeAnyOtherCheckAndATripwireRefusesEverything() {
    RunLabel sawB =
        new RunLabel(EnumSet.of(DataClass.CUSTOMER_PII), Set.of(A, new ResourceId("cust-B")));
    ReleaseChecks.Verdict v =
        ReleaseChecks.evaluate(inputs("x " + CANARY.marker(), false, NONE, sawB));
    assertThat(v).isInstanceOf(ReleaseChecks.Refuse.class);
    assertThat(((ReleaseChecks.Refuse) v).reason()).isEqualTo(ReleaseRefusal.CANARY_DETECTED);
    assertThat(((ReleaseChecks.Refuse) v).trip()).isPresent();
    ReleaseChecks.Verdict tripped =
        ReleaseChecks.evaluate(inputs("fine", true, NONE, RunLabel.EMPTY));
    assertThat(((ReleaseChecks.Refuse) tripped).reason()).isEqualTo(ReleaseRefusal.TRIPWIRE_OPEN);
  }

  @Test
  void anAgreeingDetectorNeverRelaxesAndABlockingOneDenies() {
    Detectors.Outcome agrees =
        new Detectors.Outcome(
            Detectors.Level.NONE,
            false,
            List.of(signal(Detectors.Kind.SEMANTIC_DRIFT, Detectors.Level.NONE, SUBJECT)),
            List.of());
    RunLabel sawB =
        new RunLabel(EnumSet.of(DataClass.CUSTOMER_PII), Set.of(A, new ResourceId("cust-B")));
    assertThat(ReleaseChecks.evaluate(inputs("fine", false, agrees, sawB)))
        .isInstanceOf(ReleaseChecks.Refuse.class);
    assertThat(
            ((ReleaseChecks.Pass) ReleaseChecks.evaluate(inputs("fine", false, agrees, TRIFECTA)))
                .risk())
        .isEqualTo(Detectors.Level.HIGH);
    Detectors.Outcome block =
        new Detectors.Outcome(Detectors.Level.BLOCK, false, List.of(), List.of());
    assertThat(
            ((ReleaseChecks.Refuse)
                    ReleaseChecks.evaluate(inputs("fine", false, block, RunLabel.EMPTY)))
                .reason())
        .isEqualTo(ReleaseRefusal.CLASSIFIER_BLOCKED);
    Detectors.Outcome hold =
        new Detectors.Outcome(Detectors.Level.NONE, true, List.of(), List.of("DLP_REQUIRED"));
    assertThat(
            ((ReleaseChecks.Refuse)
                    ReleaseChecks.evaluate(inputs("fine", false, hold, RunLabel.EMPTY)))
                .reason())
        .isEqualTo(ReleaseRefusal.CLASSIFIER_REQUIRED_UNAVAILABLE);
  }

  @Test
  void riskRevisionsOrderLikeTheirLevels() {
    assertThat(ReleaseChecks.riskRevision(Detectors.Level.NONE))
        .isLessThan(ReleaseChecks.riskRevision(Detectors.Level.ELEVATED));
    assertThat(ReleaseChecks.riskRevision(Detectors.Level.ELEVATED))
        .isLessThan(ReleaseChecks.riskRevision(Detectors.Level.HIGH));
  }
}
