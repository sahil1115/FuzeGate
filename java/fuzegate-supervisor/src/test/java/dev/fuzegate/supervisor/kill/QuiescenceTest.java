package dev.fuzegate.supervisor.kill;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.supervisor.kill.Quiescence.Egress;
import dev.fuzegate.supervisor.kill.Quiescence.Fact;
import dev.fuzegate.supervisor.kill.Quiescence.JobCancellation;
import dev.fuzegate.supervisor.kill.Quiescence.RuntimeState;
import dev.fuzegate.supervisor.kill.Quiescence.Verdict;
import dev.fuzegate.supervisor.kill.Quiescence.Work;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Phase 11 quiescence and blast-radius classification (TINV-13): every category is distinguished,
 * and a verdict never claims quiescence from a stop request alone, from an unreachable dependency
 * or without a runtime actuator.
 */
@Tag("TINV-13")
@Tag("AT-KILL-06")
@Tag("AT-KILL-07")
@Tag("GNG-09")
class QuiescenceTest {

  private static final Instant CUT = Instant.parse("2026-09-27T12:00:00Z");
  private static final Instant BEFORE = CUT.minusSeconds(1);
  private static final Instant AFTER = CUT.plusSeconds(1);

  private static Fact fact(
      Instant fenced,
      String outcome,
      String source,
      String state,
      String job,
      Boolean cancellable,
      String hold) {
    return new Fact(
        "act-1",
        "task-1",
        "run-1",
        "refund.create",
        "exec-1",
        state,
        "INTENT_COMMITTED",
        fenced,
        outcome,
        source,
        fenced == null ? null : AFTER,
        job,
        cancellable,
        hold,
        false,
        "DONE");
  }

  private static Work classify(Fact f) {
    return Quiescence.classify(f, CUT, Optional.empty());
  }

  @Test
  void everyCategoryIsDistinguished() {
    assertThat(classify(fact(null, null, null, "CANCELLED", null, null, "RELEASED")))
        .isEqualTo(Work.PREVENTED_QUEUED);
    assertThat(classify(fact(null, null, null, "INTENT_COMMITTED", null, null, "HELD")))
        .isEqualTo(Work.PREVENTED_QUEUED);
    assertThat(
            classify(
                fact(
                    BEFORE,
                    "FAILED_NO_EFFECT",
                    "EXECUTOR_PRE_SEND_CHECK",
                    "FAILED_NO_EFFECT",
                    null,
                    null,
                    "RELEASED")))
        .isEqualTo(Work.STOPPED_BEFORE_SEND);
    assertThat(classify(fact(BEFORE, null, null, "DISPATCHING", null, null, "HELD")))
        .isEqualTo(Work.IN_FLIGHT);
    assertThat(
            classify(
                fact(BEFORE, "SUCCEEDED", "PROVIDER_RESPONSE", "SUCCEEDED", null, null, "SETTLED")))
        .isEqualTo(Work.IN_FLIGHT_COMPLETED);
    assertThat(
            classify(
                fact(
                    BEFORE,
                    "FAILED_NO_EFFECT",
                    "PROVIDER_RESPONSE",
                    "FAILED_NO_EFFECT",
                    null,
                    null,
                    "RELEASED")))
        .isEqualTo(Work.IN_FLIGHT_NO_EFFECT);
    assertThat(
            classify(
                fact(
                    BEFORE, "UNKNOWN", "PROVIDER_RESPONSE", "UNKNOWN", null, null, "HELD_UNKNOWN")))
        .isEqualTo(Work.UNKNOWN);
    // RECONCILED is classified by the hold it settled or released, not by the state name.
    assertThat(
            classify(
                fact(BEFORE, "UNKNOWN", "PROVIDER_RESPONSE", "RECONCILED", null, null, "SETTLED")))
        .isEqualTo(Work.IN_FLIGHT_COMPLETED);
    assertThat(classify(fact(AFTER, null, null, "DISPATCHING", null, null, "HELD")))
        .isEqualTo(Work.DISPATCHED_AFTER_CUT);
  }

  @Test
  void jobsAreClassifiedFromTheProvidersAnswersNotFromTheCancellationCall() {
    Fact job =
        fact(BEFORE, "UNKNOWN", "PROVIDER_RESPONSE", "UNKNOWN", "PENDING", true, "HELD_UNKNOWN");
    assertThat(
            Quiescence.classify(
                job, CUT, Optional.of(new JobCancellation("CANCELLED", "NO_EFFECT"))))
        .isEqualTo(Work.CANCELLATION_CONFIRMED);
    // A 200 from the cancellation call alone is only a request until the lookup confirms it.
    assertThat(
            Quiescence.classify(job, CUT, Optional.of(new JobCancellation("CANCELLED", "PENDING"))))
        .isEqualTo(Work.CANCELLATION_REQUESTED);
    assertThat(
            Quiescence.classify(
                job, CUT, Optional.of(new JobCancellation("CANCELLED", "UNREACHABLE"))))
        .isEqualTo(Work.CANCELLATION_REQUESTED);
    assertThat(
            Quiescence.classify(
                job, CUT, Optional.of(new JobCancellation("NOT_CANCELLABLE", "PENDING"))))
        .isEqualTo(Work.UNCANCELLABLE);
    assertThat(
            Quiescence.classify(
                job, CUT, Optional.of(new JobCancellation("ALREADY_SETTLED", "COMPLETED"))))
        .isEqualTo(Work.IN_FLIGHT_COMPLETED);
    assertThat(
            Quiescence.classify(
                job, CUT, Optional.of(new JobCancellation("UNREACHABLE", "UNREACHABLE"))))
        .isEqualTo(Work.UNKNOWN);
    assertThat(Quiescence.classify(job, CUT, Optional.empty())).isEqualTo(Work.UNKNOWN);
    Fact stuck =
        fact(BEFORE, "UNKNOWN", "PROVIDER_RESPONSE", "UNKNOWN", "PENDING", false, "HELD_UNKNOWN");
    assertThat(Quiescence.classify(stuck, CUT, Optional.empty())).isEqualTo(Work.UNCANCELLABLE);
  }

  private static Verdict verdict(List<Work> work, RuntimeState runtime, Set<String> unreachable) {
    List<Fact> facts =
        work.stream()
            .map(w -> fact(null, null, null, "CANCELLED", null, null, "RELEASED"))
            .toList();
    return new Quiescence.Report(facts, work, runtime, Egress.CUT_CONFIRMED, unreachable).verdict();
  }

  @Test
  void aVerdictNeverClaimsMoreThanWasObserved() {
    List<Work> clean = List.of(Work.PREVENTED_QUEUED, Work.STOPPED_BEFORE_SEND);
    assertThat(verdict(clean, RuntimeState.CONFIRMED_STOPPED, Set.of()))
        .isEqualTo(Verdict.QUIESCENT);
    assertThat(verdict(clean, RuntimeState.NOT_CONFIGURED, Set.of())).isEqualTo(Verdict.UNVERIFIED);
    assertThat(verdict(clean, RuntimeState.UNREACHABLE, Set.of())).isEqualTo(Verdict.PARTIAL);
    assertThat(verdict(clean, RuntimeState.CONFIRMED_STOPPED, Set.of("EXECUTOR")))
        .isEqualTo(Verdict.PARTIAL);
    assertThat(verdict(clean, RuntimeState.STILL_RUNNING, Set.of()))
        .isEqualTo(Verdict.NOT_QUIESCENT);
    for (Work w : List.of(Work.IN_FLIGHT, Work.CANCELLATION_REQUESTED, Work.DISPATCHED_AFTER_CUT)) {
      assertThat(verdict(List.of(w), RuntimeState.CONFIRMED_STOPPED, Set.of()))
          .as(w.name())
          .isEqualTo(Verdict.NOT_QUIESCENT);
    }
    for (Work w : List.of(Work.UNKNOWN, Work.UNCANCELLABLE)) {
      assertThat(verdict(List.of(w), RuntimeState.CONFIRMED_STOPPED, Set.of()))
          .as(w.name())
          .isEqualTo(Verdict.QUIESCENT_WITH_RESIDUAL_EFFECTS);
    }
  }
}
