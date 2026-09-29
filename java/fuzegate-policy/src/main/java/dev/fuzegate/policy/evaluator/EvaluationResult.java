package dev.fuzegate.policy.evaluator;

import java.util.Set;

/** The engine's answer. Only {@link Allowed} can lead to an allow; every failure denies. */
public sealed interface EvaluationResult
    permits EvaluationResult.Allowed, EvaluationResult.Denied, EvaluationResult.Failed {

  /** Maximum policy ids carried back (diagnostics are bounded). */
  int MAX_POLICY_IDS = 16;

  /**
   * Cedar allowed with no errors and no diagnostics.
   *
   * @param policies determining policy ids
   */
  record Allowed(Set<String> policies) implements EvaluationResult {
    public Allowed {
      policies = Set.copyOf(policies);
    }
  }

  /**
   * Cedar denied: default deny (no policies) or a forbid. Final.
   *
   * @param policies determining policy ids
   */
  record Denied(Set<String> policies) implements EvaluationResult {
    public Denied {
      policies = Set.copyOf(policies);
    }
  }

  /**
   * No trustworthy answer.
   *
   * @param failure why
   */
  record Failed(Failure failure) implements EvaluationResult {}

  /** Failure kinds. */
  enum Failure {
    /** Hard deadline exceeded; an out-of-process evaluator is terminated. */
    TIMEOUT,
    /** Cedar reported an evaluation error or diagnostic (for example a forbid that errored). */
    EVALUATION_ERROR,
    /** The request or its entities failed schema validation. */
    INVALID_REQUEST,
    /** The policies could not be compiled or validated. */
    INVALID_POLICIES,
    /** No evaluator could be started, reached or trusted. */
    UNAVAILABLE;
  }
}
