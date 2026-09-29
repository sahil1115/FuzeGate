package dev.fuzegate.policy.evaluator;

import dev.fuzegate.policy.cedar.CedarQuery;

/**
 * The only way FuzeGate asks Cedar a question (ADR-0004). Implementations never throw for an
 * evaluation problem: they return {@link EvaluationResult.Failed}, which denies.
 */
public interface PolicyEvaluator extends AutoCloseable {

  /**
   * Compiles and validates the policies against the platform schema, and verifies each declared
   * effect. Used before activation: a bundle that fails here is never activated.
   *
   * @return empty when the policies are valid, otherwise the failure
   */
  java.util.Optional<EvaluationResult.Failure> prepare(LoadedPolicies policies);

  /** Evaluates one query under exactly these policies (plus the platform guards). */
  EvaluationResult evaluate(LoadedPolicies policies, CedarQuery query);

  @Override
  void close();
}
