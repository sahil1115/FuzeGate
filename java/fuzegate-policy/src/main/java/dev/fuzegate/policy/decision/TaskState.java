package dev.fuzegate.policy.decision;

import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.domain.task.TaskReferenceResolver.TaskSnapshot;
import dev.fuzegate.domain.task.TaskRejection;

/**
 * The trusted task input of a policy request: either the fail-closed result of task resolution, or
 * the task the request is bound to together with its current trusted state and contract.
 */
public sealed interface TaskState permits TaskState.Unresolved, TaskState.Bound {

  /**
   * Task resolution failed; the decision is this denial.
   *
   * @param rejection the resolver's reason
   */
  record Unresolved(TaskRejection rejection) implements TaskState {}

  /**
   * A bound task.
   *
   * @param binding task id, version and digest the request was bound to
   * @param boundGeneration lifecycle generation the request was bound to
   * @param current current trusted lifecycle state, version and validity
   * @param contract the current contract version
   */
  record Bound(
      TaskBindingRef binding, long boundGeneration, TaskSnapshot current, TaskContract contract)
      implements TaskState {}
}
