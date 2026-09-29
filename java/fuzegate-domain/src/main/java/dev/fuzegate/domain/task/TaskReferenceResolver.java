package dev.fuzegate.domain.task;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.TaskBindingRef;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.model.TaskLifecycleState;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.WorkloadId;
import dev.fuzegate.contracts.task.TaskBinding;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.function.Function;

/**
 * Resolves which task a request acts under (TINV-01, TINV-05). The caller's task_ref is only a
 * lookup hint: the answer comes from trusted bindings for the authenticated run and the trusted
 * current task state. Every failure path denies; there is no "no task = unrestricted" fallback. The
 * broker uses it for reads from Phase 3 and for effects from Phase 10; the executor re-check
 * ({@link #checkCurrent}) is Phase 8.
 */
public final class TaskReferenceResolver {

  private TaskReferenceResolver() {}

  /**
   * Authenticated run context, derived from verified infrastructure.
   *
   * @param tenant tenant
   * @param workload workload
   * @param run run
   * @param principal initiating principal on whose behalf the run acts
   * @param environment environment the run executes in
   */
  public record RunContext(
      TenantId tenant,
      WorkloadId workload,
      RunId run,
      PrincipalId principal,
      Environment environment) {}

  /**
   * Trusted current state of a task (from the tasks table, never from the caller).
   *
   * @param task task
   * @param tenant owning tenant
   * @param state current lifecycle state
   * @param lifecycleGeneration current lifecycle generation
   * @param contractVersion current contract version
   * @param contractDigest current contract digest
   * @param environment contract environment
   * @param notBefore validity start
   * @param expiresAt validity end (exclusive)
   */
  public record TaskSnapshot(
      TaskId task,
      TenantId tenant,
      TaskLifecycleState state,
      long lifecycleGeneration,
      long contractVersion,
      Digest contractDigest,
      Environment environment,
      Instant notBefore,
      Instant expiresAt) {}

  /** Resolution result. */
  public sealed interface Resolution permits Resolved, Rejected {}

  /**
   * A trusted binding to the current contract version and generation.
   *
   * @param binding task, version and digest
   * @param lifecycleGeneration generation to bind in envelopes
   */
  public record Resolved(TaskBindingRef binding, long lifecycleGeneration) implements Resolution {}

  /**
   * A fail-closed rejection.
   *
   * @param reason internal reason (sanitize with {@link TaskRejection#agentFacingCode()})
   */
  public record Rejected(TaskRejection reason) implements Resolution {}

  public static Resolution resolve(
      Optional<TaskId> taskRefHint,
      RunContext context,
      List<TaskBinding> trustedBindings,
      Function<TaskId, Optional<TaskSnapshot>> trustedLookup,
      Instant now) {
    List<TaskBinding> forRun =
        trustedBindings.stream()
            .filter(b -> b.tenant().equals(context.tenant()))
            .filter(b -> b.workload().equals(context.workload()))
            .filter(b -> b.run().equals(context.run()))
            .filter(b -> b.initiatingPrincipal().equals(context.principal()))
            .filter(b -> b.expiresAt().map(now::isBefore).orElse(true))
            .toList();
    List<TaskBinding> usable =
        forRun.stream().filter(b -> b.environment() == context.environment()).toList();
    if (usable.isEmpty() && !forRun.isEmpty()) {
      return new Rejected(TaskRejection.TASK_ENVIRONMENT_MISMATCH);
    }

    TaskId chosen;
    if (taskRefHint.isPresent()) {
      TaskId hint = taskRefHint.get();
      if (usable.stream().noneMatch(b -> b.task().equals(hint))) {
        return new Rejected(TaskRejection.TASK_NOT_ASSIGNED);
      }
      chosen = hint;
    } else {
      List<TaskId> distinct = usable.stream().map(TaskBinding::task).distinct().toList();
      if (distinct.size() != 1) {
        return new Rejected(TaskRejection.TASK_MISSING);
      }
      chosen = distinct.get(0);
    }

    Optional<TaskSnapshot> snapshot = trustedLookup.apply(chosen);
    if (snapshot.isEmpty() || !snapshot.get().tenant().equals(context.tenant())) {
      return new Rejected(TaskRejection.TASK_NOT_ASSIGNED);
    }
    TaskSnapshot task = snapshot.get();
    if (task.environment() != context.environment()) {
      return new Rejected(TaskRejection.TASK_ENVIRONMENT_MISMATCH);
    }
    if (!TaskLifecycle.permitsNewAgentEffects(task.state())
        || now.isBefore(task.notBefore())
        || !now.isBefore(task.expiresAt())) {
      return new Rejected(TaskRejection.TASK_NOT_ACTIVE);
    }
    return new Resolved(
        new TaskBindingRef(task.task(), task.contractVersion(), task.contractDigest()),
        task.lifecycleGeneration());
  }

  /**
   * Re-checks a previously bound task against its current trusted state (after approval latency and
   * at the executor immediately before dispatch). A signature or binding that was valid before a
   * pause or amendment is not enough.
   */
  public static Optional<TaskRejection> checkCurrent(
      TaskBindingRef bound, long boundGeneration, TaskSnapshot current, Instant now) {
    if (!bound.taskId().equals(current.task())) {
      return Optional.of(TaskRejection.TASK_NOT_ASSIGNED);
    }
    if (!TaskLifecycle.permitsNewAgentEffects(current.state())
        || now.isBefore(current.notBefore())
        || !now.isBefore(current.expiresAt())) {
      return Optional.of(TaskRejection.TASK_NOT_ACTIVE);
    }
    if (bound.contractVersion() != current.contractVersion()
        || !bound.contractDigest().equals(current.contractDigest())) {
      return Optional.of(TaskRejection.TASK_VERSION_STALE);
    }
    if (boundGeneration != current.lifecycleGeneration()) {
      return Optional.of(TaskRejection.TASK_GENERATION_STALE);
    }
    return Optional.empty();
  }
}
