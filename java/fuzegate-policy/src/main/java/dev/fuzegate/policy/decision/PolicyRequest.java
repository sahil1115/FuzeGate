package dev.fuzegate.policy.decision;

import dev.fuzegate.contracts.model.AdapterId;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.domain.task.TaskReferenceResolver.RunContext;
import java.time.Instant;
import java.util.List;

/**
 * Everything the decision point needs, all from trusted sources: the authenticated run, the trusted
 * adapter and operation, the target's trusted facts, the task state, the principal/workload/
 * delegation authority and trusted risk signals. There is deliberately no member for a caller's
 * capability, risk, mode, policy profile, approval or task-state claim.
 *
 * @param run authenticated run (tenant, workload, run, principal and environment from registries)
 * @param adapter trusted adapter
 * @param operation operation
 * @param target target with trusted facts
 * @param task task state
 * @param authority principal, workload and delegation authority
 * @param risk trusted risk signals (may be empty; a missing classifier adds nothing)
 * @param now trusted time
 */
public record PolicyRequest(
    RunContext run,
    AdapterId adapter,
    Operation operation,
    Target target,
    TaskState task,
    Authority authority,
    List<RiskSignal> risk,
    Instant now) {

  public PolicyRequest {
    Checks.present(run, "run");
    Checks.present(adapter, "adapter");
    Checks.present(operation, "operation");
    Checks.present(target, "target");
    Checks.present(task, "task");
    Checks.present(authority, "authority");
    risk = List.copyOf(Checks.present(risk, "risk"));
    Checks.present(now, "now");
  }

  public RiskLevel riskLevel() {
    return risk.stream().map(RiskSignal::level).reduce(RiskLevel.NONE, RiskLevel::max);
  }
}
