package dev.fuzegate.broker.identity;

import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.RunId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.WorkloadId;
import dev.fuzegate.domain.task.TaskReferenceResolver.RunContext;

/**
 * The caller's context, derived from a verified workload token AND the trusted run registry. The
 * initiating principal and environment come only from the registry; request bodies never supply any
 * of these values (AT-ROOT-03).
 *
 * @param tenant tenant
 * @param workload workload
 * @param run run
 * @param principal initiating principal
 * @param environment run environment
 */
public record AuthenticatedRun(
    TenantId tenant,
    WorkloadId workload,
    RunId run,
    PrincipalId principal,
    Environment environment) {

  public RunContext context() {
    return new RunContext(tenant, workload, run, principal, environment);
  }
}
