package dev.fuzegate.domain.idempotency;

import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.IdempotencyKey;
import dev.fuzegate.contracts.model.Operation;
import dev.fuzegate.contracts.model.PrincipalId;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.WorkloadId;

/**
 * Scope of a caller idempotency key: tenant plus the trusted action identity (initiating principal,
 * workload, operation). Identity comes from verified infrastructure, never from the request, so two
 * workloads can never collide on, or learn about, each other's keys. The run is deliberately not
 * part of the scope: a restarted agent (new run) retrying the same key gets the same operation.
 *
 * @param tenant tenant
 * @param principal initiating principal
 * @param workload verified workload
 * @param operation operation
 * @param key caller idempotency key
 */
public record IdempotencyScope(
    TenantId tenant,
    PrincipalId principal,
    WorkloadId workload,
    Operation operation,
    IdempotencyKey key) {

  public IdempotencyScope {
    Checks.present(tenant, "tenant_id");
    Checks.present(principal, "principal_id");
    Checks.present(workload, "workload_id");
    Checks.present(operation, "operation");
    Checks.present(key, "idempotency_key");
  }
}
