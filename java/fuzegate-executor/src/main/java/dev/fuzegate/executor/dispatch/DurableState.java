package dev.fuzegate.executor.dispatch;

import dev.fuzegate.contracts.action.Decision;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.PolicyRef;
import dev.fuzegate.contracts.task.TaskContract;
import dev.fuzegate.identity.grant.SignedGrant;
import java.time.Instant;
import java.util.Optional;

/**
 * One consistent read (a single repeatable-read snapshot) of every durable record an execution
 * envelope references, looked up by the ids the envelope names. Nothing here is taken from the
 * envelope: {@link ExecutionChecks} compares the two. Absent records are empty, never defaulted.
 *
 * @param dbNow the database clock at the snapshot
 * @param intent the execution intent record
 * @param action the action record
 * @param task the task's current lifecycle record
 * @param contract the stored contract version the envelope names
 * @param idempotency the action's committed idempotency record
 * @param reservation the reservation the envelope names
 * @param run the run of the action's identity
 * @param workloadActive the action's workload is registered and ACTIVE
 * @param bindingActive an unrevoked, unexpired task binding assigns the task to the workload/run
 * @param decision the latest decision recorded for the action
 * @param activePolicy the policy revision currently active for the tenant and task environment
 * @param grant the grant the envelope names
 * @param attempt the execution attempt with the intent's id
 * @param dispatchRecorded an executor dispatch is already recorded for the action
 */
record DurableState(
    Instant dbNow,
    Optional<IntentRow> intent,
    Optional<ActionRow> action,
    Optional<TaskRow> task,
    Optional<ContractRow> contract,
    Optional<IdempotencyRow> idempotency,
    Optional<ReservationRow> reservation,
    Optional<RunRow> run,
    boolean workloadActive,
    boolean bindingActive,
    Optional<Decision> decision,
    Optional<PolicyRef> activePolicy,
    Optional<GrantRow> grant,
    Optional<AttemptRow> attempt,
    boolean dispatchRecorded) {

  /** A task binding as the durable records store it. */
  record Binding(String taskId, long contractVersion, String contractDigest, long generation) {}

  record IntentRow(
      String intentId,
      String actionId,
      long attemptNumber,
      String tenant,
      Binding binding,
      String envelopeDigest,
      String reservationId,
      Optional<String> grantId,
      String providerKey,
      String canonicalBody) {}

  record ActionRow(
      String tenant,
      String operation,
      Optional<String> actionDigest,
      Optional<Binding> binding,
      String state,
      String requestDigest,
      String idempotencyKey) {}

  record TaskRow(String tenant, String lifecycleState, long currentVersion, long generation) {}

  /** A stored contract version; {@code contract} is empty when the stored body does not parse. */
  record ContractRow(String digest, Environment environment, Optional<TaskContract> contract) {}

  record IdempotencyRow(
      String tenant,
      String principal,
      String workload,
      String operation,
      String key,
      String requestDigest,
      String downstreamKey,
      boolean resendOpen) {}

  record ReservationRow(
      String actionId,
      String tenant,
      Binding binding,
      String state,
      boolean unexpired,
      String runId,
      String principal,
      String workload) {}

  record RunRow(
      String tenant,
      String workload,
      String principal,
      Environment environment,
      String status,
      boolean unexpired) {}

  record GrantRow(
      SignedGrant signed,
      String tenant,
      String actionId,
      Binding binding,
      String envelopeDigest,
      String executorId,
      Optional<String> consumedBy,
      boolean revoked,
      Optional<String> approvalStatus) {}

  record AttemptRow(
      String attemptId,
      String grantId,
      String executorId,
      String actionId,
      long attemptNumber,
      Binding binding,
      String envelopeDigest) {}
}
