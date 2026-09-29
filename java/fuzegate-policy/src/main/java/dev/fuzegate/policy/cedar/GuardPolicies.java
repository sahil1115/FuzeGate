package dev.fuzegate.policy.cedar;

import java.util.List;

/**
 * Platform guard policies appended to every bundle's policy set. They are forbids, so no permit in
 * a bundle can override them (Cedar forbid precedence). The Java decision point checks the same
 * facts first and denies with a precise reason; the guards are a second, independent layer inside
 * the engine, so a company policy such as {@code permit(principal, action, resource);} still cannot
 * allow an out-of-task, cross-tenant, unauthorized, delegated or risk-blocked request. Bundle
 * policy ids may not use the {@link #PREFIX}.
 */
public final class GuardPolicies {

  public static final String PREFIX = "fuzegate-guard-";

  /**
   * One guard.
   *
   * @param id policy id
   * @param text Cedar source
   */
  public record Guard(String id, String text) {}

  public static final List<Guard> ALL =
      List.of(
          new Guard(
              PREFIX + "task",
              """
              forbid (principal, action, resource)
              unless {
                context.task_facts.assigned &&
                context.task_facts.active &&
                context.task_facts.environment_matches &&
                context.task_facts.version_current &&
                context.task_facts.operation_allowed &&
                context.task_facts.resource_in_scope
              };"""),
          new Guard(
              PREFIX + "tenant",
              """
              forbid (principal, action, resource)
              unless {
                principal in context.tenant &&
                resource in context.tenant &&
                context.initiator in context.tenant &&
                context.task in context.tenant
              };"""),
          new Guard(
              PREFIX + "authority",
              """
              forbid (principal, action, resource)
              unless {
                context.initiator.active &&
                context.initiator.operations.contains(context.operation) &&
                principal.operations.contains(context.operation)
              };"""),
          new Guard(
              PREFIX + "environment",
              """
              forbid (principal, action, resource)
              unless { context.task.environment == context.environment };"""),
          new Guard(
              PREFIX + "delegation",
              """
              forbid (principal, action, resource)
              when { context.delegated };"""),
          new Guard(
              PREFIX + "risk",
              """
              forbid (principal, action, resource)
              when { context.risk_level == "BLOCK" };"""),
          new Guard(
              PREFIX + "capabilities",
              """
              forbid (principal, action, resource)
              when {
                context.capabilities.containsAny([
                  "READ_SECRET",
                  "WRITE_EXECUTABLE",
                  "MODIFY_SELF",
                  "SCHEDULE_EXECUTION",
                  "CHANGE_PRIVILEGE"
                ])
              };"""));

  private GuardPolicies() {}
}
