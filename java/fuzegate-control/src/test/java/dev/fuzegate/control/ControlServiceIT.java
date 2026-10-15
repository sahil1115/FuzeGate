package dev.fuzegate.control;

import dev.fuzegate.testing.AbstractServiceSmokeIT;
import dev.fuzegate.testing.DbRole;
import java.util.Set;

/**
 * Health, readiness and the exact route inventory of the control plane (AT-MED-03): no proxy, SQL,
 * shell, MCP or dispatch route, and never execution-ready.
 */
class ControlServiceIT extends AbstractServiceSmokeIT {

  @Override
  protected Class<?> applicationClass() {
    return ControlApplication.class;
  }

  @Override
  protected DbRole databaseRole() {
    return DbRole.CONTROL;
  }

  @Override
  protected Set<String> expectedRoutes() {
    return Set.of(
        "/error",
        "/control/v1/approvals",
        "/control/v1/approvals/{approvalId}",
        "/control/v1/approvals/{approvalId}/decision",
        "/control/v1/approvals/{approvalId}/cancellation",
        "/control/v1/task-drafts",
        "/control/v1/task-drafts/{draftId}/clarification",
        "/control/v1/tasks/{taskId}/impact",
        "/control/v1/tasks/{taskId}/activation-review",
        "/control/v1/tasks/{taskId}/lifecycle",
        "/control/v1/tasks/{taskId}/changes",
        "/control/v1/task-changes/{changeId}",
        "/control/v1/task-changes/{changeId}/review",
        "/control/v1/task-changes/{changeId}/publication",
        "/control/v1/workflow/task-instances",
        "/internal/v1/approval-requests",
        // Phase 12: reply approvals (same broker service token) and declassification (humans).
        "/internal/v1/reply-approval-requests",
        "/control/v1/declassifications",
        "/control/v1/declassifications/{declassificationId}/revocation",
        // Phase 13: the console session gateway (same services; no proxy, override or kill route).
        "/console/v1/session",
        "/console/v1/session/logout",
        "/console/v1/approvals",
        "/console/v1/approvals/{approvalId}",
        "/console/v1/approvals/{approvalId}/decision",
        "/console/v1/actions",
        "/console/v1/actions/{actionId}",
        "/console/v1/coverage",
        "/console/v1/tenant-containment",
        "/console/v1/tasks",
        "/console/v1/tasks/{taskId}",
        "/console/v1/tasks/{taskId}/impact",
        "/console/v1/tasks/{taskId}/activation-review",
        "/console/v1/tasks/{taskId}/lifecycle",
        "/console/v1/tasks/{taskId}/changes",
        "/console/v1/task-changes/{changeId}",
        "/console/v1/task-changes/{changeId}/review",
        "/console/v1/task-changes/{changeId}/publication",
        "/console/v1/task-templates",
        "/console/v1/task-drafts",
        "/console/v1/task-drafts/{draftId}/clarification");
  }
}
