"""Values mirrored from the Java-owned broker contract (contracts/openapi, contracts/schemas/v1).

The Java services are the authority. These constants only let the SDK build well-formed requests
and read answers strictly; the SDK contract tests fail if any of them drifts from the exported
schemas. Nothing here is a policy decision.
"""

import re
from typing import Final

PROPOSAL_VERSION: Final = "fuzegate.action-proposal.v1"
STATUS_VERSION: Final = "fuzegate.action-status.v1"
ERROR_VERSION: Final = "fuzegate.error.v1"
READ_RESULT_VERSION: Final = "fuzegate.support-read-result.v1"
READ_DATA_VERSION: Final = "fuzegate.support-read-data.v1"
ASSIGNED_TASKS_VERSION: Final = "fuzegate.assigned-tasks.v1"

#: Workload identity the broker accepts (TokenProfile.workload): audience, type and lifetime.
BROKER_AUDIENCE: Final = "fuzegate-broker"
WORKLOAD_TOKEN_TYPE: Final = "fuzegate-workload+jwt"  # noqa: S105 - a JWT "typ", not a secret
WORKLOAD_MAX_LIFETIME_SECONDS: Final = 15 * 60

#: Untrusted-input parse limit of the broker (ParseLimits.UNTRUSTED_INPUT) and of its answers.
MAX_DOCUMENT_BYTES: Final = 262_144

IDENTIFIER: Final = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,62}[A-Za-z0-9])?")
IDEMPOTENCY_KEY: Final = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?")
SLOT_NAME: Final = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,30}[A-Za-z0-9])?")
REASON_CODE: Final = re.compile(r"[A-Z][A-Z0-9_]{1,63}")
CURRENCY: Final = re.compile(r"[A-Z]{3}")
MAX_SAFE_INTEGER: Final = 9_007_199_254_740_991
MAX_RATIONALE: Final = 4000
MAX_SLOT_TEXT: Final = 2000
MAX_SLOTS: Final = 8

OPERATIONS: Final = ("support.read", "refund.create", "customer.reply")
STATE_CHANGING: Final = frozenset({"refund.create", "customer.reply"})

REFUND_REASONS: Final = ("DAMAGED", "NOT_DELIVERED", "DUPLICATE_CHARGE", "GOODWILL")
REPLY_TEMPLATES: Final = ("refund_confirmation.v1", "status_update.v1", "request_info.v1")
READ_FIELDS: Final = (
    "ticket.summary",
    "ticket.messages",
    "order.status",
    "order.items",
    "order.refundable_remaining",
    "customer.display_name",
    "customer.display_name_ref",
    "order.payment_instrument_ref",
)

ACTION_STATES: Final = (
    "PROPOSED",
    "VALIDATED",
    "DENIED",
    "AWAITING_APPROVAL",
    "READY",
    "RESERVED",
    "INTENT_COMMITTED",
    "DISPATCHING",
    "SUCCEEDED",
    "FAILED_NO_EFFECT",
    "UNKNOWN",
    "CANCEL_REQUESTED",
    "CANCELLED",
    "RECONCILED",
)
RELEASE_STATUSES: Final = ("NOT_APPLICABLE", "PENDING", "RELEASED", "WITHHELD")
STATUS_REASONS: Final = (
    "APPROVAL_PENDING",
    "ACTION_DENIED",
    "ACTION_CANCELLED",
    "NO_EFFECT",
    "OUTCOME_UNKNOWN",
    "RESPONSE_WITHHELD",
)
TASK_STATES: Final = ("DRAFT", "ACTIVE", "PAUSED", "COMPLETED", "EXPIRED", "REVOKED")
ENVIRONMENTS: Final = ("SANDBOX", "STAGING", "PRODUCTION")

#: States after which the recorded outcome no longer changes (UNKNOWN is not one of them).
SETTLED_STATES: Final = frozenset(
    {"SUCCEEDED", "FAILED_NO_EFFECT", "DENIED", "CANCELLED", "RECONCILED"}
)

#: Agent-facing codes that are task-specific (403, AgentErrorCode.Category.TASK).
TASK_CODES: Final = (
    "TASK_UNAVAILABLE",
    "TASK_NOT_ACTIVE",
    "TASK_ENVIRONMENT_MISMATCH",
    "TASK_STATE_CHANGED",
    "TASK_SCOPE_VIOLATION",
    "TASK_LIMIT_EXCEEDED",
)

#: Members each answer may carry. Anything else (a grant, an approver, a credential) is refused.
STATUS_MEMBERS: Final = frozenset(
    {"schema_version", "action_id", "state", "release_status", "reason_code", "result"}
)
ERROR_MEMBERS: Final = frozenset({"schema_version", "error_code", "path", "request_id"})
READ_RESULT_MEMBERS: Final = frozenset(
    {"schema_version", "request_id", "access_record_id", "task_id", "result"}
)
READ_DATA_MEMBERS: Final = frozenset(
    {"schema_version", "resource_kind", "resource_id", "content_label", "data_classes", "fields"}
)
READ_DATA_FIELDS: Final = frozenset(
    {
        "ticket_summary",
        "ticket_messages",
        "order_status",
        "order_items",
        "refundable_remaining",
        "customer_display_name",
        "customer_display_name_ref",
        "payment_instrument_ref",
    }
)
REFUND_RESULT_MEMBERS: Final = frozenset({"refund_reference", "amount"})
MONEY_MEMBERS: Final = frozenset({"minor_units", "currency"})
TASK_STATUS_MEMBERS: Final = frozenset(
    {"task_id", "state", "contract_version", "environment", "expires_at", "accepts_actions"}
)
