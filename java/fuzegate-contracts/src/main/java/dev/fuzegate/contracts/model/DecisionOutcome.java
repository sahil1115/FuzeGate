package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.schema.WireEnum;

/** Policy decision outcome (Cedar allow/deny plus FuzeGate obligations). */
public enum DecisionOutcome implements WireEnum {
  ALLOW,
  DENY,
  REQUIRE_APPROVAL;
}
