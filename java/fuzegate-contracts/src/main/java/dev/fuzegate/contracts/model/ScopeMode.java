package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.schema.WireEnum;

/** How a task resource scope entry is expressed. */
public enum ScopeMode implements WireEnum {
  EXACT,
  SELECTOR;
}
