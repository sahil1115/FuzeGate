package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.schema.WireEnum;

/** Deployment environment a task or binding is scoped to. */
public enum Environment implements WireEnum {
  SANDBOX,
  STAGING,
  PRODUCTION;
}
