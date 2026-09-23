package dev.fuzegate.contracts.model;

import dev.fuzegate.contracts.schema.WireEnum;

/** How a task contract version was authored (provenance). */
public enum CreationChannel implements WireEnum {
  TRUSTED_WORKFLOW,
  AUTHORIZED_HUMAN,
  MODEL_DRAFT;
}
