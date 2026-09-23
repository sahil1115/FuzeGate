package dev.fuzegate.contracts.model;

/**
 * Reviewed task template identifier.
 *
 * @param value exact identifier value
 */
public record TemplateId(String value) implements Identifier {

  public TemplateId {
    Identifier.require(value, STANDARD, "template_id");
  }

  @Override
  public String toString() {
    return value;
  }
}
