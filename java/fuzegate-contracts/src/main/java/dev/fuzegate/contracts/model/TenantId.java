package dev.fuzegate.contracts.model;

/**
 * Tenant (customer organization) identifier; always derived from verified infrastructure.
 *
 * @param value exact identifier value
 */
public record TenantId(String value) implements Identifier {

  public TenantId {
    Identifier.require(value, STANDARD, "tenant_id");
  }

  @Override
  public String toString() {
    return value;
  }
}
