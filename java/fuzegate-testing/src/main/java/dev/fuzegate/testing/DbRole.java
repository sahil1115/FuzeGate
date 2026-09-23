package dev.fuzegate.testing;

/** Database login roles created by {@code db/bootstrap/roles.sql}. */
public enum DbRole {
  MIGRATOR("fuzegate_migrator"),
  BROKER("fuzegate_broker"),
  EXECUTOR("fuzegate_executor"),
  SUPERVISOR("fuzegate_supervisor");

  private final String roleName;

  DbRole(String roleName) {
    this.roleName = roleName;
  }

  public String roleName() {
    return roleName;
  }
}
