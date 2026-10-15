package dev.fuzegate.testing;

/** Database login roles created by {@code db/bootstrap/roles.sql}. */
public enum DbRole {
  MIGRATOR("fuzegate_migrator"),
  BROKER("fuzegate_broker"),
  EXECUTOR("fuzegate_executor"),
  SUPERVISOR("fuzegate_supervisor"),
  CONTROL("fuzegate_control"),
  /** Evidence exporter (Phase 14): reads the journal and records signed checkpoints. */
  EVIDENCE("fuzegate_evidence"),
  /** Reviewed evidence-payload erasure workflow (Phase 14). */
  PRIVACY("fuzegate_privacy"),
  TENANT_PROVISIONER("fuzegate_tenant_provisioner"),
  TENANT_ATTESTOR("fuzegate_tenant_attestor");

  private final String roleName;

  DbRole(String roleName) {
    this.roleName = roleName;
  }

  public String roleName() {
    return roleName;
  }
}
