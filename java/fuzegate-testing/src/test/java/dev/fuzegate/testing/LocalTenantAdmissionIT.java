package dev.fuzegate.testing;

import static dev.fuzegate.testing.LocalTenantWorld.ISSUER;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.platform.tenant.LocalTenantRegistry;
import dev.fuzegate.platform.tenant.LocalTenantRegistry.AttestorIdentity;
import dev.fuzegate.platform.tenant.LocalTenantRegistry.Binding;
import dev.fuzegate.platform.tenant.LocalTenantRegistry.BindingKind;
import dev.fuzegate.platform.tenant.LocalTenantRegistry.HumanRole;
import dev.fuzegate.platform.tenant.LocalTenantRegistry.Mode;
import dev.fuzegate.platform.tenant.LocalTenantRegistry.Registration;
import dev.fuzegate.platform.tenant.LocalTenantRegistry.SponsorRole;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.Map;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/** Disposable real-PostgreSQL evidence for provisional ENV-LOCAL admission only (ADR-0025). */
class LocalTenantAdmissionIT {
  private final LocalTenantWorld world;

  LocalTenantAdmissionIT() throws SQLException {
    world = new LocalTenantWorld("fuzegate_tenant_admission", true);
  }

  @Test
  @Tag("AT-TENANT-01")
  void completeModeBoundTenantAdmitsAtItsHome() throws SQLException {
    world.complete("allowed-enterprise", "cell-enterprise", Mode.ENTERPRISE_CUSTOMER_OPERATED);
    world.complete("allowed-individual", "cell-individual", Mode.MANAGED_INDIVIDUAL);
    assertThat(world.admitted("allowed-enterprise", "cell-enterprise")).isTrue();
    assertThat(world.admitted("allowed-individual", "cell-individual")).isTrue();
  }

  @Test
  @Tag("AT-TENANT-02")
  void crossTenantAndWrongHomeDeny() throws SQLException {
    world.complete("tenant-a", "cell-a", Mode.ENTERPRISE_CUSTOMER_OPERATED);
    world.complete("tenant-b", "cell-b", Mode.MANAGED_INDIVIDUAL);
    assertThat(world.admitted("tenant-a", "cell-b")).isFalse();
    assertThat(world.admitted("tenant-b", "cell-a")).isFalse();
    assertThat(world.admitted("missing-tenant", "cell-a")).isFalse();
    assertThatThrownBy(() -> world.register("tenant-c", "cell-b", Mode.MANAGED_INDIVIDUAL))
        .isInstanceOf(SQLException.class);
  }

  @Test
  @Tag("AT-TENANT-03")
  void missingOrUnverifiedCustodyNeverActivates() throws SQLException {
    world.register("incomplete", "cell-incomplete", Mode.MANAGED_INDIVIDUAL);
    AttestorIdentity a = world.attestor("incomplete");
    world.verifySponsor(a, "incomplete", Mode.MANAGED_INDIVIDUAL);
    Map<BindingKind, Binding> bindings = world.bindAll("incomplete", Mode.MANAGED_INDIVIDUAL, 1);
    bindings.remove(BindingKind.EVIDENCE_WITNESS);
    world.verifyAll(a, bindings);
    try (Connection attestor = world.connect(DbRole.TENANT_ATTESTOR)) {
      assertThat(LocalTenantRegistry.activate(attestor, a, "incomplete")).isFalse();
    }
    assertThat(world.admitted("incomplete", "cell-incomplete")).isFalse();
  }

  @Test
  @Tag("AT-TENANT-04")
  void individualOwnerCannotSelfSupplyIndependentApproval() throws SQLException {
    world.complete("solo", "cell-solo", Mode.MANAGED_INDIVIDUAL);
    try (Connection broker = world.connect(DbRole.BROKER)) {
      assertThat(
              LocalTenantRegistry.independentApproverEligible(
                  broker, "solo", ISSUER, "solo-owner", ISSUER, "solo-owner"))
          .isFalse();
      assertThat(
              LocalTenantRegistry.independentApproverEligible(
                  broker, "solo", ISSUER, "solo-owner", ISSUER, "unverified-other"))
          .isFalse();
    }
    world.human("solo", "verified-other");
    try (Connection attestor = world.connect(DbRole.TENANT_ATTESTOR)) {
      LocalTenantRegistry.verifyHuman(
          attestor,
          new AttestorIdentity(ISSUER, "solo-attestor"),
          "solo",
          ISSUER,
          "verified-other",
          HumanRole.SECOND_APPROVER,
          LocalTenantWorld.evidence("solo/second"));
    }
    try (Connection broker = world.connect(DbRole.BROKER)) {
      assertThat(
              LocalTenantRegistry.independentApproverEligible(
                  broker, "solo", ISSUER, "solo-owner", ISSUER, "verified-other"))
          .isTrue();
      assertThat(
              LocalTenantRegistry.independentApproverEligible(
                  broker, "solo", ISSUER, "unverified-initiator", ISSUER, "verified-other"))
          .isFalse();
    }
  }

  @Test
  @Tag("AT-TENANT-05")
  void roleSeparationAndUnavailableSourceDeny() throws SQLException {
    world.register("separated", "cell-separated", Mode.ENTERPRISE_CUSTOMER_OPERATED);
    AttestorIdentity a = world.attestor("separated");
    try (Connection broker = world.connect(DbRole.BROKER);
        Connection provisioner = world.connect(DbRole.TENANT_PROVISIONER)) {
      assertThatThrownBy(
              () ->
                  LocalTenantRegistry.bind(
                      provisioner,
                      LocalTenantWorld.binding(
                          "separated", Mode.MANAGED_INDIVIDUAL, 1, BindingKind.CREDENTIALS)))
          .isInstanceOf(SQLException.class);
      assertThatThrownBy(
              () ->
                  LocalTenantRegistry.register(
                      broker,
                      new Registration(
                          1,
                          1,
                          "agent-made",
                          Mode.MANAGED_INDIVIDUAL,
                          "agent-cell",
                          ISSUER,
                          "agent",
                          SponsorRole.ACCOUNT_OWNER)))
          .isInstanceOf(SQLException.class);
      assertThatThrownBy(
              () ->
                  LocalTenantRegistry.verifyHuman(
                      provisioner,
                      a,
                      "separated",
                      ISSUER,
                      "separated-owner",
                      HumanRole.CUSTOMER_SECURITY_ADMIN,
                      LocalTenantWorld.evidence("separated/sponsor")))
          .isInstanceOf(SQLException.class);
      assertThatThrownBy(
              () ->
                  LocalTenantRegistry.verifyHuman(
                      broker,
                      a,
                      "separated",
                      ISSUER,
                      "separated-owner",
                      HumanRole.CUSTOMER_SECURITY_ADMIN,
                      LocalTenantWorld.evidence("separated/sponsor")))
          .isInstanceOf(SQLException.class);
      assertThatThrownBy(() -> LocalTenantRegistry.enrollAttestor(provisioner, "separated", a))
          .isInstanceOf(SQLException.class);
      assertThat(LocalTenantRegistry.admitted(null, "separated", "cell-separated")).isFalse();
      assertThat(LocalTenantRegistry.admitted(broker, "separated", "cell-separated")).isFalse();
    }
  }
}
