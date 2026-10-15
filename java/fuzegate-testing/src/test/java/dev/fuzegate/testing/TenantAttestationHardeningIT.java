package dev.fuzegate.testing;

import static dev.fuzegate.testing.LocalTenantWorld.ISSUER;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.fuzegate.platform.tenant.LocalTenantRegistry;
import dev.fuzegate.platform.tenant.LocalTenantRegistry.AttestorIdentity;
import dev.fuzegate.platform.tenant.LocalTenantRegistry.Binding;
import dev.fuzegate.platform.tenant.LocalTenantRegistry.BindingKind;
import dev.fuzegate.platform.tenant.LocalTenantRegistry.Evidence;
import dev.fuzegate.platform.tenant.LocalTenantRegistry.EvidenceKind;
import dev.fuzegate.platform.tenant.LocalTenantRegistry.HumanRole;
import dev.fuzegate.platform.tenant.LocalTenantRegistry.Mode;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * V20 provisional ENV-LOCAL attestation hardening (ADR-0025). The regressions AT-TENANT-06..10 were
 * first run red against V19; this is their hardened-API form. Everything here is synthetic DEV/CI
 * evidence and proves nothing about an external provider.
 */
class TenantAttestationHardeningIT {
  private static final Mode ENTERPRISE = Mode.ENTERPRISE_CUSTOMER_OPERATED;
  private final LocalTenantWorld world;

  TenantAttestationHardeningIT() throws SQLException {
    world = new LocalTenantWorld("fuzegate_tenant_attestation", true);
  }

  private Map<BindingKind, Binding> registerAndBind(String tenant) throws SQLException {
    world.register(tenant, "cell-" + tenant, ENTERPRISE);
    return world.bindAll(tenant, ENTERPRISE, 1);
  }

  private boolean admitted(String tenant) throws SQLException {
    return world.admitted(tenant, "cell-" + tenant);
  }

  @Test
  @Tag("AT-TENANT-06")
  void freeTextVerifierCannotAdmit() throws SQLException {
    Map<BindingKind, Binding> bindings = registerAndBind("free-text");
    world.human("free-text", "mapped-not-enrolled");
    try (Connection attestor = world.connect(DbRole.TENANT_ATTESTOR)) {
      for (AttestorIdentity claimed :
          new AttestorIdentity[] {
            new AttestorIdentity(ISSUER, "anyone-at-all"),
            new AttestorIdentity(ISSUER, "mapped-not-enrolled")
          }) {
        assertThatThrownBy(
                () ->
                    LocalTenantRegistry.verifyBinding(
                        attestor,
                        claimed,
                        bindings.get(BindingKind.CREDENTIALS),
                        LocalTenantWorld.evidence("free-text")))
            .isInstanceOf(SQLException.class);
        assertThat(LocalTenantRegistry.activate(attestor, claimed, "free-text")).isFalse();
      }
    }
    assertThatThrownBy(
            () ->
                world.owner(
                    "SELECT fuzegate.local_enroll_attestor('free-text', ?, 'unmapped')", ISSUER))
        .isInstanceOf(SQLException.class);
    assertThat(admitted("free-text")).isFalse();
  }

  @Test
  @Tag("AT-TENANT-07")
  void attestationWithoutEvidenceOrExpiryIsRefused() throws SQLException {
    Map<BindingKind, Binding> bindings = registerAndBind("no-evidence");
    AttestorIdentity a = world.attestor("no-evidence");
    Binding credentials = bindings.get(BindingKind.CREDENTIALS);
    try (Connection attestor = world.connect(DbRole.TENANT_ATTESTOR)) {
      try (PreparedStatement s =
          attestor.prepareStatement(
              "INSERT INTO fuzegate.local_tenant_binding_attestations"
                  + " (tenant_id, configuration_version, kind, verifier)"
                  + " VALUES ('no-evidence', 1, 'CREDENTIALS', 'local-verifier')")) {
        assertThatThrownBy(s::executeUpdate).isInstanceOf(SQLException.class);
      }
      String digest = LocalTenantWorld.sha256("x");
      assertThatThrownBy(
              () ->
                  new Evidence(EvidenceKind.SYNTHETIC_FIXTURE, "synthetic:x", null, Instant.now()))
          .isInstanceOf(IllegalArgumentException.class);
      assertThatThrownBy(
              () ->
                  new Evidence(
                      EvidenceKind.SYNTHETIC_FIXTURE, "https://real", digest, Instant.now()))
          .isInstanceOf(IllegalArgumentException.class);
      assertThatThrownBy(
              () -> new Evidence(EvidenceKind.SYNTHETIC_FIXTURE, "synthetic:x", digest, null))
          .isInstanceOf(NullPointerException.class);
      for (Duration validity : new Duration[] {Duration.ofMinutes(-1), Duration.ofDays(31)}) {
        assertThatThrownBy(
                () ->
                    LocalTenantRegistry.verifyBinding(
                        attestor, a, credentials, LocalTenantWorld.evidence("x", validity)))
            .isInstanceOf(SQLException.class);
      }
      Evidence provider =
          new Evidence(
              EvidenceKind.PROVIDER_VERIFIED,
              "synthetic:x",
              digest,
              Instant.now().plusSeconds(600));
      assertThatThrownBy(
              () -> LocalTenantRegistry.verifyBinding(attestor, a, credentials, provider))
          .isInstanceOfSatisfying(
              SQLException.class, e -> assertThat(e.getSQLState()).isEqualTo("0A000"));
    }
    assertThat(admitted("no-evidence")).isFalse();
  }

  @Test
  @Tag("AT-TENANT-08")
  void unverifiedOrSelfAttestingProvisionerDenies() throws SQLException {
    world.human("unverified-prov", "unverified-prov-owner");
    try (Connection provisioner = world.connect(DbRole.TENANT_PROVISIONER)) {
      LocalTenantRegistry.register(
          provisioner,
          new LocalTenantRegistry.Registration(
              1,
              1,
              "unverified-prov",
              ENTERPRISE,
              "cell-unverified-prov",
              ISSUER,
              "unverified-prov-owner",
              LocalTenantRegistry.SponsorRole.CUSTOMER_SECURITY_ADMIN));
      assertThatThrownBy(
              () ->
                  LocalTenantRegistry.recordProvisioner(
                      provisioner, "unverified-prov", ISSUER, "nobody-mapped"))
          .isInstanceOf(SQLException.class);
    }

    registerAndBind("self-attested");
    for (String self : new String[] {"self-attested-provisioner", "self-attested-owner"}) {
      assertThatThrownBy(
              () ->
                  world.owner(
                      "SELECT fuzegate.local_enroll_attestor('self-attested', ?, ?)", ISSUER, self))
          .isInstanceOf(SQLException.class);
    }
    world.human("self-attested", "approver");
    world.owner(
        "INSERT INTO fuzegate.control_roles (tenant_id, principal_id, role, operation)"
            + " VALUES ('self-attested', 'approver', 'ACTION_APPROVER', 'refund.create')");
    assertThatThrownBy(
            () ->
                world.owner(
                    "SELECT fuzegate.local_enroll_attestor('self-attested', ?, 'approver')",
                    ISSUER))
        .isInstanceOf(SQLException.class);
    AttestorIdentity a = world.attestor("self-attested");
    try (Connection attestor = world.connect(DbRole.TENANT_ATTESTOR)) {
      assertThatThrownBy(
              () ->
                  LocalTenantRegistry.verifyHuman(
                      attestor,
                      a,
                      "self-attested",
                      ISSUER,
                      "self-attested-attestor",
                      HumanRole.CUSTOMER_SECURITY_ADMIN,
                      LocalTenantWorld.evidence("self")))
          .isInstanceOf(SQLException.class);
    }
    assertThat(admitted("self-attested")).isFalse();

    // A verified attestor that later gains an approval role stops counting on the next read.
    world.complete("role-drift", "cell-role-drift", ENTERPRISE);
    assertThat(world.admitted("role-drift", "cell-role-drift")).isTrue();
    world.owner(
        "INSERT INTO fuzegate.control_roles (tenant_id, principal_id, role, operation)"
            + " VALUES ('role-drift', 'role-drift-attestor', 'TASK_ACTIVATOR', '-')");
    assertThat(world.admitted("role-drift", "cell-role-drift")).isFalse();
  }

  @Test
  @Tag("AT-TENANT-09")
  void revokedOrExpiredAttestationDenies() throws SQLException, InterruptedException {
    Map<BindingKind, Long> ids = world.complete("revoked", "cell-revoked", ENTERPRISE);
    assertThat(admitted("revoked")).isTrue();
    AttestorIdentity a = new AttestorIdentity(ISSUER, "revoked-attestor");
    try (Connection attestor = world.connect(DbRole.TENANT_ATTESTOR)) {
      assertThat(
              LocalTenantRegistry.revokeVerification(
                  attestor, a, ids.get(BindingKind.EVIDENCE_WITNESS)))
          .isTrue();
    }
    assertThat(admitted("revoked")).isFalse();

    world.complete("attestor-revoked", "cell-attestor-revoked", ENTERPRISE);
    assertThat(admitted("attestor-revoked")).isTrue();
    world.owner(
        "SELECT fuzegate.local_revoke_attestor('attestor-revoked', ?, 'attestor-revoked-attestor')",
        ISSUER);
    assertThat(admitted("attestor-revoked")).isFalse();

    world.register("expiring", "cell-expiring", ENTERPRISE);
    AttestorIdentity e = world.attestor("expiring");
    Map<BindingKind, Binding> bindings = world.bindAll("expiring", ENTERPRISE, 1);
    Binding witness = bindings.remove(BindingKind.EVIDENCE_WITNESS);
    world.verifyAll(e, bindings);
    world.verifySponsor(e, "expiring", ENTERPRISE);
    try (Connection attestor = world.connect(DbRole.TENANT_ATTESTOR)) {
      LocalTenantRegistry.verifyBinding(
          attestor, e, witness, LocalTenantWorld.evidence("short", Duration.ofSeconds(3)));
      assertThat(LocalTenantRegistry.activate(attestor, e, "expiring")).isTrue();
    }
    assertThat(admitted("expiring")).isTrue();
    Thread.sleep(4_000);
    assertThat(admitted("expiring")).isFalse();
  }

  @Test
  @Tag("AT-TENANT-10")
  void attestationIsNotReusedAfterConfigurationChange() throws SQLException {
    world.complete("amended", "cell-amended", ENTERPRISE);
    assertThat(admitted("amended")).isTrue();
    int version;
    try (Connection provisioner = world.connect(DbRole.TENANT_PROVISIONER)) {
      version = LocalTenantRegistry.amendConfiguration(provisioner, "amended");
    }
    assertThat(version).isEqualTo(2);
    assertThat(admitted("amended")).isFalse();

    AttestorIdentity a = new AttestorIdentity(ISSUER, "amended-attestor");
    Binding oldWitness =
        LocalTenantWorld.binding("amended", ENTERPRISE, 1, BindingKind.EVIDENCE_WITNESS);
    try (Connection attestor = world.connect(DbRole.TENANT_ATTESTOR);
        Connection provisioner = world.connect(DbRole.TENANT_PROVISIONER)) {
      assertThatThrownBy(
              () ->
                  LocalTenantRegistry.verifyBinding(
                      attestor, a, oldWitness, LocalTenantWorld.evidence("old")))
          .isInstanceOf(SQLException.class);
      assertThatThrownBy(() -> LocalTenantRegistry.bind(provisioner, oldWitness))
          .isInstanceOf(SQLException.class);
    }
    Map<BindingKind, Binding> v2 = world.bindAll("amended", ENTERPRISE, 2);
    Binding stale = LocalTenantWorld.binding("amended", ENTERPRISE, 2, BindingKind.RETENTION);
    Binding changed =
        new Binding(
            1,
            2,
            "amended",
            ENTERPRISE,
            BindingKind.RETENTION,
            stale.providerId(),
            stale.custodianId(),
            "https://other.invalid/retention");
    try (Connection attestor = world.connect(DbRole.TENANT_ATTESTOR)) {
      assertThatThrownBy(
              () ->
                  LocalTenantRegistry.verifyBinding(
                      attestor, a, changed, LocalTenantWorld.evidence("changed")))
          .isInstanceOf(SQLException.class);
    }
    assertThat(admitted("amended")).isFalse();
    world.verifyAll(a, v2);
    assertThat(admitted("amended")).isTrue();
  }

  @Test
  @Tag("AT-TENANT-11")
  void syntheticAttestationOnlyInDevOrCi() throws SQLException {
    LocalTenantWorld production = new LocalTenantWorld("fuzegate_tenant_no_environment", false);
    production.register("no-env", "cell-no-env", ENTERPRISE);
    production.bindAll("no-env", ENTERPRISE, 1);
    production.human("no-env", "no-env-attestor");
    assertThatThrownBy(() -> production.attestor("no-env")).isInstanceOf(SQLException.class);
    assertThat(production.admitted("no-env", "cell-no-env")).isFalse();
    assertThatThrownBy(
            () ->
                production.owner(
                    "INSERT INTO fuzegate.local_attestation_environment (environment)"
                        + " VALUES ('PRODUCTION')"))
        .isInstanceOf(SQLException.class);

    try (Connection c = production.connect(DbRole.MIGRATOR);
        PreparedStatement s =
            c.prepareStatement(
                "SELECT count(*) FROM fuzegate.flyway_schema_history"
                    + " WHERE version = '20' AND success")) {
      try (ResultSet rows = s.executeQuery()) {
        rows.next();
        assertThat(rows.getInt(1)).isEqualTo(1);
      }
    }
    System.out.println(
        "LOADED LocalTenantRegistry from "
            + LocalTenantRegistry.class.getProtectionDomain().getCodeSource().getLocation());
  }
}
