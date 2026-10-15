package dev.fuzegate.testing;

import static org.assertj.core.api.Assertions.assertThat;

import dev.fuzegate.platform.tenant.LocalTenantRegistry;
import dev.fuzegate.platform.tenant.LocalTenantRegistry.AttestorIdentity;
import dev.fuzegate.platform.tenant.LocalTenantRegistry.Binding;
import dev.fuzegate.platform.tenant.LocalTenantRegistry.BindingKind;
import dev.fuzegate.platform.tenant.LocalTenantRegistry.Evidence;
import dev.fuzegate.platform.tenant.LocalTenantRegistry.EvidenceKind;
import dev.fuzegate.platform.tenant.LocalTenantRegistry.HumanRole;
import dev.fuzegate.platform.tenant.LocalTenantRegistry.Mode;
import dev.fuzegate.platform.tenant.LocalTenantRegistry.Registration;
import dev.fuzegate.platform.tenant.LocalTenantRegistry.SponsorRole;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.EnumMap;
import java.util.HexFormat;
import java.util.Map;

/** Private synthetic fixtures for the provisional ENV-LOCAL tenant admission tests (ADR-0025). */
final class LocalTenantWorld {
  static final String ISSUER = "https://synthetic-idp.invalid/";

  private final PostgresFixture db = PostgresFixture.shared();
  private final String database;

  /**
   * @param name disposable database name
   * @param ciEnvironment whether the schema owner records the trusted CI environment fact
   */
  LocalTenantWorld(String name, boolean ciEnvironment) throws SQLException {
    database = db.migratedDatabase(name);
    if (ciEnvironment) {
      owner(
          "INSERT INTO fuzegate.local_attestation_environment (environment) VALUES ('CI')"
              + " ON CONFLICT DO NOTHING");
    }
  }

  Connection connect(DbRole role) throws SQLException {
    return db.connect(role, database);
  }

  /** Schema-owner statement (trusted deployment administration in this local fixture). */
  void owner(String sql, String... args) throws SQLException {
    try (Connection c = connect(DbRole.MIGRATOR);
        PreparedStatement s = c.prepareStatement(sql)) {
      for (int i = 0; i < args.length; i++) {
        s.setString(i + 1, args[i]);
      }
      s.execute();
    }
  }

  /** Maps a synthetic verified login to an ACTIVE principal of the tenant. */
  void human(String tenant, String subject) throws SQLException {
    owner(
        "INSERT INTO fuzegate.principals (tenant_id, principal_id, status) VALUES (?, ?, 'ACTIVE')"
            + " ON CONFLICT DO NOTHING",
        tenant,
        subject);
    owner(
        "INSERT INTO fuzegate.human_identities (issuer, subject, tenant_id, principal_id, status)"
            + " VALUES (?, ?, ?, ?, 'ACTIVE') ON CONFLICT DO NOTHING",
        ISSUER,
        subject,
        tenant,
        subject);
  }

  AttestorIdentity attestor(String tenant) throws SQLException {
    human(tenant, tenant + "-attestor");
    AttestorIdentity a = new AttestorIdentity(ISSUER, tenant + "-attestor");
    try (Connection owner = connect(DbRole.MIGRATOR)) {
      LocalTenantRegistry.enrollAttestor(owner, tenant, a);
    }
    return a;
  }

  static HumanRole sponsorRole(Mode mode) {
    return mode == Mode.MANAGED_INDIVIDUAL
        ? HumanRole.ACCOUNT_OWNER
        : HumanRole.CUSTOMER_SECURITY_ADMIN;
  }

  /** Registers the tenant and records its verified provisioner. */
  void register(String tenant, String cell, Mode mode) throws SQLException {
    human(tenant, tenant + "-owner");
    human(tenant, tenant + "-provisioner");
    try (Connection provisioner = connect(DbRole.TENANT_PROVISIONER)) {
      LocalTenantRegistry.register(
          provisioner,
          new Registration(
              1,
              1,
              tenant,
              mode,
              cell,
              ISSUER,
              tenant + "-owner",
              mode == Mode.MANAGED_INDIVIDUAL
                  ? SponsorRole.ACCOUNT_OWNER
                  : SponsorRole.CUSTOMER_SECURITY_ADMIN));
      LocalTenantRegistry.recordProvisioner(provisioner, tenant, ISSUER, tenant + "-provisioner");
    }
  }

  static Binding binding(String tenant, Mode mode, int version, BindingKind kind) {
    return new Binding(
        1,
        version,
        tenant,
        mode,
        kind,
        "provider-" + kind.name(),
        "custodian-" + kind.name(),
        "https://" + tenant + ".invalid/" + kind.name());
  }

  Map<BindingKind, Binding> bindAll(String tenant, Mode mode, int version) throws SQLException {
    Map<BindingKind, Binding> bindings = new EnumMap<>(BindingKind.class);
    try (Connection provisioner = connect(DbRole.TENANT_PROVISIONER)) {
      for (BindingKind kind : BindingKind.values()) {
        Binding b = binding(tenant, mode, version, kind);
        LocalTenantRegistry.bind(provisioner, b);
        bindings.put(kind, b);
      }
    }
    return bindings;
  }

  static Evidence evidence(String what, Duration validity) {
    return new Evidence(
        EvidenceKind.SYNTHETIC_FIXTURE,
        "synthetic:" + what,
        sha256(what),
        Instant.now().plus(validity));
  }

  static Evidence evidence(String what) {
    return evidence(what, Duration.ofHours(1));
  }

  /** Verifies every binding; returns the verification ids. */
  Map<BindingKind, Long> verifyAll(AttestorIdentity a, Map<BindingKind, Binding> bindings)
      throws SQLException {
    Map<BindingKind, Long> ids = new EnumMap<>(BindingKind.class);
    try (Connection attestor = connect(DbRole.TENANT_ATTESTOR)) {
      for (Binding b : bindings.values()) {
        ids.put(
            b.kind(),
            LocalTenantRegistry.verifyBinding(
                attestor, a, b, evidence(b.tenantId() + "/" + b.kind().name())));
      }
    }
    return ids;
  }

  long verifySponsor(AttestorIdentity a, String tenant, Mode mode) throws SQLException {
    try (Connection attestor = connect(DbRole.TENANT_ATTESTOR)) {
      return LocalTenantRegistry.verifyHuman(
          attestor,
          a,
          tenant,
          ISSUER,
          tenant + "-owner",
          sponsorRole(mode),
          evidence(tenant + "/sponsor"));
    }
  }

  /** Full allowed path: register, bind, verify, activate. Returns the binding verification ids. */
  Map<BindingKind, Long> complete(String tenant, String cell, Mode mode) throws SQLException {
    register(tenant, cell, mode);
    AttestorIdentity a = attestor(tenant);
    Map<BindingKind, Long> ids = verifyAll(a, bindAll(tenant, mode, 1));
    verifySponsor(a, tenant, mode);
    try (Connection attestor = connect(DbRole.TENANT_ATTESTOR)) {
      assertThat(LocalTenantRegistry.activate(attestor, a, tenant)).isTrue();
    }
    return ids;
  }

  boolean admitted(String tenant, String cell) throws SQLException {
    try (Connection broker = connect(DbRole.BROKER)) {
      return LocalTenantRegistry.admitted(broker, tenant, cell);
    }
  }

  static String sha256(String value) {
    try {
      return HexFormat.of()
          .formatHex(
              MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }
}
