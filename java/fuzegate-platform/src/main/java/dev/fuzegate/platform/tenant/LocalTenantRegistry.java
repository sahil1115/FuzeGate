package dev.fuzegate.platform.tenant;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.HexFormat;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Provisional ENV-LOCAL tenant record and home admission (ADR-0025). This has no HTTP entry point.
 * The caller must supply the dedicated provisioner, attestor, or broker database credential for its
 * respective operation; database grants enforce that separation. V20 binds attestations to an
 * enrolled, verified tenant identity and to typed, expiring, version-bound synthetic evidence. It
 * does not verify a real target or provider, authenticate a human, admit a production deployment,
 * or reopen a restore fence.
 */
public final class LocalTenantRegistry {
  private static final Pattern SHA256_HEX = Pattern.compile("[0-9a-f]{64}");
  private static final Pattern SYNTHETIC_REFERENCE =
      Pattern.compile("synthetic:[A-Za-z0-9._:/-]{1,240}");

  private LocalTenantRegistry() {}

  public enum Mode {
    ENTERPRISE_CUSTOMER_OPERATED,
    MANAGED_INDIVIDUAL
  }

  public enum SponsorRole {
    CUSTOMER_SECURITY_ADMIN,
    ACCOUNT_OWNER
  }

  public enum HumanRole {
    CUSTOMER_SECURITY_ADMIN,
    ACCOUNT_OWNER,
    SECOND_APPROVER
  }

  public enum BindingKind {
    HUMAN_IDENTITY,
    OPERATOR_IDENTITY,
    POLICY_SIGNING,
    KEY_RETIREMENT,
    EVIDENCE_WITNESS,
    CURRENT_AUTHORITY,
    CREDENTIALS,
    RETENTION
  }

  public record Registration(
      int inputVersion,
      int configurationVersion,
      String tenantId,
      Mode mode,
      String homeCell,
      String sponsorIssuer,
      String sponsorSubject,
      SponsorRole sponsorRole) {
    public Registration {
      if (inputVersion != 1 || configurationVersion != 1) {
        throw new IllegalArgumentException("unsupported local tenant input version");
      }
      identifier(tenantId);
      identifier(homeCell);
      endpoint(sponsorIssuer);
      bounded(sponsorSubject, 256);
      Objects.requireNonNull(mode, "mode");
      Objects.requireNonNull(sponsorRole, "sponsorRole");
      if ((mode == Mode.ENTERPRISE_CUSTOMER_OPERATED
              && sponsorRole != SponsorRole.CUSTOMER_SECURITY_ADMIN)
          || (mode == Mode.MANAGED_INDIVIDUAL && sponsorRole != SponsorRole.ACCOUNT_OWNER)) {
        throw new IllegalArgumentException("mode requires its designated sponsor role");
      }
    }
  }

  public record Binding(
      int inputVersion,
      int configurationVersion,
      String tenantId,
      Mode mode,
      BindingKind kind,
      String providerId,
      String custodianId,
      String endpoint) {
    public Binding {
      if (inputVersion != 1 || configurationVersion < 1 || configurationVersion > 1000) {
        throw new IllegalArgumentException("unsupported local binding input version");
      }
      identifier(tenantId);
      Objects.requireNonNull(mode, "mode");
      Objects.requireNonNull(kind, "kind");
      identifier(providerId);
      identifier(custodianId);
      LocalTenantRegistry.endpoint(endpoint);
    }
  }

  public static void register(Connection provisioner, Registration r) throws SQLException {
    Objects.requireNonNull(r, "registration");
    try (PreparedStatement s =
        provisioner.prepareStatement(
            "INSERT INTO fuzegate.local_tenants (tenant_id, input_version, configuration_version,"
                + " mode, home_cell, sponsor_issuer, sponsor_subject, sponsor_role)"
                + " VALUES (?, ?, ?, ?, ?, ?, ?, ?)")) {
      s.setString(1, r.tenantId());
      s.setInt(2, r.inputVersion());
      s.setInt(3, r.configurationVersion());
      s.setString(4, r.mode().name());
      s.setString(5, r.homeCell());
      s.setString(6, r.sponsorIssuer());
      s.setString(7, r.sponsorSubject());
      s.setString(8, r.sponsorRole().name());
      s.executeUpdate();
    }
  }

  public static void bind(Connection provisioner, Binding b) throws SQLException {
    Objects.requireNonNull(b, "binding");
    try (PreparedStatement s =
        provisioner.prepareStatement(
            "INSERT INTO fuzegate.local_tenant_bindings"
                + " (tenant_id, configuration_version, mode, kind, provider_id, custodian_id, endpoint)"
                + " VALUES (?, ?, ?, ?, ?, ?, ?)")) {
      s.setString(1, b.tenantId());
      s.setInt(2, b.configurationVersion());
      s.setString(3, b.mode().name());
      s.setString(4, b.kind().name());
      s.setString(5, b.providerId());
      s.setString(6, b.custodianId());
      s.setString(7, b.endpoint());
      s.executeUpdate();
    }
  }

  /**
   * Evidence kinds. Only {@link #SYNTHETIC_FIXTURE} is accepted, and only in a DEV/CI database.
   * {@link #PROVIDER_VERIFIED} has no local verifier, so the database refuses it (BLOCKED).
   */
  public enum EvidenceKind {
    SYNTHETIC_FIXTURE,
    PROVIDER_VERIFIED
  }

  /**
   * A verified identity enrolled as this tenant's attestor. The caller must have verified the
   * human's token; the database checks the enrolment, mapping and role separation on every use.
   */
  public record AttestorIdentity(String issuer, String subject) {
    public AttestorIdentity {
      endpoint(issuer);
      bounded(subject, 128);
    }
  }

  /**
   * A typed evidence reference with explicit validity. The digest identifies what was examined; it
   * does not prove control of an external provider.
   */
  public record Evidence(EvidenceKind kind, String reference, String digest, Instant validUntil) {
    public Evidence {
      Objects.requireNonNull(kind, "kind");
      Objects.requireNonNull(validUntil, "validUntil");
      if (reference == null || !SYNTHETIC_REFERENCE.matcher(reference).matches()) {
        throw new IllegalArgumentException("evidence reference must be visibly synthetic");
      }
      if (digest == null || !SHA256_HEX.matcher(digest).matches()) {
        throw new IllegalArgumentException("evidence digest must be lowercase SHA-256 hex");
      }
    }
  }

  /** Records the verified human identity that submitted the tenant record. */
  public static void recordProvisioner(
      Connection provisioner, String tenantId, String issuer, String subject) throws SQLException {
    identifier(tenantId);
    endpoint(issuer);
    bounded(subject, 128);
    try (PreparedStatement s =
        provisioner.prepareStatement(
            "INSERT INTO fuzegate.local_tenant_provisioning (tenant_id, issuer, subject)"
                + " VALUES (?, ?, ?)")) {
      s.setString(1, tenantId);
      s.setString(2, issuer);
      s.setString(3, subject);
      s.executeUpdate();
    }
  }

  /** Opens the next configuration version; earlier verifications no longer count. */
  public static int amendConfiguration(Connection provisioner, String tenantId)
      throws SQLException {
    identifier(tenantId);
    try (PreparedStatement s =
        provisioner.prepareStatement("SELECT fuzegate.local_amend_configuration(?)")) {
      s.setString(1, tenantId);
      return (int) singleLong(s);
    }
  }

  /** Schema-owner (deployment administration) enrolment; no runtime service role may call it. */
  public static void enrollAttestor(Connection schemaOwner, String tenantId, AttestorIdentity a)
      throws SQLException {
    identifier(tenantId);
    Objects.requireNonNull(a, "attestor");
    try (PreparedStatement s =
        schemaOwner.prepareStatement("SELECT fuzegate.local_enroll_attestor(?, ?, ?)")) {
      s.setString(1, tenantId);
      s.setString(2, a.issuer());
      s.setString(3, a.subject());
      s.executeQuery().close();
    }
  }

  /** Canonical, version-bound digest of a binding, recomputed and compared by the database. */
  public static String bindingDigest(Binding b) {
    String canonical =
        String.join(
            "\n",
            "fuzegate.local-tenant-binding.v1",
            b.tenantId(),
            Integer.toString(b.configurationVersion()),
            b.mode().name(),
            b.kind().name(),
            b.providerId(),
            b.custodianId(),
            b.endpoint());
    try {
      return HexFormat.of()
          .formatHex(
              MessageDigest.getInstance("SHA-256")
                  .digest(canonical.getBytes(StandardCharsets.UTF_8)));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 unavailable", e);
    }
  }

  /** Records a verification of exactly this binding version; returns its verification id. */
  public static long verifyBinding(Connection attestor, AttestorIdentity a, Binding b, Evidence e)
      throws SQLException {
    Objects.requireNonNull(a, "attestor");
    Objects.requireNonNull(b, "binding");
    Objects.requireNonNull(e, "evidence");
    try (PreparedStatement s =
        attestor.prepareStatement(
            "SELECT fuzegate.local_record_binding_verification(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")) {
      s.setString(1, b.tenantId());
      s.setInt(2, b.configurationVersion());
      s.setString(3, b.kind().name());
      s.setString(4, bindingDigest(b));
      setEvidence(s, 5, e);
      s.setString(9, a.issuer());
      s.setString(10, a.subject());
      return singleLong(s);
    }
  }

  /** Records a verification of a mapped tenant human in one role; returns its verification id. */
  public static long verifyHuman(
      Connection attestor,
      AttestorIdentity a,
      String tenantId,
      String issuer,
      String subject,
      HumanRole role,
      Evidence e)
      throws SQLException {
    identifier(tenantId);
    endpoint(issuer);
    bounded(subject, 128);
    Objects.requireNonNull(a, "attestor");
    Objects.requireNonNull(role, "role");
    Objects.requireNonNull(e, "evidence");
    try (PreparedStatement s =
        attestor.prepareStatement(
            "SELECT fuzegate.local_record_human_verification(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")) {
      s.setString(1, tenantId);
      s.setString(2, issuer);
      s.setString(3, subject);
      s.setString(4, role.name());
      setEvidence(s, 5, e);
      s.setString(9, a.issuer());
      s.setString(10, a.subject());
      return singleLong(s);
    }
  }

  /** Revocation only narrows; returns false when this attestor cannot revoke the verification. */
  public static boolean revokeVerification(
      Connection attestor, AttestorIdentity a, long verificationId) throws SQLException {
    Objects.requireNonNull(a, "attestor");
    try (PreparedStatement s =
        attestor.prepareStatement("SELECT fuzegate.local_revoke_verification(?, ?, ?)")) {
      s.setLong(1, verificationId);
      s.setString(2, a.issuer());
      s.setString(3, a.subject());
      try (ResultSet rows = s.executeQuery()) {
        return rows.next() && rows.getBoolean(1);
      }
    }
  }

  public static boolean activate(Connection attestor, AttestorIdentity a, String tenantId)
      throws SQLException {
    identifier(tenantId);
    Objects.requireNonNull(a, "attestor");
    return booleanQuery(
        attestor,
        "SELECT fuzegate.local_activate_tenant_attested(?, ?, ?)",
        tenantId,
        a.issuer(),
        a.subject());
  }

  private static void setEvidence(PreparedStatement s, int first, Evidence e) throws SQLException {
    s.setString(first, e.kind().name());
    s.setString(first + 1, e.reference());
    s.setString(first + 2, e.digest());
    s.setObject(first + 3, OffsetDateTime.ofInstant(e.validUntil(), ZoneOffset.UTC));
  }

  private static long singleLong(PreparedStatement s) throws SQLException {
    try (ResultSet rows = s.executeQuery()) {
      if (!rows.next()) {
        throw new SQLException("no result");
      }
      return rows.getLong(1);
    }
  }

  /** Denies when the database is unavailable, an input is invalid, or any binding is missing. */
  public static boolean admitted(Connection broker, String tenantId, String homeCell) {
    try {
      identifier(tenantId);
      identifier(homeCell);
      return booleanQuery(
          broker, "SELECT fuzegate.local_tenant_home_admitted(?, ?)", tenantId, homeCell);
    } catch (SQLException | RuntimeException e) {
      return false;
    }
  }

  /** Eligibility only; this never issues an exact-action approval or authorizes dispatch. */
  public static boolean independentApproverEligible(
      Connection broker,
      String tenantId,
      String initiatorIssuer,
      String initiatorSubject,
      String approverIssuer,
      String approverSubject) {
    try {
      identifier(tenantId);
      endpoint(initiatorIssuer);
      bounded(initiatorSubject, 256);
      endpoint(approverIssuer);
      bounded(approverSubject, 256);
      return booleanQuery(
          broker,
          "SELECT fuzegate.local_independent_approver_eligible(?, ?, ?, ?, ?)",
          tenantId,
          initiatorIssuer,
          initiatorSubject,
          approverIssuer,
          approverSubject);
    } catch (SQLException | RuntimeException e) {
      return false;
    }
  }

  private static boolean booleanQuery(Connection c, String sql, String... args)
      throws SQLException {
    try (PreparedStatement s = c.prepareStatement(sql)) {
      for (int i = 0; i < args.length; i++) {
        s.setString(i + 1, args[i]);
      }
      try (ResultSet rows = s.executeQuery()) {
        return rows.next() && rows.getBoolean(1);
      }
    }
  }

  private static void identifier(String value) {
    if (value == null || !value.matches("[A-Za-z0-9]([A-Za-z0-9._-]{0,126}[A-Za-z0-9])?")) {
      throw new IllegalArgumentException("invalid identifier");
    }
  }

  private static void bounded(String value, int max) {
    if (value == null || value.isBlank() || value.length() > max) {
      throw new IllegalArgumentException("invalid bounded value");
    }
  }

  private static void endpoint(String value) {
    bounded(value, 1024);
    URI uri;
    try {
      uri = URI.create(value);
    } catch (IllegalArgumentException e) {
      throw new IllegalArgumentException("invalid endpoint", e);
    }
    if (!"https".equalsIgnoreCase(uri.getScheme())
        || uri.getHost() == null
        || uri.getUserInfo() != null
        || uri.getQuery() != null
        || uri.getFragment() != null) {
      throw new IllegalArgumentException(
          "endpoint must be an absolute HTTPS URI without credentials");
    }
  }
}
