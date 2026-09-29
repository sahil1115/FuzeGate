package dev.fuzegate.policy.bundle;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.digest.DigestDomain;
import dev.fuzegate.contracts.digest.Digests;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.Sets;
import dev.fuzegate.contracts.model.TenantId;
import dev.fuzegate.contracts.model.Wire;
import dev.fuzegate.contracts.schema.Fields;
import dev.fuzegate.contracts.schema.ObjectSpec;
import dev.fuzegate.contracts.schema.Timestamps;
import dev.fuzegate.contracts.schema.Types;
import dev.fuzegate.policy.cedar.CedarSchema;
import java.time.Duration;
import java.time.Instant;
import java.util.List;

/**
 * The signed contents of one policy bundle version (ADR-0009). It binds one tenant, one environment
 * and the platform Cedar schema digest; carries a monotonically increasing revision for
 * anti-rollback; and is valid only inside its window. Company Cedar policies and obligation
 * metadata travel together, so they are signed, versioned and activated atomically.
 *
 * @param bundleId bundle id (informational; the digest identifies the contents)
 * @param tenant tenant the bundle applies to
 * @param environment environment the bundle applies to
 * @param revision monotonically increasing revision per tenant and environment
 * @param schemaDigest digest of the Cedar schema the policies were written for
 * @param issuedAt signing time
 * @param notBefore earliest activation time
 * @param expiresAt end of validity (exclusive); an expired bundle denies everything
 * @param policies company Cedar policies (a set by id, 1..64)
 * @param obligations obligation rules (a set by id, 1..64)
 */
public record PolicyBundle(
    String bundleId,
    TenantId tenant,
    Environment environment,
    long revision,
    Digest schemaDigest,
    Instant issuedAt,
    Instant notBefore,
    Instant expiresAt,
    List<BundlePolicy> policies,
    List<ObligationRule> obligations) {

  public static final String SCHEMA_VERSION = "fuzegate.policy-bundle.v1";

  /** Longest validity a bundle may declare; a stale bundle must be replaced, not trusted. */
  public static final Duration MAX_VALIDITY = Duration.ofDays(31);

  public static final ObjectSpec SCHEMA =
      ObjectSpec.builder("PolicyBundle", "Signed policy bundle contents.")
          .required("schema_version", Types.constant(SCHEMA_VERSION, "Bundle format version."))
          .required("bundle_id", Types.identifier("Bundle id."))
          .required("tenant_id", Types.identifier("Tenant."))
          .required("environment", Types.enumOf(Environment.class, "Environment."))
          .required("revision", Types.integer(1, Types.MAX_SAFE, "Monotonic revision."))
          .required(
              "cedar_schema_version", Types.constant(CedarSchema.VERSION, "Cedar schema version."))
          .required("cedar_schema_digest", Types.digest("Cedar schema digest."))
          .required("issued_at", Types.timestamp("Signing time."))
          .required("not_before", Types.timestamp("Earliest activation."))
          .required("expires_at", Types.timestamp("End of validity (exclusive)."))
          .required("policies", Types.set(BundlePolicy.SCHEMA, 1, 64, "Company Cedar policies."))
          .required("obligations", Types.set(ObligationRule.SCHEMA, 1, 64, "Obligation metadata."))
          .build();

  public PolicyBundle {
    Checks.present(bundleId, "bundle_id");
    Checks.present(tenant, "tenant_id");
    Checks.present(environment, "environment");
    Checks.range(revision, 1, Types.MAX_SAFE, "revision");
    Checks.present(schemaDigest, "cedar_schema_digest");
    Timestamps.requireMillis(Checks.present(issuedAt, "issued_at"), "issued_at");
    Timestamps.requireMillis(Checks.present(notBefore, "not_before"), "not_before");
    Timestamps.requireMillis(Checks.present(expiresAt, "expires_at"), "expires_at");
    Checks.rule(!notBefore.isBefore(issuedAt), "not_before", "not before the signing time");
    Checks.rule(expiresAt.isAfter(notBefore), "expires_at", "must end after it starts");
    Checks.rule(
        !expiresAt.isAfter(issuedAt.plus(MAX_VALIDITY)), "expires_at", "at most 31 days valid");
    policies =
        Sets.sortedUnique(Checks.present(policies, "policies"), BundlePolicy::id, "policies");
    Checks.rule(!policies.isEmpty() && policies.size() <= 64, "policies", "1 to 64 policies");
    obligations =
        Sets.sortedUnique(
            Checks.present(obligations, "obligations"), ObligationRule::id, "obligations");
    Checks.rule(!obligations.isEmpty() && obligations.size() <= 64, "obligations", "1 to 64 rules");
  }

  public JsonObject toJson() {
    return JsonObject.builder()
        .put("schema_version", SCHEMA_VERSION)
        .put("bundle_id", bundleId)
        .put("tenant_id", tenant.value())
        .put("environment", environment.wire())
        .put("revision", revision)
        .put("cedar_schema_version", CedarSchema.VERSION)
        .put("cedar_schema_digest", schemaDigest.value())
        .put("issued_at", Timestamps.format(issuedAt))
        .put("not_before", Timestamps.format(notBefore))
        .put("expires_at", Timestamps.format(expiresAt))
        .put("policies", Wire.objects(policies, BundlePolicy::toJson))
        .put("obligations", Wire.objects(obligations, ObligationRule::toJson))
        .build();
  }

  /** The bundle digest ({@code fuzegate:policy-bundle:v1}) recorded with every decision. */
  public Digest digest() {
    return Digests.of(DigestDomain.POLICY_BUNDLE, toJson());
  }

  public static PolicyBundle fromFields(Fields f) {
    return new PolicyBundle(
        f.string("bundle_id"),
        new TenantId(f.string("tenant_id")),
        f.enumValue("environment", Environment.class),
        f.integer("revision"),
        new Digest(f.string("cedar_schema_digest")),
        f.timestamp("issued_at"),
        f.timestamp("not_before"),
        f.timestamp("expires_at"),
        f.objects("policies", BundlePolicy::fromFields),
        f.objects("obligations", ObligationRule::fromFields));
  }
}
