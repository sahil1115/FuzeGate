package dev.fuzegate.contracts.schema;

import java.util.Locale;
import java.util.Set;

/**
 * Member names that assert identity, authority, classification, destination or task state. Such
 * facts are derived by FuzeGate from verified infrastructure and trusted records, never accepted
 * from callers (source plan section 3, ADV-13, TINV-05). Detection lowercases and strips
 * separators, so {@code tenantId}, {@code TENANT_ID} and {@code tenant-id} all match; this
 * normalization is used only to classify a rejection, never to accept anything.
 */
public final class AuthorityFields {

  private static final Set<String> NORMALIZED =
      Set.of(
          "tenant",
          "tenantid",
          "org",
          "orgid",
          "organization",
          "user",
          "userid",
          "principal",
          "principalid",
          "initiatingprincipal",
          "subject",
          "workload",
          "workloadid",
          "run",
          "runid",
          "environment",
          "env",
          "policy",
          "policyid",
          "policymode",
          "policyprofile",
          "profile",
          "mode",
          "runmode",
          "maintenancemode",
          "capability",
          "capabilities",
          "risk",
          "riskscore",
          "risklevel",
          "price",
          "cost",
          "dataclass",
          "dataclasses",
          "classification",
          "approval",
          "approved",
          "approvalgrant",
          "grant",
          "approver",
          "approvers",
          "taskstate",
          "taskstatus",
          "taskversion",
          "contractversion",
          "contractdigest",
          "lifecyclegeneration",
          "generation",
          "recipient",
          "recipients",
          "destination",
          "destinationaccount",
          "account",
          "accountid",
          "url",
          "uri",
          "endpoint",
          "host",
          "hostname",
          "header",
          "headers",
          "credential",
          "credentials",
          "token",
          "apikey",
          "secret",
          "password",
          "executor",
          "executorid",
          "killgeneration",
          "delegation",
          "delegationchain",
          "admin",
          "role",
          "roles",
          "scope",
          "scopes",
          "authority",
          "override",
          "bypass",
          "trusted",
          "verified",
          "sensitivity");

  private AuthorityFields() {}

  public static boolean isAuthorityAssertion(String memberName) {
    String normalized = memberName.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]", "");
    return NORMALIZED.contains(normalized);
  }
}
