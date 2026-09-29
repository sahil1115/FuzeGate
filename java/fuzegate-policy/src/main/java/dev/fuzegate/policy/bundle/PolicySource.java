package dev.fuzegate.policy.bundle;

import dev.fuzegate.contracts.model.Environment;
import dev.fuzegate.contracts.model.TenantId;
import java.util.Optional;

/** Where the decision point finds the active bundle for a tenant and environment. */
public interface PolicySource {
  Optional<ActivePolicy> active(TenantId tenant, Environment environment);
}
