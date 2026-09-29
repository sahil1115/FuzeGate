package dev.fuzegate.domain.resolution;

import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import java.util.Optional;
import java.util.Set;

/**
 * Authoritative current membership of a {@code BOUNDED_DYNAMIC} customer selector, read from the
 * protected system by a trusted adapter immediately before use. Membership is always the protected
 * system's answer: that the owner's customer id matches the selector is never proof that an order
 * or payment is a member.
 */
@FunctionalInterface
public interface MembershipSource {

  /** No authoritative source: every dynamic selector is unresolvable and authorizes nothing. */
  MembershipSource NONE = (kind, customers, maxMembers) -> Optional.empty();

  /**
   * Current resources of {@code kind} belonging to the given customers, at most {@code maxMembers}
   * of them; empty when membership cannot be established (unsupported kind, provider unavailable,
   * malformed answer).
   */
  Optional<MemberListing> members(ResourceKind kind, Set<ResourceId> customers, long maxMembers);
}
