package dev.fuzegate.domain.resolution;

import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.Sets;
import java.util.List;

/**
 * Current authoritative members of a customer selector (the customers' orders or payments), read
 * from the protected system with a bound. {@code complete} is false when the system had more
 * members than were requested: the selector is then over its bound and cannot authorize anything.
 *
 * @param members member resources (a set)
 * @param complete whether the listing is complete
 */
public record MemberListing(List<ResourceId> members, boolean complete) {

  public MemberListing {
    members = Sets.ofIds(Checks.present(members, "members"), "members");
  }
}
