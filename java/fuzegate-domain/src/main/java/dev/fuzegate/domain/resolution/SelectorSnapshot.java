package dev.fuzegate.domain.resolution;

import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.ResourceId;
import dev.fuzegate.contracts.model.ResourceKind;
import dev.fuzegate.contracts.model.SelectorMembership;
import dev.fuzegate.contracts.model.Sets;
import dev.fuzegate.contracts.model.TaskId;
import dev.fuzegate.contracts.task.ResourceSelector;
import java.time.Instant;
import java.util.List;

/**
 * The approved member list of a {@link SelectorMembership#SNAPSHOT} selector, captured from
 * authoritative records when the contract version was approved. It belongs to exactly one contract
 * version, resource kind and selector: a snapshot of orders never proves payment membership (or the
 * reverse), and a snapshot for another version is stale and authorizes nothing. Capturing and
 * approving it is Phase 7 (activation); until then SNAPSHOT selectors have no snapshot and cannot
 * authorize an effect.
 *
 * @param task task id
 * @param contractVersion contract version the snapshot was approved for
 * @param contractDigest digest of that contract version
 * @param kind resource kind of the contract scope the selector belongs to (and of the members)
 * @param selector the selector, exactly as in the contract
 * @param members approved member resources (a set, at most the selector's cap)
 * @param capturedAt capture time
 */
public record SelectorSnapshot(
    TaskId task,
    long contractVersion,
    Digest contractDigest,
    ResourceKind kind,
    ResourceSelector selector,
    List<ResourceId> members,
    Instant capturedAt) {

  public SelectorSnapshot {
    Checks.present(task, "task_id");
    Checks.range(contractVersion, 1, Integer.MAX_VALUE, "contract_version");
    Checks.present(contractDigest, "contract_digest");
    Checks.present(kind, "kind");
    Checks.present(selector, "selector");
    Checks.rule(
        selector.membership() == SelectorMembership.SNAPSHOT,
        "selector",
        "only SNAPSHOT selectors have approved snapshots");
    members = Sets.ofIds(Checks.present(members, "members"), "members");
    Checks.rule(members.size() <= selector.maxMembers(), "members", "over the selector cap");
    Checks.present(capturedAt, "captured_at");
  }
}
