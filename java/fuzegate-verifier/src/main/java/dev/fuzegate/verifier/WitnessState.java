package dev.fuzegate.verifier;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * The verified heads of a witness state ({@code fuzegate.witness-state.v1}), for callers that need
 * the external high-water mark itself (Phase 17 restore detection) rather than a full verification.
 * The state must be signed by a WITNESS key pinned in the trust root; anything else is refused.
 */
public final class WitnessState {

  /**
   * One witnessed stream head.
   *
   * @param tenant tenant
   * @param streamKind TASK or TENANT
   * @param streamId stream id
   * @param seqTo last witnessed record sequence number
   * @param headHash that record's hash
   */
  public record Head(
      String tenant, String streamKind, String streamId, long seqTo, String headHash) {}

  private WitnessState() {}

  /**
   * The heads of a signed witness state.
   *
   * @throws IllegalArgumentException if the state is malformed or not signed by a pinned witness
   */
  public static List<Head> verifiedHeads(byte[] state, TrustRoot trust) {
    List<Finding> failures = new ArrayList<>();
    EvidenceVerifier.WitnessView view =
        EvidenceVerifier.WitnessView.of(Optional.of(state), trust, failures);
    if (view == null || !failures.isEmpty()) {
      throw new IllegalArgumentException("witness state not verified");
    }
    List<Head> heads = new ArrayList<>();
    for (Doc h : view.heads.values()) {
      heads.add(
          new Head(
              trust.tenant(),
              h.str("stream_kind"),
              h.id("stream_id"),
              h.lng("seq_to"),
              h.str("head_hash")));
    }
    return List.copyOf(heads);
  }
}
