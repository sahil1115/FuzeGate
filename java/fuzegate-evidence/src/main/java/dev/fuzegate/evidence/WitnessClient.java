package dev.fuzegate.evidence;

import dev.fuzegate.contracts.json.JsonObject;
import java.util.Optional;

/**
 * How the exporter reaches the independent witness. The witness is operated separately from the
 * exporter (by the customer or a third party), with its own key, and the customer obtains the
 * witness state from it directly, never through FuzeGate's export. Only a local test double exists
 * in Phase 14 ({@link EvidenceWitness}); a remote witness service is deployment work.
 */
public interface WitnessClient {

  /**
   * The witness's answer.
   *
   * @param status COSIGNED, ALREADY_COSIGNED, or a refusal code
   * @param cosignature the signed cosignature document, when cosigned
   */
  record Answer(String status, Optional<byte[]> cosignature) {
    public boolean cosigned() {
      return cosignature.isPresent();
    }
  }

  /** Submits a signed checkpoint for cosigning. */
  Answer cosign(JsonObject checkpoint, JsonObject signature);
}
