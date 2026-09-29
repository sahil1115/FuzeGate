package dev.fuzegate.adapters.payments;

import dev.fuzegate.adapters.transport.ConstrainedTransport;
import dev.fuzegate.adapters.transport.ProtocolHeader;
import dev.fuzegate.adapters.transport.RequestPath;
import dev.fuzegate.adapters.transport.TransportResult;
import dev.fuzegate.contracts.model.ExternalRef;
import dev.fuzegate.contracts.model.TenantId;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * The payments provider's containment operations (Phase 11), a scoped adapter separate from the
 * refund path: it can only cancel a recorded job by its id and replace the executor's own provider
 * key. It cannot create, read or change refunds. Every answer is classified conservatively; a
 * transport failure is never read as success.
 */
public final class ContainmentAdapter implements AutoCloseable {

  private static final Pattern SHA256_HEX = Pattern.compile("[0-9a-f]{64}");

  /** What a cancellation request achieved, as the provider answered it. */
  public enum Cancellation {
    /** The provider cancelled the pending job: it will have no effect. */
    CANCELLED,
    /** The provider cannot cancel this job; it will still settle. */
    NOT_CANCELLABLE,
    /** The job already settled (completed, failed or cancelled) before the request. */
    ALREADY_SETTLED,
    /** The provider has no such job for this tenant. */
    NOT_FOUND,
    /** The provider could not be asked, or its answer cannot be classified: nothing is known. */
    UNREACHABLE
  }

  /** What a key rotation request achieved, as the provider answered it. */
  public enum Rotation {
    /** The provider replaced the key: the old key no longer works. */
    ROTATED,
    /** The provider refused the replacement: the old key still works. */
    REFUSED,
    /** No answer: either key may be the current one until verified. */
    UNKNOWN
  }

  private final ConstrainedTransport transport;

  public ContainmentAdapter(ConstrainedTransport transport) {
    this.transport = transport;
  }

  /** Asks the provider to cancel a pending job, by the id the executor recorded. */
  public Cancellation cancelJob(TenantId tenant, String jobId) {
    RequestPath path =
        RequestPath.of("provider", "v1", "tenants")
            .id(tenant)
            .fixed("refund-jobs")
            .id(new ExternalRef(jobId))
            .fixed("cancellation")
            .build();
    TransportResult result = transport.post(path, Map.of(), Answer.MAX_BYTES);
    if (!(result instanceof TransportResult.Answered answered) || answered.tooLarge()) {
      return Cancellation.UNREACHABLE;
    }
    return switch (answered.status()) {
      case 200 -> Cancellation.CANCELLED;
      case 404 -> Cancellation.NOT_FOUND;
      case 409 -> {
        try {
          yield switch (Answer.parse(answered.body()).string("code")) {
            case "NOT_CANCELLABLE" -> Cancellation.NOT_CANCELLABLE;
            case "ALREADY_SETTLED" -> Cancellation.ALREADY_SETTLED;
            default -> Cancellation.UNREACHABLE;
          };
        } catch (RuntimeException e) {
          yield Cancellation.UNREACHABLE;
        }
      }
      default -> Cancellation.UNREACHABLE;
    };
  }

  /**
   * Replaces the executor's provider key, authenticated with the current key; only the SHA-256 of
   * the replacement is sent.
   */
  public Rotation rotate(String replacementSha256Hex) {
    if (!SHA256_HEX.matcher(replacementSha256Hex).matches()) {
      throw new IllegalArgumentException("replacement digest");
    }
    RequestPath path = RequestPath.of("provider", "v1", "credentials", "rotation").build();
    TransportResult result =
        transport.post(
            path,
            Map.of(ProtocolHeader.REPLACEMENT_KEY_DIGEST, replacementSha256Hex),
            Answer.MAX_BYTES);
    if (!(result instanceof TransportResult.Answered answered)) {
      return result instanceof TransportResult.NotSent ? Rotation.REFUSED : Rotation.UNKNOWN;
    }
    if (answered.status() == 204) {
      return Rotation.ROTATED;
    }
    return answered.status() >= 400 && answered.status() <= 499
        ? Rotation.REFUSED
        : Rotation.UNKNOWN;
  }

  /** Closes the transport (for adapters built for one operation). */
  @Override
  public void close() {
    transport.close();
  }

  /** Whether the provider accepts the transport's current credential; false when unreachable. */
  public boolean credentialAccepted() {
    RequestPath path = RequestPath.of("provider", "v1", "credentials", "self").build();
    return transport.get(path, Answer.MAX_BYTES) instanceof TransportResult.Answered answered
        && answered.status() == 204;
  }
}
