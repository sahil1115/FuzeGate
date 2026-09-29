package dev.fuzegate.adapters.transport;

import java.util.Optional;

/**
 * Outcome of one constrained request. The distinction between {@link NotSent} and {@link Uncertain}
 * is what makes a write safe to classify: only failures that provably happen before any request
 * byte leaves (address rejection, resolution, connect, TLS handshake) are {@code NotSent};
 * everything after that is {@code Uncertain}, and a write must then be treated as possibly done.
 */
public sealed interface TransportResult {

  /** The destination answered with a non-redirect status. */
  final class Answered implements TransportResult {
    private final int status;
    private final byte[] body;
    private final boolean tooLarge;
    private final Optional<String> etag;

    /**
     * Creates an answer.
     *
     * @param status HTTP status
     * @param body body bytes; empty when over the bound (see {@code tooLarge})
     * @param tooLarge the body exceeded the caller's bound and was discarded
     * @param etag the ETag header, if any
     */
    public Answered(int status, byte[] body, boolean tooLarge, Optional<String> etag) {
      this.status = status;
      this.body = body.clone();
      this.tooLarge = tooLarge;
      this.etag = etag;
    }

    public int status() {
      return status;
    }

    public byte[] body() {
      return body.clone();
    }

    public boolean tooLarge() {
      return tooLarge;
    }

    public Optional<String> etag() {
      return etag;
    }

    @Override
    public String toString() {
      return "Answered[status=" + status + ", bytes=" + body.length + "]";
    }
  }

  /**
   * The destination answered with a redirect. It is never followed: not to another host, not to the
   * same host, and the credential is never re-sent.
   *
   * @param status 3xx status
   */
  record Redirected(int status) implements TransportResult {}

  /**
   * Nothing was sent.
   *
   * @param reason stable reason code
   * @param destinationRejected the destination policy refused the host or a resolved address (as
   *     opposed to the destination being unreachable)
   */
  record NotSent(String reason, boolean destinationRejected) implements TransportResult {}

  /**
   * The request may have reached the destination (timeout or failure after connecting).
   *
   * @param reason stable reason code
   */
  record Uncertain(String reason) implements TransportResult {}
}
