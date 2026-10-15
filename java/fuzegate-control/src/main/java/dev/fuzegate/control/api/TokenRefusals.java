package dev.fuzegate.control.api;

import dev.fuzegate.control.store.TokenConsumption;
import dev.fuzegate.identity.VerifiedToken;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;

/**
 * Records single use of a verified control-plane token in the database (D-G3-01 slice A) and maps a
 * refusal to its answer. A request proceeds only when consumption committed.
 *
 * <ul>
 *   <li>Replayed, expired, not yet valid or otherwise refused on the database clock: 401.
 *   <li>Store unavailable before a commit was sent (the token was not consumed): 503 {@code
 *       SERVICE_UNAVAILABLE}.
 *   <li>Commit failed or unanswered (the token may be spent): 503 {@code
 *       TOKEN_CONSUMPTION_UNCERTAIN}; the caller retries its operation with a fresh token.
 * </ul>
 */
final class TokenRefusals {

  private static final Logger LOG = LoggerFactory.getLogger(TokenRefusals.class);

  private TokenRefusals() {}

  /** Empty when the token was consumed and the request may proceed; otherwise the answer. */
  static Optional<ResponseEntity<byte[]>> consume(
      TokenConsumption tokens, VerifiedToken token, String tokenType, String route) {
    TokenConsumption.Outcome outcome = tokens.consume(token, tokenType);
    if (outcome.accepted()) {
      return Optional.empty();
    }
    LOG.warn("control refused a {} token at consumption: {}", route, outcome);
    return Optional.of(
        switch (outcome) {
          case UNAVAILABLE ->
              ControlController.error(HttpStatus.SERVICE_UNAVAILABLE, "SERVICE_UNAVAILABLE");
          case UNCERTAIN ->
              ControlController.error(
                  HttpStatus.SERVICE_UNAVAILABLE, "TOKEN_CONSUMPTION_UNCERTAIN");
          case CONSUMED,
              REPLAYED,
              EXPIRED,
              NOT_YET_VALID,
              LIFETIME_TOO_LONG,
              WRONG_AUDIENCE,
              WRONG_TYPE,
              INVALID ->
              ControlController.error(HttpStatus.UNAUTHORIZED, "UNAUTHENTICATED");
        });
  }
}
