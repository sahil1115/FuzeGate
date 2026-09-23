package dev.fuzegate.domain.action;

import dev.fuzegate.contracts.model.ActionState;
import java.util.Set;

/**
 * One allowed action-state transition.
 *
 * @param from source state
 * @param to target state
 * @param actors trusted actors allowed to perform it
 * @param guard additional condition
 * @param reservation reservation effect
 */
public record Transition(
    ActionState from,
    ActionState to,
    Set<ActionActor> actors,
    Guard guard,
    ReservationEffect reservation) {

  public Transition {
    actors = Set.copyOf(actors);
  }
}
