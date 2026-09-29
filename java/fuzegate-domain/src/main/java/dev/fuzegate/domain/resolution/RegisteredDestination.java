package dev.fuzegate.domain.resolution;

import dev.fuzegate.contracts.action.ResolvedDestination;
import dev.fuzegate.contracts.model.Checks;
import dev.fuzegate.contracts.model.DestinationClass;
import dev.fuzegate.contracts.model.DestinationId;
import dev.fuzegate.contracts.model.Environment;

/**
 * A destination as registered in trusted executor configuration: its identity, class and the one
 * environment it serves. A task can only reach a destination registered for its own environment.
 *
 * @param id registered destination id
 * @param destinationClass destination class
 * @param environment environment the destination serves
 */
public record RegisteredDestination(
    DestinationId id, DestinationClass destinationClass, Environment environment) {

  public RegisteredDestination {
    Checks.present(id, "destination_id");
    Checks.present(destinationClass, "destination_class");
    Checks.present(environment, "environment");
  }

  public ResolvedDestination resolved() {
    return new ResolvedDestination(id, destinationClass);
  }
}
