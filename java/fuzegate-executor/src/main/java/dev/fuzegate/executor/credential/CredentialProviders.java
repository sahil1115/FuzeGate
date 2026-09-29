package dev.fuzegate.executor.credential;

import dev.fuzegate.contracts.model.DestinationId;
import dev.fuzegate.platform.config.DeploymentEnvironment;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.Locale;
import java.util.Set;

/**
 * Chooses the executor's credential provider at startup (ADR-0013). Refusals name a stable rule id
 * and never contain credential material.
 *
 * <ul>
 *   <li>{@code development-file} (the default when a credential file is configured): the file
 *       provider, allowed only in DEV/CI ({@code FG-CFG-CREDENTIAL-DEV}).
 *   <li>{@code managed}: a managed secret store. No client is bundled in this build, so it is
 *       refused ({@code FG-CFG-CREDENTIAL-SOURCE}, H-14) instead of silently falling back.
 *   <li>Nothing configured: {@link CredentialProvider#NONE}; every provider call is refused.
 * </ul>
 */
public final class CredentialProviders {

  public static final String DEVELOPMENT_FILE = "development-file";
  public static final String MANAGED = "managed";
  static final Duration FILE_REFRESH = Duration.ofSeconds(30);

  private CredentialProviders() {}

  public static CredentialProvider fromConfiguration(
      String source,
      String credentialFile,
      Set<DestinationId> destinations,
      DeploymentEnvironment environment,
      Clock clock) {
    String chosen =
        source == null
            ? (credentialFile == null ? "none" : DEVELOPMENT_FILE)
            : source.toLowerCase(Locale.ROOT);
    return switch (chosen) {
      case "none" -> CredentialProvider.NONE;
      case DEVELOPMENT_FILE -> {
        if (!environment.allowsDevelopmentOnlyFeatures()) {
          throw new IllegalStateException(
              "FG-CFG-CREDENTIAL-DEV: the development file credential provider runs only in"
                  + " DEV/CI; "
                  + environment
                  + " needs a managed secret store (H-14)");
        }
        if (credentialFile == null) {
          throw new IllegalStateException(
              "FG-CFG-CREDENTIAL-DEV: fuzegate.executor.provider-credential-file is required");
        }
        yield new DevelopmentFileCredentialProvider(
                Path.of(credentialFile), destinations, clock, FILE_REFRESH)
            .verifiedAtStartup();
      }
      case MANAGED ->
          throw new IllegalStateException(
              "FG-CFG-CREDENTIAL-SOURCE: no managed secret store client is bundled in this build"
                  + " (H-14); the executor refuses to start rather than fall back");
      default ->
          throw new IllegalStateException(
              "FG-CFG-CREDENTIAL-SOURCE: fuzegate.executor.credentials.source must be "
                  + DEVELOPMENT_FILE
                  + " or "
                  + MANAGED);
    };
  }
}
