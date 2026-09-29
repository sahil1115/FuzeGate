package dev.fuzegate.executor.credential;

import dev.fuzegate.contracts.model.DestinationId;
import dev.fuzegate.platform.config.FuzegateProperties;
import dev.fuzegate.platform.dispatch.DependencyState;
import dev.fuzegate.platform.dispatch.SecurityDependency;
import dev.fuzegate.platform.dispatch.SecurityDependencyProbe;
import java.time.Clock;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** Wires the executor's credential provider and its readiness probe (INV-02, FS-05). */
@Configuration(proxyBeanMethods = false)
class ExecutorCredentialConfiguration {

  /** Registered destinations of the synthetic provider the one key serves. */
  static final Set<DestinationId> PROVIDER_DESTINATIONS =
      Set.of(
          new DestinationId("dest-support-desk"),
          new DestinationId("dest-synthetic-payments"),
          new DestinationId("dest-synthetic-customer-channel"));

  /** The configured provider, rotatable by containment (Phase 11). */
  @Bean
  RotatingCredentialProvider credentialProvider(
      @Value("${fuzegate.executor.credentials.source:#{null}}") String source,
      @Value("${fuzegate.executor.provider-credential-file:#{null}}") String credentialFile,
      FuzegateProperties platform) {
    return new RotatingCredentialProvider(
        CredentialProviders.fromConfiguration(
            source,
            credentialFile,
            PROVIDER_DESTINATIONS,
            platform.environment(),
            Clock.systemUTC()));
  }

  /** DATA_RELEASE is READY while the release state can be read (Phase 12). */
  @Bean
  SecurityDependencyProbe dataReleaseProbe(javax.sql.DataSource dataSource) {
    return new dev.fuzegate.platform.dispatch.DataReleaseProbe(dataSource);
  }

  /** KILL_STATE is READY while the kill switches and leases can be read (Phase 11). */
  @Bean
  SecurityDependencyProbe killStateProbe(javax.sql.DataSource dataSource) {
    return new dev.fuzegate.platform.dispatch.KillStateProbe(dataSource);
  }

  /**
   * CREDENTIAL_PROVIDER is READY only while the provider can supply the payments credential. It is
   * one of the dependencies the platform dispatch guard requires, and others (durable intent, kill
   * state, data release) are not implemented yet, so dispatch stays disabled.
   */
  @Bean
  SecurityDependencyProbe credentialProviderProbe(CredentialProvider provider) {
    DestinationId payments = new DestinationId("dest-synthetic-payments");
    return new SecurityDependencyProbe() {
      @Override
      public SecurityDependency dependency() {
        return SecurityDependency.CREDENTIAL_PROVIDER;
      }

      @Override
      public DependencyState currentState() {
        return provider.available(payments) ? DependencyState.READY : DependencyState.UNAVAILABLE;
      }
    };
  }
}
