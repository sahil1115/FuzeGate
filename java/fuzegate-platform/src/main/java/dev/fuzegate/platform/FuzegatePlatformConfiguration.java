package dev.fuzegate.platform;

import dev.fuzegate.platform.config.FuzegateProperties;
import dev.fuzegate.platform.config.StartupConfigurationValidator;
import dev.fuzegate.platform.dispatch.RecoveryFenceProbe;
import dev.fuzegate.platform.dispatch.SecurityDependencyProbe;
import dev.fuzegate.platform.dispatch.SecurityDependencyRegistry;
import dev.fuzegate.platform.dispatch.SensitiveDispatchGuard;
import dev.fuzegate.platform.health.ExecutionReadinessHealthIndicator;
import dev.fuzegate.platform.health.SchemaMigrationHealthIndicator;
import dev.fuzegate.platform.metrics.FuzegateMetricsEndpoint;
import dev.fuzegate.platform.metrics.OperationalMetrics;
import dev.fuzegate.platform.metrics.SafeMetrics;
import dev.fuzegate.platform.web.RequestIdFilter;
import javax.sql.DataSource;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** Shared runtime wiring imported explicitly by every trusted FuzeGate service. */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(FuzegateProperties.class)
public class FuzegatePlatformConfiguration {

  @Bean
  static StartupConfigurationValidator fuzegateStartupConfigurationValidator() {
    return new StartupConfigurationValidator();
  }

  @Bean
  SecurityDependencyRegistry securityDependencyRegistry(
      ObjectProvider<SecurityDependencyProbe> probes) {
    return new SecurityDependencyRegistry(probes.orderedStream().toList());
  }

  @Bean
  SensitiveDispatchGuard sensitiveDispatchGuard(
      FuzegateProperties properties, SecurityDependencyRegistry registry) {
    return new SensitiveDispatchGuard(properties, registry);
  }

  @Bean("executionReadinessHealthIndicator")
  ExecutionReadinessHealthIndicator executionReadinessHealthIndicator(
      SecurityDependencyRegistry registry, SensitiveDispatchGuard guard) {
    return new ExecutionReadinessHealthIndicator(registry, guard);
  }

  @Bean("schemaMigrationHealthIndicator")
  SchemaMigrationHealthIndicator schemaMigrationHealthIndicator(DataSource dataSource) {
    return new SchemaMigrationHealthIndicator(dataSource);
  }

  /** RECOVERY_FENCE is READY only while no recovery fence is up (Phase 17, ADR-0023). */
  @Bean
  SecurityDependencyProbe recoveryFenceProbe(DataSource dataSource) {
    return new RecoveryFenceProbe(dataSource);
  }

  /** In-process metrics with a closed catalogue (Phase 17). */
  @Bean
  SafeMetrics fuzegateSafeMetrics() {
    return new SafeMetrics();
  }

  /** The operator-plane metrics endpoint; not exposed over HTTP by the shared defaults. */
  @Bean
  FuzegateMetricsEndpoint fuzegateMetricsEndpoint(SafeMetrics metrics, DataSource dataSource) {
    return new FuzegateMetricsEndpoint(metrics, new OperationalMetrics(dataSource));
  }

  @Bean
  RequestIdFilter requestIdFilter() {
    return new RequestIdFilter();
  }
}
