package dev.fuzegate.executor.read;

import dev.fuzegate.executor.credential.CredentialProvider;
import dev.fuzegate.platform.config.FuzegateProperties;
import java.time.Clock;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** Wires the executor's support.read path. */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(ExecutorReadProperties.class)
class ExecutorReadConfiguration {

  @Bean
  SupportReadGateway supportReadGateway(
      ExecutorReadProperties properties,
      FuzegateProperties platform,
      CredentialProvider credentials,
      org.springframework.beans.factory.ObjectProvider<javax.sql.DataSource> dataSource) {
    javax.sql.DataSource data = dataSource.getIfAvailable();
    if (data == null) {
      return SupportReadGateway.from(properties, platform.environment(), credentials);
    }
    dev.fuzegate.executor.release.ReleaseStore store =
        new dev.fuzegate.executor.release.ReleaseStore(data, new java.security.SecureRandom());
    return SupportReadGateway.from(properties, platform.environment(), credentials, store::issuer);
  }

  @Bean
  Clock executorClock() {
    return Clock.systemUTC();
  }
}
