package dev.fuzegate.provider;

import javax.sql.DataSource;
import org.flywaydb.core.Flyway;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;

/**
 * Synthetic support/refund provider (TEST FIXTURE). It stands in for the protected system: it owns
 * its own database and credentials and keeps an append-only access and effect log that tests query
 * independently of FuzeGate. It is not part of FuzeGate's trusted computing base.
 */
@SpringBootApplication
@EnableConfigurationProperties(ProviderProperties.class)
public class ProviderApplication {

  public static final String CONFIG_NAME = "fuzegate-provider";

  public static void main(String[] args) {
    new SpringApplicationBuilder(ProviderApplication.class)
        .properties("spring.config.name=" + CONFIG_NAME)
        .run(args);
  }

  /** Applies the provider's own schema and synthetic data as its own role, before serving. */
  @Bean
  ProviderSchema providerSchema(DataSource dataSource) {
    Flyway.configure()
        .dataSource(dataSource)
        .schemas(ProviderSchema.SCHEMA)
        .defaultSchema(ProviderSchema.SCHEMA)
        .createSchemas(false)
        .locations("classpath:provider/migration")
        .cleanDisabled(true)
        .load()
        .migrate();
    return new ProviderSchema();
  }

  @Bean
  AccessLog accessLog(DataSource dataSource) {
    return new AccessLog(dataSource);
  }

  @Bean
  CredentialFilter credentialFilter(ProviderProperties properties, AccessLog accessLog) {
    return new CredentialFilter(properties, accessLog);
  }
}
