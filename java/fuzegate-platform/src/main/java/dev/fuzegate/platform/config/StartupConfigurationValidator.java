package dev.fuzegate.platform.config;

import java.util.List;
import java.util.Optional;
import org.springframework.beans.factory.config.BeanFactoryPostProcessor;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.boot.context.properties.bind.BindResult;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.context.EnvironmentAware;
import org.springframework.core.env.Environment;

/**
 * Validates configuration before any singleton (including the DataSource) is created, so unsafe
 * configuration never reaches a live connection or listener. Uses the Spring Boot {@link Binder} so
 * relaxed binding matches {@code @ConfigurationProperties}.
 */
public final class StartupConfigurationValidator
    implements BeanFactoryPostProcessor, EnvironmentAware {

  private Environment environment;

  @Override
  public void setEnvironment(Environment environment) {
    this.environment = environment;
  }

  @Override
  public void postProcessBeanFactory(ConfigurableListableBeanFactory beanFactory) {
    Binder binder = Binder.get(environment);
    List<ConfigurationViolation> violations =
        ConfigurationRules.check(name -> toOptional(binder.bind(name, String.class)));
    if (!violations.isEmpty()) {
      throw new InvalidConfigurationException(violations);
    }
  }

  private static Optional<String> toOptional(BindResult<String> result) {
    return result.isBound() ? Optional.of(result.get()) : Optional.empty();
  }
}
