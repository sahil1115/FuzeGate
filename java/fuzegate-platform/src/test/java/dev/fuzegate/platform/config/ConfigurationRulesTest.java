package dev.fuzegate.platform.config;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** AT-FC-03: incomplete or unsafe configuration is rejected before startup. */
@Tag("AT-FC-03")
class ConfigurationRulesTest {

  // Generated per run: no credential-like literal is committed (see scripts/dev.py secret-scan).
  private static final String STRONG_PASSWORD = UUID.randomUUID().toString() + UUID.randomUUID();

  private static Map<String, String> valid() {
    Map<String, String> properties = new HashMap<>();
    properties.put(ConfigurationRules.ENVIRONMENT, "DEV");
    properties.put(ConfigurationRules.DATASOURCE_URL, "jdbc:postgresql://localhost:5432/fuzegate");
    properties.put(ConfigurationRules.DATASOURCE_USERNAME, "fuzegate_broker");
    properties.put(ConfigurationRules.DATASOURCE_PASSWORD, STRONG_PASSWORD);
    return properties;
  }

  private static List<String> ruleIds(Map<String, String> properties) {
    return ConfigurationRules.check(name -> Optional.ofNullable(properties.get(name))).stream()
        .map(ConfigurationViolation::ruleId)
        .toList();
  }

  @Test
  void acceptsCompleteDevelopmentConfiguration() {
    assertThat(ruleIds(valid())).isEmpty();
  }

  @Test
  void rejectsMissingEnvironment() {
    Map<String, String> properties = valid();
    properties.remove(ConfigurationRules.ENVIRONMENT);
    assertThat(ruleIds(properties)).containsExactly("FG-CFG-ENVIRONMENT");
  }

  @ParameterizedTest
  @ValueSource(strings = {"dev", "prod", "", " ", "PRODUCTION;DEV"})
  void rejectsUnknownOrNonCanonicalEnvironment(String environment) {
    Map<String, String> properties = valid();
    properties.put(ConfigurationRules.ENVIRONMENT, environment);
    assertThat(ruleIds(properties)).contains("FG-CFG-ENVIRONMENT");
  }

  @ParameterizedTest
  @ValueSource(strings = {"PILOT", "PRODUCTION"})
  void rejectsDevelopmentFixturesOutsideDevAndCi(String environment) {
    Map<String, String> properties = valid();
    properties.put(ConfigurationRules.ENVIRONMENT, environment);
    properties.put(ConfigurationRules.DEV_SYNTHETIC_FIXTURES, "true");
    assertThat(ruleIds(properties)).containsExactly("FG-CFG-DEV-FEATURE");
  }

  @Test
  void rejectsDevelopmentFixturesWhenEnvironmentUnknown() {
    Map<String, String> properties = valid();
    properties.remove(ConfigurationRules.ENVIRONMENT);
    properties.put(ConfigurationRules.DEV_SYNTHETIC_FIXTURES, "TRUE");
    assertThat(ruleIds(properties)).contains("FG-CFG-DEV-FEATURE");
  }

  @Test
  void allowsDevelopmentFixturesInCi() {
    Map<String, String> properties = valid();
    properties.put(ConfigurationRules.ENVIRONMENT, "CI");
    properties.put(ConfigurationRules.DEV_SYNTHETIC_FIXTURES, "true");
    assertThat(ruleIds(properties)).isEmpty();
  }

  @ParameterizedTest
  @ValueSource(
      strings = {"jdbc:h2:mem:test", "jdbc:sqlite:x.db", "jdbc:hsqldb:mem:x", "postgresql://x/y"})
  void rejectsNonPostgresDatasource(String url) {
    Map<String, String> properties = valid();
    properties.put(ConfigurationRules.DATASOURCE_URL, url);
    assertThat(ruleIds(properties)).containsExactly("FG-CFG-DB-URL");
  }

  @ParameterizedTest
  @ValueSource(strings = {"postgres", "fuzegate_admin", "FUZEGATE_MIGRATOR", ""})
  void rejectsPrivilegedOrMissingDatabaseRole(String username) {
    Map<String, String> properties = valid();
    properties.put(ConfigurationRules.DATASOURCE_USERNAME, username);
    assertThat(ruleIds(properties)).contains("FG-CFG-DB-ROLE");
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "__GENERATE_WITH_scripts_dev_py_secrets__",
        "short",
        "change-me-change-me-change-me-please",
        "<fill-in-a-real-password-value-here>",
        "passwordpasswordpasswordpassword",
        "   "
      })
  void rejectsWeakOrPlaceholderPasswords(String password) {
    Map<String, String> properties = valid();
    properties.put(ConfigurationRules.DATASOURCE_PASSWORD, password);
    assertThat(ruleIds(properties)).containsExactly("FG-CFG-DB-PASSWORD");
  }

  @Test
  void violationMessagesNeverContainTheSecretValue() {
    String sentinel = "__SENTINEL-SECRET-VALUE-THAT-MUST-NOT-LEAK__";
    Map<String, String> properties = valid();
    properties.put(ConfigurationRules.DATASOURCE_PASSWORD, sentinel);
    properties.put(ConfigurationRules.DATASOURCE_USERNAME, "postgres");
    List<ConfigurationViolation> violations =
        ConfigurationRules.check(name -> Optional.ofNullable(properties.get(name)));
    assertThat(violations).isNotEmpty();
    assertThat(new InvalidConfigurationException(violations).getMessage()).doesNotContain(sentinel);
  }
}
