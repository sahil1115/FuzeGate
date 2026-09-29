package dev.fuzegate.provider;

import java.util.Locale;
import java.util.regex.Pattern;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Provider credentials, stored only as SHA-256 hashes of randomly generated API keys: the executor
 * key (support reads and refunds) and a separate audit key (read-only access to the logs, used by
 * tests as an independent oracle). The provider never sees FuzeGate's own credentials.
 *
 * @param executorKeySha256 hex SHA-256 of the executor's API key
 * @param auditKeySha256 hex SHA-256 of the audit API key
 */
@ConfigurationProperties("provider")
public record ProviderProperties(String executorKeySha256, String auditKeySha256) {

  private static final Pattern SHA256_HEX = Pattern.compile("[0-9a-f]{64}");

  public ProviderProperties {
    executorKeySha256 = requireHash(executorKeySha256, "provider.executor-key-sha256");
    auditKeySha256 = requireHash(auditKeySha256, "provider.audit-key-sha256");
    if (executorKeySha256.equals(auditKeySha256)) {
      throw new IllegalArgumentException("provider executor and audit keys must differ");
    }
  }

  private static String requireHash(String value, String name) {
    String normalized = value == null ? "" : value.strip().toLowerCase(Locale.ROOT);
    if (!SHA256_HEX.matcher(normalized).matches()) {
      throw new IllegalArgumentException(name + " must be a hex SHA-256 value");
    }
    return normalized;
  }
}
