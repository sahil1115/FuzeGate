package dev.fuzegate.testing;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import org.springframework.boot.SpringApplication;
import org.springframework.context.ConfigurableApplicationContext;

/**
 * Starts a real FuzeGate service on a random port and talks to it over HTTP. Properties are passed
 * as command-line arguments (highest precedence) so ambient environment variables cannot change
 * what a test verifies.
 */
public final class ServiceUnderTest implements AutoCloseable {

  private final ConfigurableApplicationContext context;
  private final HttpClient http;
  private final int port;

  private ServiceUnderTest(ConfigurableApplicationContext context) {
    this.context = context;
    this.port = Integer.parseInt(context.getEnvironment().getRequiredProperty("local.server.port"));
    this.http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
  }

  public static ServiceUnderTest start(Class<?> application, Map<String, String> properties) {
    Map<String, String> effective = new LinkedHashMap<>();
    effective.put("spring.config.name", configName(application));
    effective.putAll(properties);
    String[] args =
        effective.entrySet().stream()
            .map(entry -> "--" + entry.getKey() + "=" + entry.getValue())
            .toArray(String[]::new);
    return new ServiceUnderTest(SpringApplication.run(application, args));
  }

  /**
   * Each service reads {@code fuzegate-<service>.yaml} rather than {@code application.yaml}, so
   * several services can run in one JVM without reading each other's configuration.
   */
  static String configName(Class<?> application) {
    String simple = application.getSimpleName();
    if (!simple.endsWith("Application")) {
      throw new IllegalArgumentException("not a FuzeGate application class: " + simple);
    }
    return "fuzegate-"
        + simple.substring(0, simple.length() - "Application".length()).toLowerCase(Locale.ROOT);
  }

  /** Baseline valid properties for a service connecting as {@code role}. */
  public static Map<String, String> baseProperties(String jdbcUrl, String role, String password) {
    Map<String, String> properties = new LinkedHashMap<>();
    properties.put("server.port", "0");
    properties.put("fuzegate.environment", "CI");
    properties.put("spring.datasource.url", jdbcUrl);
    properties.put("spring.datasource.username", role);
    properties.put("spring.datasource.password", password);
    return properties;
  }

  public ConfigurableApplicationContext context() {
    return context;
  }

  public int port() {
    return port;
  }

  public String baseUrl() {
    return "http://127.0.0.1:" + port;
  }

  public HttpResponse<String> post(String path, byte[] body, Map<String, String> headers) {
    HttpRequest.Builder request =
        HttpRequest.newBuilder(URI.create(baseUrl() + path))
            .timeout(Duration.ofSeconds(20))
            .header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofByteArray(body));
    headers.forEach(request::header);
    try {
      return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
    } catch (IOException e) {
      throw new IllegalStateException("HTTP request failed: " + path, e);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException("Interrupted: " + path, e);
    }
  }

  public HttpResponse<String> get(String path) {
    return get(path, Map.of());
  }

  public HttpResponse<String> get(String path, Map<String, String> headers) {
    HttpRequest.Builder request =
        HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
            .timeout(Duration.ofSeconds(20))
            .GET();
    headers.forEach(request::header);
    try {
      return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
    } catch (IOException e) {
      throw new IllegalStateException("HTTP request failed: " + path, e);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException("Interrupted: " + path, e);
    }
  }

  @Override
  public void close() {
    http.close();
    context.close();
  }
}
