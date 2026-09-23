package dev.fuzegate.testing;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.LinkedHashMap;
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
    String[] args =
        properties.entrySet().stream()
            .map(entry -> "--" + entry.getKey() + "=" + entry.getValue())
            .toArray(String[]::new);
    return new ServiceUnderTest(SpringApplication.run(application, args));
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
