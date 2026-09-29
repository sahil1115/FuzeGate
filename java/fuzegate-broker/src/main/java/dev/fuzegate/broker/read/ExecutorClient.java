package dev.fuzegate.broker.read;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.read.SupportReadData;
import dev.fuzegate.contracts.read.SupportReadEnvelope;
import dev.fuzegate.identity.ServiceTokens;
import dev.fuzegate.identity.TokenIssuer;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Clock;
import java.time.Duration;

/**
 * Calls the executor's support.read route with the broker's own service identity. The broker never
 * holds the protected system's credential; it only asks the credential-owning executor to act.
 */
public final class ExecutorClient implements SupportReads {

  static final String PATH = "/internal/v1/support-read";

  /** Result of one executor call. */
  public sealed interface Result permits Served, NotFound, Failed {}

  /**
   * The executor served the read.
   *
   * @param data validated data
   */
  public record Served(SupportReadData data) implements Result {}

  /** The protected system has no such resource for the allowed customers. */
  public record NotFound() implements Result {}

  /**
   * The read failed closed.
   *
   * @param reason stable reason code
   */
  public record Failed(String reason) implements Result {}

  private final URI endpoint;
  private final TokenIssuer serviceIssuer;
  private final Clock clock;
  private final HttpClient http;

  public ExecutorClient(String executorBaseUrl, TokenIssuer serviceIssuer, Clock clock) {
    String base =
        executorBaseUrl.endsWith("/")
            ? executorBaseUrl.substring(0, executorBaseUrl.length() - 1)
            : executorBaseUrl;
    this.endpoint = URI.create(base + PATH);
    String scheme = endpoint.getScheme();
    if (!"http".equals(scheme) && !"https".equals(scheme)) {
      throw new IllegalArgumentException("executor base URL must be http or https");
    }
    this.serviceIssuer = serviceIssuer;
    this.clock = clock;
    this.http =
        HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(2))
            .followRedirects(HttpClient.Redirect.NEVER)
            .proxy(HttpClient.Builder.NO_PROXY)
            .version(HttpClient.Version.HTTP_1_1)
            .build();
  }

  @Override
  public Result read(SupportReadEnvelope envelope) {
    byte[] body = CanonicalJson.bytes(envelope.toJson());
    String token = ServiceTokens.issue(serviceIssuer, body, clock.instant());
    HttpRequest request =
        HttpRequest.newBuilder(endpoint)
            .timeout(Duration.ofSeconds(10))
            .header("Authorization", "Bearer " + token)
            .header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofByteArray(body))
            .build();
    HttpResponse<InputStream> response;
    try {
      response = http.send(request, HttpResponse.BodyHandlers.ofInputStream());
    } catch (IOException e) {
      return new Failed("EXECUTOR_UNAVAILABLE");
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      return new Failed("EXECUTOR_UNAVAILABLE");
    }
    try (InputStream in = response.body()) {
      byte[] bytes = in.readNBytes(SupportReadData.MAX_BYTES + 1);
      if (response.statusCode() == 404) {
        return new NotFound();
      }
      if (response.statusCode() != 200) {
        return new Failed("EXECUTOR_REFUSED");
      }
      if (bytes.length > SupportReadData.MAX_BYTES) {
        return new Failed("RESPONSE_TOO_LARGE");
      }
      return new Served(SupportReadData.parse(bytes));
    } catch (IOException e) {
      return new Failed("EXECUTOR_UNAVAILABLE");
    } catch (ContractViolation e) {
      return new Failed("MALFORMED_RESPONSE");
    }
  }
}
