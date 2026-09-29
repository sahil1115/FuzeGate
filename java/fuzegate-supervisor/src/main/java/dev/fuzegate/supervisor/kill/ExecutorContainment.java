package dev.fuzegate.supervisor.kill;

import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
import dev.fuzegate.identity.ServiceTokens;
import dev.fuzegate.identity.TokenIssuer;
import dev.fuzegate.identity.TokenProfile;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Clock;
import java.time.Duration;
import java.util.Optional;

/**
 * The supervisor's calls to the executor's containment routes (Phase 11): cancellation of a
 * recorded provider job by action, and rotation of the provider key the executor holds. The
 * supervisor holds no provider credential; the executor acts with its own. Each call carries the
 * supervisor's own service token, bound to the exact body.
 */
public interface ExecutorContainment {

  /** The executor's cancellation result, or empty when it could not be asked. */
  Optional<Quiescence.JobCancellation> cancelJob(String tenant, String actionId);

  /** The executor's rotation result (ROTATED, NOT_ROTATED, UNKNOWN, UNAVAILABLE) or UNREACHABLE. */
  String rotateCredential(String destination);

  /** Whether an executor is configured. */
  boolean configured();

  /** No executor configured: nothing can be cancelled or rotated, and the report says so. */
  ExecutorContainment NONE =
      new ExecutorContainment() {
        @Override
        public Optional<Quiescence.JobCancellation> cancelJob(String tenant, String actionId) {
          return Optional.empty();
        }

        @Override
        public String rotateCredential(String destination) {
          return "NOT_CONFIGURED";
        }

        @Override
        public boolean configured() {
          return false;
        }
      };

  /** Over HTTP to the executor's internal containment routes. */
  static ExecutorContainment http(URI baseUrl, TokenIssuer issuer, Clock clock) {
    HttpClient client =
        HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(2))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();
    return new ExecutorContainment() {
      @Override
      public Optional<Quiescence.JobCancellation> cancelJob(String tenant, String actionId) {
        Optional<JsonObject> answer =
            post(
                "/internal/v1/containment/job-cancellation",
                JsonObject.builder().put("tenant_id", tenant).put("action_id", actionId).build());
        return answer.flatMap(
            a ->
                string(a, "cancellation")
                    .flatMap(
                        c ->
                            string(a, "provider_status")
                                .map(p -> new Quiescence.JobCancellation(c, p))));
      }

      @Override
      public String rotateCredential(String destination) {
        return post(
                "/internal/v1/containment/credential-rotation",
                JsonObject.builder().put("destination_id", destination).build())
            .flatMap(a -> string(a, "result"))
            .orElse("UNREACHABLE");
      }

      @Override
      public boolean configured() {
        return true;
      }

      private Optional<JsonObject> post(String path, JsonObject request) {
        byte[] body = CanonicalJson.bytes(request);
        String token =
            ServiceTokens.issue(
                issuer,
                TokenProfile.supervisorService(issuer.issuer()),
                ServiceTokens.SUPERVISOR_SUBJECT,
                body,
                clock.instant());
        try {
          HttpResponse<byte[]> response =
              client.send(
                  HttpRequest.newBuilder(baseUrl.resolve(path))
                      .timeout(Duration.ofSeconds(15))
                      .header("Authorization", "Bearer " + token)
                      .header("Content-Type", "application/json")
                      .POST(HttpRequest.BodyPublishers.ofByteArray(body))
                      .build(),
                  HttpResponse.BodyHandlers.ofByteArray());
          if (response.statusCode() != 200) {
            return Optional.empty();
          }
          return Optional.of(
              StrictJsonParser.parseObject(response.body(), ParseLimits.TRUSTED_RECORD));
        } catch (IOException | RuntimeException e) {
          return Optional.empty();
        } catch (InterruptedException e) {
          Thread.currentThread().interrupt();
          return Optional.empty();
        }
      }
    };
  }

  private static Optional<String> string(JsonObject object, String name) {
    Optional<JsonValue> value = object.get(name);
    return value.isPresent() && value.get() instanceof JsonString s
        ? Optional.of(s.value())
        : Optional.empty();
  }
}
