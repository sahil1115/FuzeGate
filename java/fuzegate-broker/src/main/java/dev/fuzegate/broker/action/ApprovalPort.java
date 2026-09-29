package dev.fuzegate.broker.action;

import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
import dev.fuzegate.domain.approval.ApprovalOpenings;
import dev.fuzegate.domain.approval.ReplyApprovalOpenings;
import dev.fuzegate.identity.ServiceTokens;
import dev.fuzegate.identity.TokenIssuer;
import dev.fuzegate.identity.TokenProfile;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Clock;
import java.time.Duration;

/**
 * Opens exact-action approval requests in the control plane (Phase 10), which alone computes the
 * requirement and the trusted preview and alone records approvals. The broker learns the request
 * id; the grant is issued later to the database, never to the broker's caller.
 */
public interface ApprovalPort {

  Opening open(ApprovalOpenings opening);

  /** Opens a customer.reply approval (Phase 12). */
  default Opening openReply(ReplyApprovalOpenings opening) {
    return new Unavailable("REPLY_APPROVALS_NOT_CONFIGURED");
  }

  /** Opening outcome. */
  sealed interface Opening permits Opened, Refused, Unavailable {}

  /**
   * The request is open (or an identical pending one already was).
   *
   * @param approvalId request id
   */
  record Opened(String approvalId) implements Opening {}

  /**
   * The control plane refused to open it (a hard denial, a stale task, a full queue...).
   *
   * @param reason stable reason
   */
  record Refused(String reason) implements Opening {}

  /**
   * The control plane could not be asked.
   *
   * @param reason stable reason
   */
  record Unavailable(String reason) implements Opening {}

  /** Over the control service's internal route, with a control-audience service token. */
  final class Http implements ApprovalPort {

    static final String PATH = "/internal/v1/approval-requests";
    static final String REPLY_PATH = "/internal/v1/reply-approval-requests";

    private final URI endpoint;
    private final URI replyEndpoint;
    private final TokenIssuer serviceIssuer;
    private final Clock clock;
    private final HttpClient http;

    public Http(String controlBaseUrl, TokenIssuer serviceIssuer, Clock clock) {
      String base =
          controlBaseUrl.endsWith("/")
              ? controlBaseUrl.substring(0, controlBaseUrl.length() - 1)
              : controlBaseUrl;
      this.endpoint = URI.create(base + PATH);
      this.replyEndpoint = URI.create(base + REPLY_PATH);
      String scheme = endpoint.getScheme();
      if (!"http".equals(scheme) && !"https".equals(scheme)) {
        throw new IllegalArgumentException("control base URL must be http or https");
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
    public Opening open(ApprovalOpenings opening) {
      return post(endpoint, opening.bytes());
    }

    @Override
    public Opening openReply(ReplyApprovalOpenings opening) {
      return post(replyEndpoint, opening.bytes());
    }

    private Opening post(URI target, byte[] body) {
      String token =
          ServiceTokens.issue(
              serviceIssuer,
              TokenProfile.controlService(serviceIssuer.issuer()),
              body,
              clock.instant());
      HttpRequest request =
          HttpRequest.newBuilder(target)
              .timeout(Duration.ofSeconds(10))
              .header("Authorization", "Bearer " + token)
              .header("Content-Type", "application/json")
              .POST(HttpRequest.BodyPublishers.ofByteArray(body))
              .build();
      try {
        HttpResponse<InputStream> response =
            http.send(request, HttpResponse.BodyHandlers.ofInputStream());
        byte[] bytes;
        try (InputStream in = response.body()) {
          bytes = in.readNBytes(4_097);
        }
        String field = response.statusCode() == 200 ? "approval_id" : "error";
        String value = member(bytes, field);
        if (response.statusCode() == 200 && value != null) {
          return new Opened(value);
        }
        String reason = value != null && value.matches("[A-Z][A-Z0-9_]{1,63}") ? value : "REFUSED";
        return response.statusCode() >= 500 ? new Unavailable(reason) : new Refused(reason);
      } catch (IOException e) {
        return new Unavailable("CONTROL_UNAVAILABLE");
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        return new Unavailable("CONTROL_UNAVAILABLE");
      }
    }

    private static String member(byte[] body, String name) {
      try {
        JsonValue v =
            StrictJsonParser.parseObject(body, ParseLimits.TRUSTED_RECORD).get(name).orElse(null);
        return v instanceof JsonString s ? s.value() : null;
      } catch (RuntimeException e) {
        return null;
      }
    }
  }
}
