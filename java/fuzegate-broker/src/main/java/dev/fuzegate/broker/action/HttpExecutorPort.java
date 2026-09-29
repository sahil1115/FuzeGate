package dev.fuzegate.broker.action;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.dispatch.DispatchOrder;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
import dev.fuzegate.domain.execution.RefundServices;
import dev.fuzegate.domain.execution.ReplyServices;
import dev.fuzegate.domain.release.ResolvedReply;
import dev.fuzegate.domain.resolution.ResolvedRefunds;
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
import java.util.Optional;

/**
 * {@link ExecutorPort} over the executor's internal routes, with the broker's service token for the
 * executor audience, bound to each exact body (single use at the executor).
 */
public final class HttpExecutorPort implements ExecutorPort {

  static final String RESOLUTION = "/internal/v1/refund-resolution";
  static final String LOOKUP = "/internal/v1/refund-lookup";
  static final String DISPATCH = "/internal/v1/dispatch";
  static final String REPLY_RESOLUTION = "/internal/v1/reply-resolution";
  static final String REPLY_LOOKUP = "/internal/v1/reply-lookup";
  private static final int MAX_ANSWER = 16 * 1024;

  private final String base;
  private final TokenIssuer serviceIssuer;
  private final Clock clock;
  private final HttpClient http;

  public HttpExecutorPort(String executorBaseUrl, TokenIssuer serviceIssuer, Clock clock) {
    this.base =
        executorBaseUrl.endsWith("/")
            ? executorBaseUrl.substring(0, executorBaseUrl.length() - 1)
            : executorBaseUrl;
    String scheme = URI.create(base).getScheme();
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
  public Resolution resolve(RefundServices.ResolutionRequest request) {
    Optional<Reply> reply = post(RESOLUTION, request.bytes(), Duration.ofSeconds(10));
    return reply.isEmpty()
        ? new Unavailable("EXECUTOR_UNAVAILABLE")
        : resolution(reply.get().status(), reply.get().body());
  }

  /** Classifies the executor's resolution answer (also used by in-process component tests). */
  public static Resolution resolution(int status, byte[] body) {
    if (status == 200) {
      try {
        return new Resolved(ResolvedRefunds.parse(body));
      } catch (ContractViolation | IllegalArgumentException e) {
        return new Unavailable("MALFORMED_RESPONSE");
      }
    }
    String code = code(body).orElse("EXECUTOR_REFUSED");
    return status == 422 ? new Rejected(code) : new Unavailable(code);
  }

  @Override
  public Lookup lookup(RefundServices.LookupRequest request) {
    Optional<Reply> reply = post(LOOKUP, request.bytes(), Duration.ofSeconds(10));
    return reply.isEmpty()
        ? new Unavailable("EXECUTOR_UNAVAILABLE")
        : lookup(reply.get().status(), reply.get().body());
  }

  /** Classifies the executor's lookup answer (also used by in-process component tests). */
  public static Lookup lookup(int status, byte[] body) {
    if (status != 200) {
      return new Unavailable(code(body).orElse("EXECUTOR_UNAVAILABLE"));
    }
    try {
      return new Found(RefundServices.parseAnswer(body));
    } catch (ContractViolation | IllegalArgumentException e) {
      return new Unavailable("MALFORMED_RESPONSE");
    }
  }

  @Override
  public ReplyResolution resolveReply(ReplyServices.ResolutionRequest request) {
    Optional<Reply> reply = post(REPLY_RESOLUTION, request.bytes(), Duration.ofSeconds(10));
    return reply.isEmpty()
        ? new Unavailable("EXECUTOR_UNAVAILABLE")
        : replyResolution(reply.get().status(), reply.get().body());
  }

  /** Classifies the executor's reply resolution (also used by in-process component tests). */
  public static ReplyResolution replyResolution(int status, byte[] body) {
    if (status == 200) {
      try {
        return new ReplyResolved(ResolvedReply.parse(body));
      } catch (ContractViolation | IllegalArgumentException e) {
        return new Unavailable("MALFORMED_RESPONSE");
      }
    }
    String code = code(body).orElse("EXECUTOR_REFUSED");
    return status == 422 ? new Rejected(code) : new Unavailable(code);
  }

  @Override
  public ReplyLookup lookupReply(ReplyServices.LookupRequest request) {
    Optional<Reply> reply = post(REPLY_LOOKUP, request.bytes(), Duration.ofSeconds(10));
    return reply.isEmpty()
        ? new Unavailable("EXECUTOR_UNAVAILABLE")
        : replyLookup(reply.get().status(), reply.get().body());
  }

  /** Classifies the executor's reply lookup (also used by in-process component tests). */
  public static ReplyLookup replyLookup(int status, byte[] body) {
    if (status != 200) {
      return new Unavailable(code(body).orElse("EXECUTOR_UNAVAILABLE"));
    }
    try {
      return new ReplyFound(ReplyServices.parseAnswer(body));
    } catch (ContractViolation | IllegalArgumentException e) {
      return new Unavailable("MALFORMED_RESPONSE");
    }
  }

  @Override
  public Dispatch dispatch(DispatchOrder order) {
    Optional<Reply> reply =
        post(DISPATCH, CanonicalJson.bytes(order.toJson()), Duration.ofSeconds(30));
    if (reply.isEmpty()) {
      return new Unavailable("EXECUTOR_UNAVAILABLE");
    }
    return new Answered(
        reply.get().status(),
        reply.get().status() == 200 ? "DISPATCHED" : code(reply.get().body()).orElse("REFUSED"));
  }

  private static final class Reply {
    private final int status;
    private final byte[] body;

    Reply(int status, byte[] body) {
      this.status = status;
      this.body = body;
    }

    int status() {
      return status;
    }

    byte[] body() {
      return body;
    }
  }

  private Optional<Reply> post(String path, byte[] body, Duration timeout) {
    String token = ServiceTokens.issue(serviceIssuer, body, clock.instant());
    HttpRequest request =
        HttpRequest.newBuilder(URI.create(base + path))
            .timeout(timeout)
            .header("Authorization", "Bearer " + token)
            .header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofByteArray(body))
            .build();
    try {
      HttpResponse<InputStream> response =
          http.send(request, HttpResponse.BodyHandlers.ofInputStream());
      try (InputStream in = response.body()) {
        byte[] bytes = in.readNBytes(MAX_ANSWER + 1);
        if (bytes.length > MAX_ANSWER) {
          return Optional.empty();
        }
        return Optional.of(new Reply(response.statusCode(), bytes));
      }
    } catch (IOException e) {
      return Optional.empty();
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      return Optional.empty();
    }
  }

  /** The stable error code of an executor error answer, if it has one. */
  static Optional<String> code(byte[] body) {
    try {
      JsonValue code =
          StrictJsonParser.parseObject(body, ParseLimits.TRUSTED_RECORD)
              .get("error_code")
              .orElse(null);
      return code instanceof JsonString s && s.value().matches("[A-Z][A-Z0-9_]{1,63}")
          ? Optional.of(s.value())
          : Optional.empty();
    } catch (RuntimeException e) {
      return Optional.empty();
    }
  }
}
