package dev.fuzegate.supervisor.actuator;

import dev.fuzegate.contracts.json.JsonArray;
import dev.fuzegate.contracts.json.JsonNull;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.JsonValue;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
import dev.fuzegate.supervisor.kill.Quiescence;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

/**
 * The Kubernetes actuator (Phase 11, ADR-0016). It uses the supervisor's own service-account token,
 * which RBAC restricts to listing, labelling and deleting pods in the workload namespace; the
 * workload itself holds no platform credential and cannot reach the API server.
 *
 * <ul>
 *   <li><b>Egress cut:</b> matching pods are labelled {@value #CONTAINED}{@code =true}. The
 *       workload's only allow policies (egress to the broker; the broker's ingress from it) select
 *       pods without that label, so the default-deny policy applies to new connections at once.
 *   <li><b>Stop:</b> matching pods are deleted with no grace period.
 *   <li><b>Observation:</b> the pods are listed again; only an empty list is a confirmed stop.
 * </ul>
 *
 * Workloads are matched by the {@value #TENANT} and {@value #RUN} labels the trusted deployment
 * sets. Only metadata is read. Nothing here touches the database.
 */
public final class KubernetesActuator implements WorkloadActuator {

  public static final String CONTAINED = "fuzegate.dev/contained";
  public static final String TENANT = "fuzegate.dev/tenant";
  public static final String RUN = "fuzegate.dev/run";

  private static final Pattern LABEL_VALUE =
      Pattern.compile("[A-Za-z0-9]([A-Za-z0-9._-]{0,61}[A-Za-z0-9])?");
  private static final Pattern NAME = Pattern.compile("[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?");
  private static final Duration TIMEOUT = Duration.ofSeconds(5);
  private static final ParseLimits LIMITS = new ParseLimits(4 * 1024 * 1024, 64, 65_536, 10_000);
  private static final String METADATA_LIST =
      "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1";

  private final HttpClient http;
  private final URI api;
  private final Path tokenFile;
  private final String namespace;

  KubernetesActuator(HttpClient http, URI api, Path tokenFile, String namespace) {
    if (!NAME.matcher(namespace).matches()) {
      throw new IllegalArgumentException("namespace");
    }
    this.http = http;
    this.api = api;
    this.tokenFile = tokenFile;
    this.namespace = namespace;
  }

  /** An actuator trusting only the cluster CA for the API server. */
  public static KubernetesActuator of(String apiUrl, String tokenFile, String caFile, String ns) {
    try {
      CertificateFactory certificates = CertificateFactory.getInstance("X.509");
      KeyStore trust = KeyStore.getInstance(KeyStore.getDefaultType());
      trust.load(null, null);
      try (InputStream in = Files.newInputStream(Path.of(caFile))) {
        int i = 0;
        for (Certificate certificate : certificates.generateCertificates(in)) {
          trust.setCertificateEntry("cluster-ca-" + i++, certificate);
        }
      }
      TrustManagerFactory factory =
          TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
      factory.init(trust);
      SSLContext tls = SSLContext.getInstance("TLS");
      tls.init(null, factory.getTrustManagers(), null);
      HttpClient http =
          HttpClient.newBuilder()
              .sslContext(tls)
              .connectTimeout(Duration.ofSeconds(2))
              .followRedirects(HttpClient.Redirect.NEVER)
              .build();
      URI api = URI.create(apiUrl);
      if (!"https".equals(api.getScheme())) {
        throw new IllegalArgumentException("the Kubernetes API must be https");
      }
      return new KubernetesActuator(http, api, Path.of(tokenFile), ns);
    } catch (IOException | GeneralSecurityException e) {
      throw new IllegalStateException("FG-CFG-SUPERVISOR-KUBERNETES: cluster CA unreadable", e);
    }
  }

  private record Pod(String name, boolean contained, boolean deleting) {}

  @Override
  public Result cutEgress(Scope scope) {
    return apply(
        scope,
        pod -> !pod.contained() && !pod.deleting(),
        pod -> patchLabel(pod.name(), new JsonString("true")));
  }

  @Override
  public Result stopWorkload(Scope scope) {
    return apply(scope, pod -> !pod.deleting(), pod -> delete(pod.name()));
  }

  @Override
  public Result restoreEgress(Scope scope) {
    return apply(scope, Pod::contained, pod -> patchLabel(pod.name(), JsonNull.INSTANCE));
  }

  @Override
  public Observation observe(Scope scope) {
    Optional<List<Pod>> pods = list(scope);
    if (pods.isEmpty()) {
      return new Observation(
          Quiescence.RuntimeState.UNREACHABLE, Quiescence.Egress.UNREACHABLE, -1);
    }
    List<Pod> found = pods.get();
    if (found.isEmpty()) {
      return new Observation(
          Quiescence.RuntimeState.CONFIRMED_STOPPED, Quiescence.Egress.CUT_CONFIRMED, 0);
    }
    boolean allCut = found.stream().allMatch(Pod::contained);
    return new Observation(
        Quiescence.RuntimeState.STILL_RUNNING,
        allCut ? Quiescence.Egress.CUT_CONFIRMED : Quiescence.Egress.NOT_CUT,
        found.size());
  }

  private interface Step {
    int send(Pod pod) throws IOException, InterruptedException;
  }

  private Result apply(Scope scope, java.util.function.Predicate<Pod> needed, Step step) {
    Optional<List<Pod>> pods = list(scope);
    if (pods.isEmpty()) {
      return new Result(Status.UNREACHABLE, 0, "API_UNREACHABLE");
    }
    int affected = 0;
    int matched = 0;
    for (Pod pod : pods.get()) {
      if (!needed.test(pod)) {
        continue;
      }
      matched++;
      int status;
      try {
        status = step.send(pod);
      } catch (IOException e) {
        return new Result(Status.UNREACHABLE, affected, "API_UNREACHABLE");
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        return new Result(Status.UNREACHABLE, affected, "INTERRUPTED");
      }
      if (status == 200 || status == 202 || status == 404) {
        affected++;
      } else {
        return new Result(Status.REFUSED, affected, "API_STATUS_" + status);
      }
    }
    return matched == 0
        ? new Result(Status.NOTHING_MATCHED, 0, "NO_MATCHING_WORKLOAD")
        : new Result(Status.APPLIED, affected, "APPLIED");
  }

  private Optional<List<Pod>> list(Scope scope) {
    if (!LABEL_VALUE.matcher(scope.tenant()).matches()
        || scope.run().map(r -> !LABEL_VALUE.matcher(r).matches()).orElse(false)) {
      throw new IllegalArgumentException("scope label value");
    }
    String selector =
        TENANT + "=" + scope.tenant() + scope.run().map(r -> "," + RUN + "=" + r).orElse("");
    URI uri =
        api.resolve(
            "/api/v1/namespaces/"
                + namespace
                + "/pods?labelSelector="
                + URLEncoder.encode(selector, StandardCharsets.UTF_8));
    try {
      HttpResponse<byte[]> response =
          http.send(
              authorized(HttpRequest.newBuilder(uri)).header("Accept", METADATA_LIST).GET().build(),
              HttpResponse.BodyHandlers.ofByteArray());
      if (response.statusCode() != 200) {
        return Optional.empty();
      }
      JsonObject body = StrictJsonParser.parseObject(response.body(), LIMITS);
      List<Pod> pods = new ArrayList<>();
      // The API server answers an empty list with "items": null (not []): no matching pod.
      JsonValue items = body.get("items").orElse(JsonNull.INSTANCE);
      if (items instanceof JsonNull) {
        return Optional.of(List.of());
      }
      if (!(items instanceof JsonArray array)) {
        return Optional.empty();
      }
      for (JsonValue item : array.items()) {
        JsonObject metadata = (JsonObject) ((JsonObject) item).get("metadata").orElseThrow();
        String name = ((JsonString) metadata.get("name").orElseThrow()).value();
        boolean contained =
            metadata
                        .get("labels")
                        .map(l -> ((JsonObject) l).members())
                        .orElse(Map.of())
                        .get(CONTAINED)
                    instanceof JsonString s
                && "true".equals(s.value());
        boolean deleting = metadata.get("deletionTimestamp").isPresent();
        if (NAME.matcher(name).matches()) {
          pods.add(new Pod(name, contained, deleting));
        }
      }
      return Optional.of(pods);
    } catch (IOException | RuntimeException e) {
      return Optional.empty();
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      return Optional.empty();
    }
  }

  private int patchLabel(String pod, JsonValue value) throws IOException, InterruptedException {
    String body =
        "{\"metadata\":{\"labels\":{\""
            + CONTAINED
            + "\":"
            + (value instanceof JsonString s ? "\"" + s.value() + "\"" : "null")
            + "}}}";
    return http.send(
            authorized(HttpRequest.newBuilder(podUri(pod, "")))
                .header("Content-Type", "application/merge-patch+json")
                .method("PATCH", HttpRequest.BodyPublishers.ofString(body))
                .build(),
            HttpResponse.BodyHandlers.discarding())
        .statusCode();
  }

  private int delete(String pod) throws IOException, InterruptedException {
    return http.send(
            authorized(HttpRequest.newBuilder(podUri(pod, "?gracePeriodSeconds=0")))
                .DELETE()
                .build(),
            HttpResponse.BodyHandlers.discarding())
        .statusCode();
  }

  private URI podUri(String pod, String query) {
    return api.resolve("/api/v1/namespaces/" + namespace + "/pods/" + pod + query);
  }

  private HttpRequest.Builder authorized(HttpRequest.Builder builder) throws IOException {
    String token = Files.readString(tokenFile, StandardCharsets.US_ASCII).strip();
    return builder.timeout(TIMEOUT).header("Authorization", "Bearer " + token);
  }

  @Override
  public String toString() {
    return "KubernetesActuator[" + api.getHost() + ", " + namespace + ", token redacted]";
  }
}
