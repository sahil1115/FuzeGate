package dev.fuzegate.e2e;

import com.nimbusds.jose.jwk.ECKey;
import dev.fuzegate.adapters.transport.ApprovedDestination;
import dev.fuzegate.adapters.transport.Cidr;
import dev.fuzegate.adapters.transport.HostResolver;
import dev.fuzegate.contracts.json.CanonicalJson;
import dev.fuzegate.contracts.json.JsonObject;
import dev.fuzegate.contracts.json.JsonString;
import dev.fuzegate.contracts.json.ParseLimits;
import dev.fuzegate.contracts.json.StrictJsonParser;
import dev.fuzegate.executor.containment.ContainmentGateway;
import dev.fuzegate.executor.credential.RotatingCredentialProvider;
import dev.fuzegate.identity.ReplayGuard;
import dev.fuzegate.identity.ServiceTokens;
import dev.fuzegate.identity.SigningKeys;
import dev.fuzegate.identity.TokenIssuer;
import dev.fuzegate.identity.TokenProfile;
import dev.fuzegate.identity.TokenVerifier;
import dev.fuzegate.identity.TrustRoot;
import dev.fuzegate.supervisor.actuator.WorkloadActuator;
import dev.fuzegate.supervisor.kill.ExecutorContainment;
import dev.fuzegate.supervisor.kill.KillCoordinator;
import dev.fuzegate.supervisor.kill.KillLatch;
import dev.fuzegate.supervisor.kill.KillStore;
import dev.fuzegate.supervisor.kill.Quiescence;
import dev.fuzegate.testing.DbRole;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import javax.sql.DataSource;

/**
 * TEST-ONLY Phase 11 rig: the supervisor's production containment classes (coordinator, store,
 * latch) over the harness database as the supervisor role, the executor's production containment
 * gateway called in process with real supervisor service tokens (its own issuer and trust root),
 * and a recording workload actuator standing in for the Kubernetes API, which component tests do
 * not have (ENV-CONTAIN exercises the real one). The recording actuator reports what a platform
 * would after a stop only once asked to stop: it never claims a stop it was not asked for.
 */
final class ContainmentRig implements AutoCloseable {

  static final String SUPERVISOR_ISSUER = "https://supervisor.p11.test";

  /** An in-memory workload platform: pods per tenant/run, labels and deletions recorded. */
  static final class RecordingActuator implements WorkloadActuator {
    final List<String> calls = new CopyOnWriteArrayList<>();
    volatile boolean running = true;
    volatile boolean cut;
    volatile boolean reachable = true;
    // Independent failure of the stop step only (cut and stop are observed separately).
    volatile boolean stopReachable = true;
    // Injected exceptions, per operation (the call is recorded before it throws).
    volatile boolean cutThrows;
    volatile boolean stopThrows;
    volatile boolean observeThrows;

    @Override
    public Result cutEgress(Scope scope) {
      calls.add("cut " + scope);
      if (cutThrows) {
        throw new IllegalStateException("injected cut failure");
      }
      if (!reachable) {
        return new Result(Status.UNREACHABLE, 0, "API_UNREACHABLE");
      }
      cut = true;
      return new Result(Status.APPLIED, 1, "APPLIED");
    }

    @Override
    public Result stopWorkload(Scope scope) {
      calls.add("stop " + scope);
      if (stopThrows) {
        throw new IllegalStateException("injected stop failure");
      }
      if (!reachable || !stopReachable) {
        return new Result(Status.UNREACHABLE, 0, "API_UNREACHABLE");
      }
      running = false;
      return new Result(Status.APPLIED, 1, "APPLIED");
    }

    @Override
    public Result restoreEgress(Scope scope) {
      calls.add("restore " + scope);
      cut = false;
      return new Result(Status.NOTHING_MATCHED, 0, "NO_MATCHING_WORKLOAD");
    }

    @Override
    public Observation observe(Scope scope) {
      if (observeThrows) {
        throw new IllegalStateException("injected observation failure");
      }
      if (!reachable) {
        return new Observation(
            Quiescence.RuntimeState.UNREACHABLE, Quiescence.Egress.UNREACHABLE, -1);
      }
      return running
          ? new Observation(
              Quiescence.RuntimeState.STILL_RUNNING,
              cut ? Quiescence.Egress.CUT_CONFIRMED : Quiescence.Egress.NOT_CUT,
              1)
          : new Observation(
              Quiescence.RuntimeState.CONFIRMED_STOPPED,
              cut ? Quiescence.Egress.CUT_CONFIRMED : Quiescence.Egress.NOT_CUT,
              0);
    }
  }

  final DispatchHarness h;
  final RecordingActuator actuator = new RecordingActuator();
  final TokenIssuer supervisorIssuer;
  final ContainmentGateway gateway;
  final RotatingCredentialProvider credentials;
  final KillStore store;
  final KillLatch latch;
  final KillCoordinator coordinator;
  final ExecutorService workers;

  ContainmentRig(DispatchHarness h) {
    this(h, h.world.dataSource(DbRole.SUPERVISOR));
  }

  ContainmentRig(DispatchHarness h, DataSource supervisorData) {
    this(h, supervisorData, Optional.empty());
  }

  /** A rig whose latch is kept in {@code latchDirectory} (a real local file), when present. */
  ContainmentRig(DispatchHarness h, DataSource supervisorData, Optional<Path> latchDirectory) {
    this(h, supervisorData, latchDirectory, Executors.newFixedThreadPool(2));
  }

  /** A rig whose containment runs on {@code workers} (a test may make it refuse work). */
  ContainmentRig(
      DispatchHarness h,
      DataSource supervisorData,
      Optional<Path> latchDirectory,
      ExecutorService workers) {
    this.h = h;
    this.workers = workers;
    this.latch = new KillLatch(latchDirectory);
    ECKey key = SigningKeys.generate("sup-p11-k1");
    this.supervisorIssuer = new TokenIssuer(key, SUPERVISOR_ISSUER);
    this.credentials = new RotatingCredentialProvider(h.credentials(h.credentialFile));
    this.gateway =
        ContainmentGateway.forDestination(
            new TokenVerifier(
                TokenProfile.supervisorService(SUPERVISOR_ISSUER),
                TrustRoot.parse(SigningKeys.publicJwkSet(key)),
                ServiceTokens.CLAIMS),
            new ReplayGuard(1_000, TokenProfile.DEFAULT_CLOCK_SKEW),
            ApprovedDestination.fromBaseUrl(
                DispatchHarness.PAYMENTS,
                h.world.p.provider.baseUrl(),
                List.of(Cidr.parse(Pipeline.PROVIDER_RANGE)),
                List.of()),
            credentials,
            HostResolver.SYSTEM,
            h.world.dataSource(DbRole.EXECUTOR),
            Clock.systemUTC());
    this.store = new KillStore(supervisorData);
    this.coordinator =
        new KillCoordinator(
            store,
            latch,
            actuator,
            executorContainment(),
            workers,
            Clock.systemUTC(),
            Duration.ofMillis(200));
  }

  /** The supervisor's executor client, calling the real gateway in process with its tokens. */
  ExecutorContainment executorContainment() {
    return new ExecutorContainment() {
      @Override
      public Optional<Quiescence.JobCancellation> cancelJob(String tenant, String actionId) {
        byte[] body =
            CanonicalJson.bytes(
                JsonObject.builder().put("tenant_id", tenant).put("action_id", actionId).build());
        ContainmentGateway.Answer a = gateway.cancelJob(token(body), body);
        if (a.status() != 200) {
          return Optional.empty();
        }
        JsonObject o = StrictJsonParser.parseObject(a.body(), ParseLimits.TRUSTED_RECORD);
        return Optional.of(
            new Quiescence.JobCancellation(
                ((JsonString) o.get("cancellation").orElseThrow()).value(),
                ((JsonString) o.get("provider_status").orElseThrow()).value()));
      }

      @Override
      public String rotateCredential(String destination) {
        byte[] body =
            CanonicalJson.bytes(JsonObject.builder().put("destination_id", destination).build());
        ContainmentGateway.Answer a = gateway.rotateCredential(token(body), body);
        if (a.status() != 200) {
          return "UNREACHABLE";
        }
        JsonObject o = StrictJsonParser.parseObject(a.body(), ParseLimits.TRUSTED_RECORD);
        return ((JsonString) o.get("result").orElseThrow()).value();
      }

      @Override
      public boolean configured() {
        return true;
      }
    };
  }

  /** A supervisor service token bound to these bytes. */
  String token(byte[] body) {
    return ServiceTokens.issue(
        supervisorIssuer,
        TokenProfile.supervisorService(SUPERVISOR_ISSUER),
        ServiceTokens.SUPERVISOR_SUBJECT,
        body,
        Instant.now());
  }

  /** Engages a kill and waits until its containment sequence recorded a verification. */
  Map<String, Object> killAndVerify(KillCoordinator.KillRequest request) throws Exception {
    KillCoordinator.Engagement e = coordinator.engage("op-p11", request);
    JsonObject report = awaitVerified(e.killId());
    return Map.of("engagement", e, "report", report);
  }

  JsonObject awaitVerified(String killId) throws InterruptedException {
    long deadline = System.nanoTime() + Duration.ofSeconds(60).toNanos();
    while (System.nanoTime() < deadline) {
      Optional<JsonObject> r = coordinator.report(killId, false);
      if (r.isPresent()
          && r.get()
              .get("steps")
              .map(s -> ((JsonObject) s).get("verification").isPresent())
              .orElse(false)) {
        return r.get();
      }
      Thread.sleep(200);
    }
    throw new AssertionError("containment of " + killId + " did not verify");
  }

  @Override
  public void close() {
    workers.shutdownNow();
  }
}
