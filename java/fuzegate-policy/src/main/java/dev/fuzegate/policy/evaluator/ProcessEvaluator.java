package dev.fuzegate.policy.evaluator;

import dev.fuzegate.contracts.ContractViolation;
import dev.fuzegate.contracts.digest.Digest;
import dev.fuzegate.policy.cedar.CedarQuery;
import dev.fuzegate.policy.cedar.CedarSchema;
import dev.fuzegate.policy.evaluator.EvaluationResult.Failure;
import dev.fuzegate.policy.evaluator.EvaluatorProtocol.Request;
import dev.fuzegate.policy.evaluator.EvaluatorProtocol.Response;
import dev.fuzegate.policy.evaluator.EvaluatorProtocol.Status;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Evaluates policy in separate evaluator processes (ADR-0004 decision 5). The broker enforces the
 * deadline itself: when an evaluator does not answer in time, crashes, returns a malformed or
 * out-of-order frame, or reports a different schema, the process is terminated and the request is
 * denied. A bounded pool caps the number of evaluator processes; a request that cannot get one in
 * time is denied rather than queued without bound. Evaluator processes get an empty environment
 * except for the pinned native-library settings.
 */
public final class ProcessEvaluator implements PolicyEvaluator {

  private static final Logger LOG = LoggerFactory.getLogger(ProcessEvaluator.class);

  private final EvaluatorSettings settings;
  private final Semaphore permits;
  private final BlockingQueue<Worker> idle;
  private final AtomicLong seq = new AtomicLong();
  private final AtomicLong terminations = new AtomicLong();
  private final AtomicBoolean closed = new AtomicBoolean();

  public ProcessEvaluator(EvaluatorSettings settings) {
    this.settings = settings;
    this.permits = new Semaphore(settings.poolSize(), true);
    this.idle = new ArrayBlockingQueue<>(settings.poolSize());
  }

  /** Starts one evaluator ahead of the first request; returns whether it came up healthy. */
  public boolean warmUp() {
    Optional<Worker> worker = acquire();
    if (worker.isEmpty()) {
      return false;
    }
    release(worker.get(), true);
    return true;
  }

  /** How many evaluator processes were terminated for a timeout or protocol failure. */
  public long terminations() {
    return terminations.get();
  }

  @Override
  public Optional<Failure> prepare(LoadedPolicies policies) {
    Optional<Worker> acquired = acquire();
    if (acquired.isEmpty()) {
      return Optional.of(Failure.UNAVAILABLE);
    }
    Worker worker = acquired.get();
    try {
      Optional<Failure> failure = load(worker, policies);
      release(worker, failure.isEmpty() || failure.get() == Failure.INVALID_POLICIES);
      return failure;
    } catch (RuntimeException e) {
      release(worker, false);
      return Optional.of(Failure.UNAVAILABLE);
    }
  }

  @Override
  public EvaluationResult evaluate(LoadedPolicies policies, CedarQuery query) {
    Optional<Worker> acquired = acquire();
    if (acquired.isEmpty()) {
      return new EvaluationResult.Failed(Failure.UNAVAILABLE);
    }
    Worker worker = acquired.get();
    boolean healthy = false;
    try {
      if (!policies.digest().equals(worker.loaded)) {
        Optional<Failure> failure = load(worker, policies);
        if (failure.isPresent()) {
          healthy = failure.get() == Failure.INVALID_POLICIES;
          return new EvaluationResult.Failed(failure.get());
        }
      }
      long n = seq.incrementAndGet();
      Optional<Response> response =
          worker.call(
              Request.evaluate(n, policies.digest(), query), n, settings.evaluationTimeout());
      if (response.isEmpty()) {
        return new EvaluationResult.Failed(Failure.TIMEOUT);
      }
      Response r = response.get();
      healthy = true;
      if (r.status() == Status.DECISION) {
        return switch (r.verdict().orElseThrow()) {
          case ALLOW -> new EvaluationResult.Allowed(r.policies());
          case DENY -> new EvaluationResult.Denied(r.policies());
        };
      }
      if (r.status() == Status.FAILED) {
        return new EvaluationResult.Failed(
            switch (r.failure().orElseThrow()) {
              case INVALID_REQUEST -> Failure.INVALID_REQUEST;
              case INVALID_POLICIES -> Failure.INVALID_POLICIES;
              case EVALUATION_ERROR, STALE_BUNDLE, MALFORMED, INTERNAL -> Failure.EVALUATION_ERROR;
            });
      }
      healthy = false;
      return new EvaluationResult.Failed(Failure.UNAVAILABLE);
    } catch (WorkerFailure e) {
      healthy = false;
      return new EvaluationResult.Failed(Failure.UNAVAILABLE);
    } finally {
      release(worker, healthy);
    }
  }

  private Optional<Failure> load(Worker worker, LoadedPolicies policies) {
    long n = seq.incrementAndGet();
    Optional<Response> response;
    try {
      response = worker.call(Request.load(n, policies), n, settings.loadTimeout());
    } catch (WorkerFailure e) {
      return Optional.of(Failure.UNAVAILABLE);
    }
    if (response.isEmpty()) {
      return Optional.of(Failure.TIMEOUT);
    }
    if (response.get().status() == Status.LOADED) {
      worker.loaded = policies.digest();
      return Optional.empty();
    }
    if (response.get().status() == Status.FAILED) {
      worker.loaded = null;
      return Optional.of(Failure.INVALID_POLICIES);
    }
    return Optional.of(Failure.UNAVAILABLE);
  }

  private Optional<Worker> acquire() {
    if (closed.get()) {
      return Optional.empty();
    }
    try {
      if (!permits.tryAcquire(settings.acquireTimeout().toMillis(), TimeUnit.MILLISECONDS)) {
        return Optional.empty();
      }
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      return Optional.empty();
    }
    Worker worker = idle.poll();
    while (worker != null && !worker.alive()) {
      worker.kill();
      worker = idle.poll();
    }
    if (worker != null) {
      return Optional.of(worker);
    }
    try {
      return Optional.of(Worker.start(settings));
    } catch (WorkerFailure e) {
      LOG.warn("policy evaluator could not be started: {}", e.getMessage());
      permits.release();
      return Optional.empty();
    }
  }

  private void release(Worker worker, boolean healthy) {
    if (healthy && worker.alive() && !closed.get() && idle.offer(worker)) {
      permits.release();
      return;
    }
    if (!healthy) {
      terminations.incrementAndGet();
    }
    worker.kill();
    permits.release();
  }

  @Override
  public void close() {
    closed.set(true);
    Worker worker;
    while ((worker = idle.poll()) != null) {
      worker.kill();
    }
  }

  /** The evaluator process misbehaved (crash, bad frame, wrong sequence or schema). */
  static final class WorkerFailure extends Exception {
    private static final long serialVersionUID = 1L;

    WorkerFailure(String message) {
      super(message);
    }
  }

  /** One evaluator process with a reader thread; all calls on it are serialized by the pool. */
  static final class Worker {
    private final Process process;
    private final DataOutputStream out;

    /** Frames from the reader thread; an empty Optional marks end of stream or a bad frame. */
    private final BlockingQueue<Optional<byte[]>> responses = new ArrayBlockingQueue<>(2);

    private Digest loaded;

    private Worker(Process process) {
      this.process = process;
      this.out = new DataOutputStream(new BufferedOutputStream(process.getOutputStream()));
      Thread reader = new Thread(this::readLoop, "policy-evaluator-reader-" + process.pid());
      reader.setDaemon(true);
      reader.start();
      Thread drain = new Thread(this::drainStderr, "policy-evaluator-stderr-" + process.pid());
      drain.setDaemon(true);
      drain.start();
    }

    static Worker start(EvaluatorSettings settings) throws WorkerFailure {
      ProcessBuilder builder = new ProcessBuilder(settings.command());
      builder.environment().clear();
      builder.environment().putAll(settings.environment());
      Process process;
      try {
        process = builder.start();
      } catch (IOException e) {
        throw new WorkerFailure("evaluator process did not start");
      }
      Worker worker = new Worker(process);
      Optional<byte[]> first;
      try {
        first = worker.responses.poll(settings.startTimeout().toMillis(), TimeUnit.MILLISECONDS);
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        worker.kill();
        throw new WorkerFailure("interrupted while starting the evaluator");
      }
      Response ready = worker.parse(first);
      if (ready.status() != Status.READY
          || !ready.schemaDigest().orElseThrow().equals(CedarSchema.DIGEST)) {
        worker.kill();
        throw new WorkerFailure("evaluator reported a different schema or no READY");
      }
      return worker;
    }

    /**
     * Sends one request and waits at most {@code timeout} for its response.
     *
     * @return the response, or empty on timeout (the process has then been terminated)
     */
    Optional<Response> call(Request request, long expectedSeq, Duration timeout)
        throws WorkerFailure {
      try {
        EvaluatorProtocol.write(out, request.toBytes());
      } catch (IOException e) {
        kill();
        throw new WorkerFailure("evaluator input closed");
      }
      Optional<byte[]> frame;
      try {
        frame = responses.poll(timeout.toNanos(), TimeUnit.NANOSECONDS);
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        kill();
        throw new WorkerFailure("interrupted");
      }
      if (frame == null) {
        kill();
        return Optional.empty();
      }
      Response response = parse(frame);
      if (response.seq() != expectedSeq) {
        kill();
        throw new WorkerFailure("out-of-order evaluator response");
      }
      return Optional.of(response);
    }

    private Response parse(Optional<byte[]> frame) throws WorkerFailure {
      if (frame == null) {
        kill();
        throw new WorkerFailure("evaluator did not become ready in time");
      }
      if (frame.isEmpty()) {
        kill();
        throw new WorkerFailure("evaluator exited or sent an invalid frame");
      }
      try {
        return Response.parse(frame.get());
      } catch (ContractViolation e) {
        kill();
        throw new WorkerFailure("malformed evaluator response");
      }
    }

    boolean alive() {
      return process.isAlive();
    }

    void kill() {
      process.destroyForcibly();
    }

    private void readLoop() {
      try (DataInputStream in =
          new DataInputStream(new BufferedInputStream(process.getInputStream()))) {
        while (true) {
          Optional<byte[]> frame = EvaluatorProtocol.read(in, EvaluatorProtocol.MAX_RESPONSE_BYTES);
          if (frame.isEmpty()) {
            break;
          }
          // A second unrequested frame means the channel is broken: fail the worker.
          if (!responses.offer(frame)) {
            break;
          }
        }
      } catch (IOException | RuntimeException e) {
        // Malformed length, truncated frame or closed pipe: fall through to EOF.
      }
      responses.offer(Optional.empty());
      process.destroyForcibly();
    }

    private void drainStderr() {
      try (InputStream err = process.getErrorStream()) {
        byte[] buffer = new byte[4096];
        while (err.read(buffer) >= 0) {
          // Discarded: evaluator diagnostics never carry request data and are not needed here.
        }
      } catch (IOException e) {
        // Process ended.
      }
    }
  }
}
