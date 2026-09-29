package dev.fuzegate.broker.read;

import dev.fuzegate.contracts.read.SupportReadEnvelope;

/**
 * How the broker asks the credential-owning executor for one support.read ({@link ExecutorClient}
 * over the executor's internal route; component tests may serve it in process).
 */
@FunctionalInterface
public interface SupportReads {
  ExecutorClient.Result read(SupportReadEnvelope envelope);
}
