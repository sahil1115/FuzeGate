package dev.fuzegate.executor.credential;

/**
 * How a provider accepts downstream authority, from narrowest to broadest (ADR-0013). The executor
 * prefers per-call credentials or request signing; a static key is accepted only because some
 * providers support nothing else, and it keeps its larger blast radius: whoever holds it can do
 * everything the key allows at the provider, for as long as the key is valid. Wrapping it in a
 * FuzeGate token does not narrow it.
 */
public enum CredentialModel {
  /** One long-lived API key for every call (the synthetic payments provider). Broadest. */
  STATIC_API_KEY,
  /** A short-lived credential minted for one call or a short lease by a secret store. */
  PER_CALL_TOKEN,
  /** Each request is signed with a key the provider verifies; the key itself is never sent. */
  REQUEST_SIGNING
}
