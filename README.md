# FuzeGate

**The agent proposes. FuzeGate authorizes and executes supported actions through a credential-owning
boundary. The customer can test that identified bypass routes are blocked.**

FuzeGate is an agent action authorization and containment plane. Its trusted core is Java; Python
covers SDKs, AI integrations and adversarial tooling; TypeScript/React covers the console and TS SDK.

> **Status (v0.1.0, pre-release): local pilot core and synthetic demo.** Verified locally against
> real PostgreSQL with synthetic tenants, a synthetic refund provider and a development identity
> provider. Not production-ready: no real provider adapters, no production IdP, secret store or
> evidence retention, and no deployment target. Public sensitive dispatch and `model.generate` stay
> disabled.

## What is in this version

- **Enforcement core (Java):** broker, executor, control and supervisor services; strict action
  parsing and canonicalization; Cedar policy evaluation (`cedar-java`); trusted Task Contracts
  (a task for customer A's order cannot refund customer B).
- **Side-effect safety:** atomic budgets and a side-effect ledger, durable intent before dispatch,
  exact-action human approval, single-use grants, UNKNOWN outcomes reconciled by provider lookup,
  and containment of a second refund for the same order or payment while an earlier one is unresolved.
- **Containment:** independent kill path, credential-owning executor, signed evidence export and verifier.
- **Database:** Flyway migrations V1 to V26 (schema 26).
- **Local demo launcher:** `scripts/demo.py` (via `dev.py demo-*`): a disposable, loopback-only
  synthetic demo with an early console-port check and a read-only `demo-identify` that reports the
  applied migrations and file hashes of the running build.
- **SDKs and tooling:** thin Python SDK, customer bypass suite and release tooling.

The console, the documentation and the test suites are kept outside this repository.

## Quick start

```sh
python scripts/dev.py secrets     # generate the uncommitted .env
python scripts/dev.py py-setup    # project-local Python tooling
python scripts/dev.py check       # secret scan, Compose validation, Java verify (real PostgreSQL), Python checks
python scripts/dev.py up          # local functional stack; `status` and `down` to inspect/tear down
```

Local synthetic demo (needs a built reactor and the console sources):

```sh
python scripts/dev.py demo-up        # fresh invocation; refuses if 127.0.0.1:4173 is busy
python scripts/dev.py demo-identify  # read-only: applied migrations and build file hashes
python scripts/dev.py demo-down      # archive and remove only that invocation
```

Requires Docker and Python ≥ 3.12. A host JDK 25 is optional: without one, Java builds run in a
pinned container. Run `python scripts/dev.py --help` for the command list.

## Documentation

Design documentation is maintained outside this repository.

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Copyright 2026 Sahil. See
[NOTICE](NOTICE) and [CONTRIBUTORS.md](CONTRIBUTORS.md).
