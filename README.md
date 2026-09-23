# FuzeGate

**The agent proposes. FuzeGate authorizes and executes supported actions through a credential-owning
boundary. The customer can test that identified bypass routes are blocked.**

FuzeGate is an agent action authorization and containment plane. Its trusted core is Java; Python
covers SDKs, AI integrations and adversarial tooling; TypeScript/React covers the console and TS SDK.

> **Status: Phase 2 (contracts and state machines).** Nothing here authorizes or executes agent
> actions yet. Sensitive dispatch is disabled and cannot be enabled.

## Quick start

```sh
python scripts/dev.py secrets     # generate the uncommitted .env
python scripts/dev.py py-setup    # project-local Python tooling
python scripts/dev.py check       # secret scan, Compose validation, Java verify (real PostgreSQL), Python checks
python scripts/dev.py up          # local functional stack; `status` and `down` to inspect/tear down
```

Requires Docker and Python ≥ 3.12. A host JDK 25 is optional: without one, Java builds run in a
pinned container. Run `python scripts/dev.py --help` for the command list.

## Documentation

Design documentation is maintained outside this repository.
