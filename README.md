# FuzeGate

**The agent proposes. FuzeGate authorizes and executes supported actions through a credential-owning
boundary. The customer can test that identified bypass routes are blocked.**

FuzeGate is an agent action authorization and containment plane. Its trusted core is Java; Python
covers SDKs, AI integrations and adversarial tooling; TypeScript/React covers the console and TS SDK.

> **Status (v0.2.2): local pilot core, approval console and synthetic demo.** Verified locally against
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
- **Console (TypeScript/React, `typescript/console`):** approval inbox and exact-action decisions,
  actions needing attention, task budget use, task review and containment. It is not an
  authorization boundary: the Java backend checks every decision again.

Design documentation and some test suites are kept outside this repository.

## Console

**Live preview: <https://sahil1115.github.io/FuzeGate/>.** The preview runs entirely in your
browser on synthetic data. It is not connected to FuzeGate: nothing in it authorizes, sends or
stores anything, and changes reset on reload. The production console build does not contain the
preview's synthetic backend.

**Approval inbox.** Each request is summarised from the server's trusted preview. The inbox shows
votes and time left, and offers the next request waiting for you. There is no bulk approval.

![Approval inbox](assets/screenshots/approval-inbox.png)

**Decision workspace.** An approval opens with the request in one line and its risks as chips:
time left, irreversible, over the task budget, tier and MFA, votes. The checks (the exact action,
other unresolved refunds for the order, task budget and the agent's unverified rationale) sit
beside the decision, which stays in view while you read. Policy, identity and digest bindings
follow below. Your decision still binds the server's preview digest, and the typed confirmations
are unchanged.

![Approval decision workspace](assets/screenshots/approval-workspace.png)

**Task budget before you approve.** A refund request shows how much of the task's limits is used
or held, including holds from refunds whose outcome is UNKNOWN. It also says whether approving
would fit. The figures are advisory; FuzeGate checks the budget again when it reserves.

![Over-budget refund flagged before approval](assets/screenshots/approval-over-budget.png)

**Actions needing attention.** Every action not yet in a final state is listed, grouped by state:
UNKNOWN outcomes first, then in-flight, waiting-for-approval and preparing. Each group lists the
oldest first and flags work with no recent change. The list never claims "all clear" unless every
state was read.

![Actions needing attention](assets/screenshots/actions-needs-attention.png)

**Budget used under a task.** The task page shows used, held and left against each of the task's
cumulative ceilings.

![Task budget](assets/screenshots/task-budget.png)

Run the console checks with `python scripts/dev.py console-install`, then `console-check` (lint,
types, unit tests, build) and `console-e2e` (Playwright). Rebuild the preview with
`npm run build:pages` in `typescript/console`.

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
