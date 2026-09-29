# Kubernetes profiles

| Profile | Purpose | Status |
|---|---|---|
| [`containment/`](containment/README.md) | ENV-CONTAIN: disposable local kind + Calico cluster that proves the untrusted workload can reach only the broker | Phase 3 |

Manifests alone prove nothing. A containment claim is valid only when `python scripts/dev.py
contain-test` has run against a live cluster with an enforcing CNI and its evidence file shows every
check passing. The Docker Compose stack in `deploy/compose/` is functional-only and never counts as
containment evidence.
