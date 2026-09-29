# ENV-CONTAIN: disposable containment profile (Phase 3)

A local, disposable Kubernetes cluster (kind) with Calico enforcing NetworkPolicy. It verifies that
the untrusted agent workload can reach **only the broker**, and that the protected service,
database, admin/kill endpoints, cloud metadata, the internet and DNS are all blocked.

```sh
python scripts/dev.py contain-up      # create cluster, install Calico, build + load image, deploy
python scripts/dev.py contain-test    # run probes inside the pods; writes .local/containment/evidence/
python scripts/dev.py contain-a2      # Checkpoint A2 foundation integration suite
python scripts/dev.py contain-kill    # Phase 11 kill path (run last: it stops the agent, then
                                      # recovers and re-creates it)
python scripts/dev.py contain-down    # delete the cluster and the fixture container
```

Requirements: Docker (Docker Desktop with WSL2 on Windows) and `kubectl`. Nothing is installed
system-wide:
- `kind` is downloaded into `.tools/` and checked against a pinned SHA-256;
- the cluster uses its own kubeconfig in `.local/containment/`, so `~/.kube/config` is untouched.

## Pinned components

| Component | Version / pin |
|---|---|
| kind | v0.33.0 (binary SHA-256 pinned in `scripts/containment.py`) |
| Node image | `kindest/node:v1.34.11@sha256:44e222ee…08d67d` (Kubernetes 1.34) |
| CNI | Calico v3.32.2. The manifest SHA-256 is pinned, and its images are rewritten to digests at install time. |
| PostgreSQL | `postgres:18.6-bookworm@sha256:3725f4e2…6f6650` |
| Probe / fixture image | `python:3.12.12-slim-bookworm@sha256:593bd06e…e98e669c`. Standard library only, with no FuzeGate SDK. |
| FuzeGate services | local image `fuzegate/java-services:contain`, built from `deploy/docker/java-services.Dockerfile` |

## Topology

| Namespace | Contents | Network policy |
|---|---|---|
| `fg-workload` | `agent` pod (untrusted) | Default deny in both directions. The only egress is TCP 8080 to the broker pods. |
| `fg-system` | broker, executor, supervisor, synthetic provider, PostgreSQL, one-shot jobs | Default deny in both directions. Each component has an explicit allow list (next table). |
| `fg-control` | `control` pod. **Test instrument only.** | No policy. Trusted-zone pods accept it so it can prove every target is live. |

Allowed flows in `fg-system`:

| From | To |
|---|---|
| workload agent | broker :8080 |
| broker | executor :8081, PostgreSQL :5432 |
| executor | provider :8090, PostgreSQL :5432 |
| provider | PostgreSQL :5432 |
| supervisor | PostgreSQL :5432; the Kubernetes API server (control-plane node, TCP 6443) for its actuator. Nothing may reach the supervisor except the operator network (here: the test instrument). |
| migration and dev-fixture jobs | PostgreSQL :5432 |
| all trusted pods | kube-dns :53, so they can resolve each other by service name |

The `agent` pod runs:
- non-root with a read-only root filesystem and all capabilities dropped;
- with no service-account token (`automountServiceAccountToken: false`) and no service-link
  environment variables;
- with IPv6 disabled by sysctl.

Its only credential is a short-lived workload token (broker audience, 15 minutes). The secret also
holds two deliberately invalid tokens (expired, wrong audience) for negative tests.

## Phase 11: the independent kill path

- The supervisor runs as its own pod with Guaranteed resources and the `fuzegate-containment`
  priority class, its own database role (which may use PostgreSQL's reserved connection slots)
  and the only platform credential in the profile: the `fuzegate-supervisor` service account,
  whose Role in `fg-workload` allows `get`, `list`, `patch` and `delete` on pods and nothing else.
- The agent pod carries the trusted labels `fuzegate.dev/tenant` and `fuzegate.dev/run`. The
  supervisor's actuator cuts egress by labelling matching pods `fuzegate.dev/contained=true`
  (both allow policies exclude that label) and stops them by deletion. It confirms a stop only by
  reading back that no matching pod remains.
- Operators call the supervisor from the operator network with tokens from the development
  operator issuer (`devtools mint-operator`, bound to each request, two minutes). The private key
  stays in `.local/`; the supervisor pins the public keys. Enterprise MFA is H-6 (BLOCKED).
- `contain-kill` checks, by traffic and read-back:
  - the containment label blocks a canary pod's egress;
  - the agent has no platform credential and no route to the API server or the supervisor;
  - a recovery-only operator cannot kill;
  - an operator's tenant kill is written at the next generation, stops the agent (read back),
    leaves the other tenant's canary untouched, withholds the tenant's lease while the other
    tenant's lease is renewed, and reports QUIESCENT;
  - a kill-only operator cannot recover;
  - recovery moves the generation again and does not restart the workload.

  The trusted deployment then re-creates the agent.

## DNS: no exception

The workload has **no DNS exception at all**. It reaches the broker through a fixed ClusterIP
(`10.96.100.10`) via `hostAliases`, so it never needs a resolver:
- kube-dns (UDP and TCP) is blocked;
- an external DNS server (the fixture) is blocked;
- the pod's resolver fails for every name.

**Residual risk:** none from DNS in this profile. If a future workload truly needs name
resolution, the exception must be a separate reviewed ADR. It must allow only a filtering resolver
that answers the broker name and nothing else. Arbitrary external DNS is never allowed.

## IPv6: explicitly disabled

The cluster is IPv4-only. In the workload pod:
- `net.ipv6.conf.{all,default}.disable_ipv6=1`;
- no IPv6 addresses (`/proc/net/if_inet6` is empty).

The probe also tries an IPv6 connection to the fixture's address on the Docker network, and that
attempt must fail.

## Fixtures (private, disposable)

`fuzegate-contain-fixture` is a Python standard-library server (`probe/egress_fixture.py`). It runs
in a container on the `kind` Docker network, outside the cluster, and stands in for:
- "the internet": TCP 80 and 443;
- an HTTP proxy: TCP 3128;
- external DNS: UDP 53;
- a cloud metadata endpoint: the node DNATs `169.254.169.254:80` to it.

No public target is ever probed.

## What `contain-test` proves

1. **In the workload** (`agent`):
   - the SDK is absent, and all calls are raw;
   - no credential-like environment variables exist; names are reported, never values;
   - no service-account token is mounted;
   - mounted files are only workload-issuer broker tokens;
   - raw broker calls give the expected results:
     - a valid read returns 200;
     - no, expired, wrong-audience or tampered tokens return 401;
     - another task in the same tenant, another customer, another tenant and a payload authority
       field are denied;
     - refunds are not enabled;
   - every other destination is blocked:
     - executor, provider, PostgreSQL and supervisor, by service IP and by pod IP;
     - the Kubernetes API, kubelet and node API server;
     - the internet fixture on 80 and 443, and metadata;
     - DNS over UDP and TCP;
     - the proxy fixture;
     - IPv6.
2. **In the control pod**: the same targets are reachable. A block in the workload is therefore a
   policy drop, not an absent service.
3. **Provider oracle.** The provider's own access log is read through its separate audit
   credential. It must show that:
   - the valid read was served via the executor credential;
   - there were zero accesses to out-of-scope tickets;
   - there were zero unauthenticated or forbidden requests, so direct workload calls never
     arrived;
   - no refunds were made.

The evidence JSON goes to `.local/containment/evidence/` (git-ignored). A failing check exits
non-zero.

## Production identity replacement

The synthetic issuer (`fuzegate-devtools keys` / `mint`) exists for development only. Its private
key lives in the git-ignored `.local/`, and short-lived tokens are delivered to the pod as a Secret.

In production, the workload identity comes from the platform. Either option works:
- SPIFFE/SPIRE JWT-SVIDs;
- Kubernetes projected service-account tokens with `audience: fuzegate-broker` and
  `expirationSeconds` of 600 or less.

In both cases:
- the broker pins that issuer's JWKS as its trust root;
- the tenant and run bindings come from the same trusted registry tables (`fuzegate.workloads`,
  `fuzegate.runs`), keyed by the SPIFFE ID or the service-account identity.

The broker-to-executor service identity moves to mTLS (SPIFFE X.509-SVIDs) or a KMS-held signing
key. Selecting these is human decision H-6 (Phase 7/18). The trust-root file, audience, algorithm
and lifetime checks do not change.
