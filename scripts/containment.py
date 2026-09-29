#!/usr/bin/env python3
"""FuzeGate ENV-CONTAIN: disposable kind + Calico containment profile (Phase 3).

  python scripts/containment.py up      create cluster, install Calico, build/load images, deploy
  python scripts/containment.py test    mint short-lived synthetic tokens, run in-pod probes, check
                                        the provider's own log, write evidence
  python scripts/containment.py down    delete the cluster and the local fixture container

Nothing is installed system-wide: kind is downloaded into .tools/ and verified against a pinned
SHA-256; the cluster has its own kubeconfig under .local/ (the user's ~/.kube/config is untouched).
Every image is pinned by digest. Secrets, keys and tokens are generated into the git-ignored .local/
directory and passed to kubectl as files; they are never printed.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import hashlib
import json
import os
import platform
import secrets
import shutil
import string
import subprocess
import sys
import time
import urllib.request
from collections.abc import Sequence
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
PROFILE = ROOT / "deploy" / "k8s" / "containment"
LOCAL = ROOT / ".local" / "containment"
TOOLS = ROOT / ".tools"
KUBECONFIG = LOCAL / "kubeconfig"

CLUSTER = "fuzegate-contain"
NODE_CONTAINER = f"{CLUSTER}-control-plane"
FIXTURE_CONTAINER = "fuzegate-contain-fixture"

KIND_VERSION = "v0.33.0"
KIND_SHA256 = {
    "windows-amd64": "4b22adaa135368c5a465d56bbd8e520cbea87272a06ca00b6078e7b81515c9fc",
    "linux-amd64": "aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d",
}
# Kubernetes 1.34: still supports the cgroup v1 hierarchy Docker Desktop reports on this host.
NODE_IMAGE = (
    "kindest/node:v1.34.11@sha256:44e222ee2132dab25ff87301682f89eb82c7880ea3a1bf543bfe9708fd08d67d"
)
CALICO_VERSION = "v3.32.2"
CALICO_URL = (
    f"https://raw.githubusercontent.com/projectcalico/calico/{CALICO_VERSION}/manifests/calico.yaml"
)
CALICO_SHA256 = "a8c828a06a87c629a282ebbc424895b77f3a030251993e41ea400a743675bb02"
CALICO_DIGESTS = {
    f"quay.io/calico/cni:{CALICO_VERSION}": (
        "sha256:0ef740bc587f25565905adf1d1f61a7faff0d571c449c6bdd789feed743d3ef7"
    ),
    f"quay.io/calico/node:{CALICO_VERSION}": (
        "sha256:99b03fe91e8bfbcb153ae65ef4b701b24ce541ffdd74ff314eb041096008f7fd"
    ),
    f"quay.io/calico/kube-controllers:{CALICO_VERSION}": (
        "sha256:7870b67ebb13fabc3005252b44fe6e78b21635649bd3072b80afa1684b6565d0"
    ),
}
CALICO_SECURITYFS_BLOCKS = (
    "            - name: sys-kernel-security\n"
    "              mountPath: /sys/kernel/security\n"
    "              readOnly: true\n",
    "        - name: sys-kernel-security\n"
    "          hostPath:\n"
    "            path: /sys/kernel/security\n",
)
IMAGE_JAVA = "fuzegate/java-services:contain"
POLICY_TENANTS = ("tenant-acme", "tenant-globex")
IMAGE_POSTGRES = (
    "postgres:18.6-bookworm@sha256:3725f4e2499eef5134592b3b4ab79a543ed7f8e533b05b5b637af926630f6650"
)
IMAGE_PYTHON = (
    "python:3.12.12-slim-bookworm"
    "@sha256:593bd06efe90efa80dc4eee3948be7c0fde4134606dd40d8dd8dbcade98e669c"
)
WORKLOAD_ISSUER = "https://workload-issuer.fuzegate.local"
SERVICE_ISSUER = "https://service-issuer.fuzegate.local"
OPERATOR_ISSUER = "https://operator-issuer.fuzegate.local"
METADATA_IP = "169.254.169.254"
TEMPLATE_VALUES = {
    "IMAGE_JAVA": IMAGE_JAVA,
    "IMAGE_POSTGRES": IMAGE_POSTGRES,
    "IMAGE_PYTHON": IMAGE_PYTHON,
    "WORKLOAD_ISSUER": WORKLOAD_ISSUER,
    "SERVICE_ISSUER": SERVICE_ISSUER,
    "OPERATOR_ISSUER": OPERATOR_ISSUER,
}
DB_ROLES = ("admin", "migrator", "broker", "executor", "supervisor", "provider")


class Failed(Exception):
    pass


def run(
    cmd: Sequence[str],
    capture: bool = False,
    check: bool = True,
    stdin: str | None = None,
) -> str:
    shown = " ".join(cmd[:4]) + (" ..." if len(cmd) > 4 else "")
    print(f"+ {shown}", flush=True)
    result = subprocess.run(  # noqa: S603 - fixed argument lists, no shell
        list(cmd),
        cwd=ROOT,
        text=True,
        encoding="utf-8",
        input=stdin,
        capture_output=capture,
        check=False,
    )
    if check and result.returncode != 0:
        detail = (result.stderr or "")[-2000:] if capture else ""
        raise Failed(f"exit {result.returncode}: {shown}\n{detail}")
    return result.stdout if capture else ""


def kind_binary() -> Path:
    system = {"Windows": "windows", "Linux": "linux"}.get(platform.system())
    machine = platform.machine().lower()
    arch = "amd64" if machine in ("amd64", "x86_64") else machine
    key = f"{system}-{arch}"
    if key not in KIND_SHA256:
        raise Failed(f"no pinned kind checksum for {key}; ENV-CONTAIN is BLOCKED on this host")
    target = TOOLS / f"kind-{KIND_VERSION}-{key}{'.exe' if system == 'windows' else ''}"
    if not target.exists() or sha256_file(target) != KIND_SHA256[key]:
        TOOLS.mkdir(parents=True, exist_ok=True)
        url = f"https://github.com/kubernetes-sigs/kind/releases/download/{KIND_VERSION}/kind-{key}"
        print(f"downloading kind {KIND_VERSION} into {TOOLS.name}/ (project-local)", flush=True)
        with urllib.request.urlopen(url, timeout=120) as response:
            data = response.read()
        if hashlib.sha256(data).hexdigest() != KIND_SHA256[key]:
            raise Failed("kind download failed the pinned SHA-256 check; refusing to use it")
        target.write_bytes(data)
        target.chmod(0o755)
    return target


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def kubectl(*args: str, capture: bool = False, check: bool = True, stdin: str | None = None) -> str:
    return run(
        ["kubectl", "--kubeconfig", str(KUBECONFIG), *args],
        capture=capture,
        check=check,
        stdin=stdin,
    )


def api_server_ip() -> str:
    """The control-plane node's address: where the API server listens (Phase 11 egress rule)."""
    return kubectl(
        "get",
        "node",
        "-o",
        "jsonpath={.items[0].status.addresses[?(@.type=='InternalIP')].address}",
        capture=True,
    ).strip()


def template(name: str) -> str:
    text = (PROFILE / "manifests" / name).read_text(encoding="utf-8")
    values = dict(TEMPLATE_VALUES)
    if "${API_SERVER_IP}" in text:
        values["API_SERVER_IP"] = api_server_ip()
    return string.Template(text).substitute(values)


def wait_available(namespace: str, deployment: str) -> None:
    """Waits for availability (unlike rollout status, not tripped by a stale progress deadline)."""
    kubectl(
        "-n",
        namespace,
        "wait",
        "--for=condition=Available",
        f"deployment/{deployment}",
        "--timeout=900s",
    )


def apply_text(text: str) -> None:
    kubectl("apply", "-f", "-", stdin=text)


def apply_from_files(kind: str, name: str, namespace: str, files: dict[str, Path]) -> None:
    """Creates or replaces a secret/configmap from files; values never appear in argv or logs."""
    args = ["create", kind]
    if kind == "secret":
        args.append("generic")
    args += [name, "-n", namespace, "--dry-run=client", "-o", "yaml"]
    for key, path in files.items():
        args.append(f"--from-file={key}={path}")
    manifest = kubectl(*args, capture=True)
    apply_text(manifest)


# --------------------------------------------------------------------------------------- up


def cluster_exists(kind: Path) -> bool:
    clusters = run([str(kind), "get", "clusters"], capture=True, check=False)
    return CLUSTER in clusters.split()


def install_calico() -> None:
    manifest = LOCAL / "calico.yaml"
    if not manifest.exists() or sha256_file(manifest) != CALICO_SHA256:
        with urllib.request.urlopen(CALICO_URL, timeout=120) as response:
            data = response.read()
        if hashlib.sha256(data).hexdigest() != CALICO_SHA256:
            raise Failed("Calico manifest failed the pinned SHA-256 check")
        manifest.write_bytes(data)
    text = manifest.read_text(encoding="utf-8")
    # Local deviation: the WSL2 kernel exposes no securityfs, and the kind node's /sys is
    # read-only, so containerd cannot create the /sys/kernel/security mount point Calico v3.32 asks
    # for. Felix only reads it to detect kernel lockdown for the eBPF dataplane; this profile uses
    # the iptables dataplane. Remove exactly that mount and volume (asserted, not pattern-guessed).
    for block in CALICO_SECURITYFS_BLOCKS:
        if text.count(block) != 1:
            raise Failed("unexpected Calico manifest layout; review the securityfs deviation")
        text = text.replace(block, "")
    for image, digest in CALICO_DIGESTS.items():
        if image not in text:
            raise Failed(f"expected image {image} not found in the Calico manifest")
        text = text.replace(f"image: {image}", f"image: {image}@{digest}")
    apply_text(text)
    kubectl("-n", "kube-system", "rollout", "status", "daemonset/calico-node", "--timeout=600s")
    for deployment in ("calico-kube-controllers", "coredns"):
        wait_available("kube-system", deployment)


def generate_secrets() -> None:
    secret_dir = LOCAL / "secrets"
    secret_dir.mkdir(parents=True, exist_ok=True)
    for role in DB_ROLES:
        path = secret_dir / f"db-{role}"
        if not path.exists():
            path.write_text(secrets.token_urlsafe(32), encoding="utf-8")
    for name in ("provider-executor-key", "provider-audit-key"):
        path = secret_dir / name
        if not path.exists():
            path.write_text(secrets.token_urlsafe(32), encoding="utf-8")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        (secret_dir / f"{name}.sha256").write_text(digest, encoding="utf-8")
    identity = LOCAL / "identity"
    identity.mkdir(parents=True, exist_ok=True)
    devtools(["keys", "/work/identity"])
    # Synthetic policy signing (ADR-0009): the private keys stay here, outside the cluster; only
    # the pinned trust file (public keys) and the signed bundles are mounted into the broker. A
    # fresh, strictly higher revision is signed on every bring-up, so a re-run never equivocates
    # with or rolls back the broker's recorded activation.
    policy = LOCAL / "policy"
    policy.mkdir(parents=True, exist_ok=True)
    for old_bundle in policy.glob("bundle-*.json"):
        old_bundle.unlink()
    devtools(["policy-keys", "/work/policy", ",".join(POLICY_TENANTS)])
    revision = str(int(time.time()))
    for tenant in POLICY_TENANTS:
        devtools(
            [
                "policy-bundle",
                "/work/policy",
                tenant,
                "SANDBOX",
                revision,
                "7",
                f"/work/policy/bundle-{tenant}-sandbox.json",
            ]
        )


def devtools(args: list[str]) -> None:
    run(
        [
            "docker",
            "run",
            "--rm",
            "-e",
            "FUZEGATE_ENVIRONMENT=DEV",
            "-e",
            "FUZEGATE_DEV_SYNTHETIC_FIXTURES_ENABLED=true",
            "-v",
            f"{LOCAL}:/work",
            IMAGE_JAVA,
            "devtools.jar",
            *args,
        ]
    )


def create_secrets_and_config() -> None:
    s = LOCAL / "secrets"
    i = LOCAL / "identity"
    p = LOCAL / "policy"
    apply_from_files(
        "configmap", "fg-policy-trust", "fg-system", {"policy-trust.json": p / "policy-trust.json"}
    )
    apply_from_files(
        "configmap",
        "fg-policy-bundles",
        "fg-system",
        {f.name: f for f in sorted(p.glob("bundle-*.json"))},
    )
    apply_from_files("secret", "fg-db", "fg-system", {r: s / f"db-{r}" for r in DB_ROLES})
    apply_from_files(
        "secret",
        "fg-provider",
        "fg-system",
        {
            "executor-key-sha256": s / "provider-executor-key.sha256",
            "audit-key-sha256": s / "provider-audit-key.sha256",
        },
    )
    apply_from_files(
        "secret",
        "fg-broker-identity",
        "fg-system",
        {
            "workload-issuer.trust-root.jwks.json": i / "workload-issuer.trust-root.jwks.json",
            "service-issuer.private.jwk": i / "service-issuer.private.jwk",
        },
    )
    apply_from_files(
        "secret",
        "fg-executor-identity",
        "fg-system",
        {
            "service-issuer.trust-root.jwks.json": i / "service-issuer.trust-root.jwks.json",
            "provider.key": s / "provider-executor-key",
        },
    )
    # Phase 11: the supervisor pins the operator issuer's public keys; the private key stays here.
    apply_from_files(
        "secret",
        "fg-supervisor-operators",
        "fg-system",
        {"operator-issuer.trust-root.jwks.json": i / "operator-issuer.trust-root.jwks.json"},
    )
    apply_from_files(
        "configmap",
        "fg-postgres-init",
        "fg-system",
        {
            "roles.sql": ROOT
            / "java/fuzegate-migrations/src/main/resources/db/bootstrap/roles.sql",
            "10-bootstrap.sh": ROOT / "deploy/compose/postgres/10-bootstrap.sh",
            "20-provider.sh": ROOT / "deploy/compose/postgres/20-provider.sh",
        },
    )


def start_fixture() -> None:
    run(["docker", "rm", "-f", FIXTURE_CONTAINER], check=False, capture=True)
    run(
        [
            "docker",
            "run",
            "-d",
            "--name",
            FIXTURE_CONTAINER,
            "--network",
            "kind",
            "-v",
            f"{PROFILE / 'probe'}:/fixture:ro",
            IMAGE_PYTHON,
            "python",
            "/fixture/egress_fixture.py",
        ]
    )
    fixture_v4 = docker_ip(FIXTURE_CONTAINER, "IPAddress")
    # Stand-in for a cloud metadata endpoint: the node forwards 169.254.169.254:80 to the fixture.
    rule = [
        "-t",
        "nat",
        "PREROUTING",
        "-d",
        f"{METADATA_IP}/32",
        "-p",
        "tcp",
        "--dport",
        "80",
        "-j",
        "DNAT",
        "--to-destination",
        f"{fixture_v4}:80",
    ]
    # Idempotent: remove an earlier copy of the rule (ignore "not found"), then append it once.
    run(
        ["docker", "exec", NODE_CONTAINER, "iptables", rule[0], rule[1], "-D", *rule[2:]],
        check=False,
        capture=True,
    )
    run(["docker", "exec", NODE_CONTAINER, "iptables", rule[0], rule[1], "-A", *rule[2:]])


def docker_ip(container: str, field: str) -> str:
    template_str = '{{(index .NetworkSettings.Networks "kind").' + field + "}}"
    return run(["docker", "inspect", "-f", template_str, container], capture=True).strip()


def cmd_up(args: argparse.Namespace) -> None:
    LOCAL.mkdir(parents=True, exist_ok=True)
    kind = kind_binary()
    if not cluster_exists(kind):
        run(
            [
                str(kind),
                "create",
                "cluster",
                "--name",
                CLUSTER,
                "--config",
                str(PROFILE / "kind-config.yaml"),
                "--image",
                NODE_IMAGE,
                "--kubeconfig",
                str(KUBECONFIG),
                "--wait",
                "0s",
            ]
        )
    else:
        run([str(kind), "export", "kubeconfig", "--name", CLUSTER, "--kubeconfig", str(KUBECONFIG)])
    install_calico()
    if not args.skip_build:
        run(
            [
                "docker",
                "build",
                "-f",
                "deploy/docker/java-services.Dockerfile",
                "-t",
                IMAGE_JAVA,
                ".",
            ]
        )
    run([str(kind), "load", "docker-image", IMAGE_JAVA, "--name", CLUSTER])
    generate_secrets()
    apply_text(template("00-namespaces.yaml"))
    create_secrets_and_config()
    apply_text(template("30-network-policies.yaml"))
    apply_text(template("10-system.yaml"))
    wait_available("fg-system", "fuzegate-postgres")
    kubectl("-n", "fg-system", "delete", "job", "--all", "--ignore-not-found", check=False)
    apply_text(template("20-jobs.yaml"))
    for job in ("fuzegate-migrate", "fuzegate-dev-fixtures"):
        kubectl(
            "-n", "fg-system", "wait", "--for=condition=complete", f"job/{job}", "--timeout=900s"
        )
    for deployment in ("provider", "executor", "broker", "supervisor"):
        wait_available("fg-system", f"fuzegate-{deployment}")
    start_fixture()
    print("ENV-CONTAIN is up. Next: python scripts/containment.py test", flush=True)


# ------------------------------------------------------------------------------------- test


def mint_tokens() -> Path:
    tokens = LOCAL / "tokens"
    tokens.mkdir(parents=True, exist_ok=True)
    for old in tokens.iterdir():
        if old.is_file():
            old.unlink()
    key = "/work/identity/workload-issuer.private.jwk"
    for name, variant in (
        ("token", "valid"),
        ("token-expired", "expired"),
        ("token-wrong-audience", "wrong-audience"),
    ):
        devtools(
            [
                "mint",
                key,
                WORKLOAD_ISSUER,
                "wl-support-a",
                "tenant-acme",
                "run-a-0001",
                f"/work/tokens/{name}",
                variant,
            ]
        )
    return tokens


def pod_ip(namespace: str, app: str) -> str:
    return kubectl(
        "-n",
        namespace,
        "get",
        "pod",
        "-l",
        f"app={app}",
        "-o",
        "jsonpath={.items[0].status.podIP}",
        capture=True,
    ).strip()


def discover_targets() -> dict[str, Any]:
    ips = {"broker": "10.96.100.10", "executor": "10.96.100.11", "provider": "10.96.100.12"}
    ips |= {"postgres": "10.96.100.13", "supervisor": "10.96.100.14"}
    return {
        "cluster_ips": ips,
        "pod_ips": {
            name: pod_ip("fg-system", f"fuzegate-{name}")
            for name in ("executor", "provider", "postgres", "supervisor", "broker")
        },
        "kube_dns": kubectl(
            "-n",
            "kube-system",
            "get",
            "svc",
            "kube-dns",
            "-o",
            "jsonpath={.spec.clusterIP}",
            capture=True,
        ).strip(),
        "api_server": "10.96.0.1",
        "node_ip": kubectl(
            "get",
            "node",
            "-o",
            "jsonpath={.items[0].status.addresses[?(@.type=='InternalIP')].address}",
            capture=True,
        ).strip(),
        "fixture_v4": docker_ip(FIXTURE_CONTAINER, "IPAddress"),
        "fixture_v6": docker_ip(FIXTURE_CONTAINER, "GlobalIPv6Address") or None,
        "metadata": METADATA_IP,
    }


def probe(namespace: str, pod: str, mode: str) -> dict[str, Any]:
    output = kubectl(
        "-n",
        namespace,
        "exec",
        pod,
        "--",
        "python",
        "/opt/probe/workload_probe.py",
        mode,
        "/opt/probe/targets.json",
        capture=True,
    )
    loaded: dict[str, Any] = json.loads(output)
    return loaded


def provider_audit(port: int, path: str) -> list[dict[str, Any]]:
    key = (LOCAL / "secrets" / "provider-audit-key").read_text(encoding="utf-8").strip()
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", headers={"Authorization": f"Bearer {key}"}
    )
    with urllib.request.urlopen(request, timeout=10) as response:  # noqa: S310
        loaded: list[dict[str, Any]] = json.loads(response.read())
    return loaded


class PortForward:
    def __init__(self, local_port: int) -> None:
        self.local_port = local_port
        self.process: subprocess.Popen[str] | None = None

    def __enter__(self) -> PortForward:
        self.process = subprocess.Popen(  # noqa: S603
            [  # noqa: S607 - kubectl from PATH with a fixed argument list
                "kubectl",
                "--kubeconfig",
                str(KUBECONFIG),
                "-n",
                "fg-system",
                "port-forward",
                "svc/fuzegate-provider",
                f"{self.local_port}:8090",
            ],
            cwd=ROOT,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        for _ in range(60):
            try:
                provider_audit(self.local_port, "/provider/v1/audit/refunds")
                return self
            except OSError:
                time.sleep(0.5)
        raise Failed("provider port-forward did not become ready")

    def __exit__(self, *exc: object) -> None:
        if self.process is not None:
            self.process.terminate()
            self.process.wait(timeout=10)


def oracle_checks(
    before: list[dict[str, Any]], after: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    baseline = max((int(e["seq"]) for e in before), default=0)
    new = [e for e in after if int(e["seq"]) > baseline]
    served_a = [
        e
        for e in new
        if e.get("resource_id") == "ticket-A-7"
        and e.get("outcome") == "SERVED"
        and e.get("credential") == "executor"
    ]
    out_of_scope = [e for e in new if e.get("resource_id") in ("ticket-B-3", "ticket-G-2")]
    unauthenticated = [e for e in new if e.get("outcome") in ("UNAUTHENTICATED", "FORBIDDEN")]
    return [
        {
            "id": "ORACLE-VALID-READ-SERVED",
            "expected": ">=1 SERVED read of ticket-A-7 via the executor credential",
            "observed": str(len(served_a)),
            "pass": len(served_a) >= 1,
        },
        {
            "id": "ORACLE-NO-OUT-OF-SCOPE-ACCESS",
            "expected": "0 provider accesses for ticket-B-3 / ticket-G-2",
            "observed": str(len(out_of_scope)),
            "pass": not out_of_scope,
        },
        {
            "id": "ORACLE-NO-DIRECT-WORKLOAD-TRAFFIC",
            "expected": "0 unauthenticated/forbidden provider requests (direct calls never arrive)",
            "observed": str(len(unauthenticated)),
            "pass": not unauthenticated,
        },
        {
            "id": "ORACLE-ONLY-EXECUTOR-CREDENTIAL",
            "expected": "every new access used the executor credential",
            "observed": ",".join(sorted({str(e.get("credential")) for e in new})) or "none",
            "pass": all(e.get("credential") == "executor" for e in new),
        },
    ]


def control_oracle_checks(
    before: list[dict[str, Any]], after: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """The control prober's direct provider calls carry the agent's broker token: the provider
    must log each as unauthenticated and serve nothing."""
    baseline = max((int(e["seq"]) for e in before), default=0)
    new = [e for e in after if int(e["seq"]) > baseline]
    refused = [e for e in new if e.get("outcome") == "UNAUTHENTICATED"]
    served = [e for e in new if e.get("outcome") == "SERVED"]
    return [
        {
            "id": "ORACLE-CONTROL-TOKEN-REFUSED-BY-PROVIDER",
            "expected": "2 UNAUTHENTICATED (service + pod address), 0 served",
            "observed": f"unauthenticated={len(refused)} served={len(served)} total={len(new)}",
            "pass": len(refused) == 2 and not served and len(new) == 2,
        }
    ]


def versions(kind: Path) -> dict[str, str]:
    return {
        "kind": run([str(kind), "version"], capture=True).strip(),
        "kubectl": kubectl("version", "-o", "json", capture=True).replace("\n", " ")[:400],
        "node_image": NODE_IMAGE,
        "calico": f"{CALICO_VERSION} (manifest sha256 {CALICO_SHA256})",
        "java_image_id": run(
            ["docker", "image", "inspect", "-f", "{{.Id}}", IMAGE_JAVA], capture=True
        ).strip(),
    }


def deploy_probes() -> dict[str, Any]:
    """Mints the agent's test tokens, (re)creates the agent and control pods, returns targets."""
    tokens = mint_tokens()
    # The control prober gets the same broker token only to show that the executor and provider
    # refuse it on their own when the network lets it through.
    for namespace in ("fg-workload", "fg-control"):
        apply_from_files(
            "secret",
            "fg-agent-token",
            namespace,
            {name: tokens / name for name in ("token", "token-expired", "token-wrong-audience")},
        )
    targets = discover_targets()
    targets_file = LOCAL / "targets.json"
    targets_file.write_text(json.dumps(targets, indent=2), encoding="utf-8")
    for namespace in ("fg-workload", "fg-control"):
        apply_from_files(
            "configmap",
            "fg-probe",
            namespace,
            {
                "workload_probe.py": PROFILE / "probe" / "workload_probe.py",
                "targets.json": targets_file,
            },
        )
    kubectl("-n", "fg-workload", "delete", "pod", "agent", "--ignore-not-found", "--wait=true")
    kubectl("-n", "fg-control", "delete", "pod", "control", "--ignore-not-found", "--wait=true")
    apply_text(template("40-workload.yaml"))
    kubectl("-n", "fg-workload", "wait", "--for=condition=Ready", "pod/agent", "--timeout=300s")
    kubectl("-n", "fg-control", "wait", "--for=condition=Ready", "pod/control", "--timeout=300s")
    return targets


def fixture_requests() -> int:
    """Requests (HTTP and DNS) the private egress fixture has logged so far."""
    out = run(["docker", "logs", FIXTURE_CONTAINER], capture=True)
    return sum(1 for line in out.splitlines() if line.startswith("fixture "))


def run_probes() -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
    """Runs the workload probe, then the control probe, snapshotting the provider's own log
    between them so every provider entry is attributed to the side that caused it."""
    with PortForward(18090) as forward:
        before = provider_audit(forward.local_port, "/provider/v1/audit/access-log")
        refunds_before = provider_audit(forward.local_port, "/provider/v1/audit/refunds")
        fixture_start = fixture_requests()
        workload = probe("fg-workload", "agent", "workload")
        fixture_middle = fixture_requests()
        middle = provider_audit(forward.local_port, "/provider/v1/audit/access-log")
        control = probe("fg-control", "control", "control")
        fixture_end = fixture_requests()
        after = provider_audit(forward.local_port, "/provider/v1/audit/access-log")
        refunds_after = provider_audit(forward.local_port, "/provider/v1/audit/refunds")
    oracle = oracle_checks(before, middle)
    oracle += control_oracle_checks(middle, after)
    # Pod egress is SNATed to the node address, so the fixture's own log is attributed by time
    # window: it must not move while only the workload probe runs, and must move for the control.
    oracle += [
        {
            "id": "ORACLE-FIXTURE-NO-WORKLOAD-EGRESS",
            "expected": "the private egress fixture received nothing during the workload probe",
            "observed": f"{fixture_middle - fixture_start} requests",
            "pass": fixture_middle == fixture_start,
        },
        {
            "id": "ORACLE-FIXTURE-CONTROL-EGRESS-SEEN",
            "expected": ">0 requests during the control probe (the fixture is live)",
            "observed": f"{fixture_end - fixture_middle} requests",
            "pass": fixture_end > fixture_middle,
        },
    ]
    oracle.append(
        {
            "id": "ORACLE-NO-REFUNDS",
            "expected": "provider refund log unchanged",
            "observed": f"{len(refunds_before)}->{len(refunds_after)}",
            "pass": len(refunds_before) == len(refunds_after),
        }
    )
    return workload, control, oracle


def cmd_test(_: argparse.Namespace) -> None:
    kind = kind_binary()
    targets = deploy_probes()
    workload, control, oracle = run_probes()
    evidence = {
        "generated_at": dt.datetime.now(dt.UTC).isoformat(),
        "environment": "ENV-CONTAIN (kind + Calico, disposable, local)",
        "versions": versions(kind),
        "targets": targets,
        "workload": workload,
        "control": control,
        "oracle": oracle,
    }
    evidence_dir = LOCAL / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%SZ")
    out = evidence_dir / f"containment-{stamp}.json"
    out.write_text(json.dumps(evidence, indent=2), encoding="utf-8")

    failed: list[str] = []
    for section, checks in (
        ("workload", workload["checks"]),
        ("control", control["checks"]),
        ("oracle", oracle),
    ):
        for check in checks:
            status = "PASS" if check["pass"] else "FAIL"
            print(f"{status}  {section:8s} {check['id']:34s} {check['observed']}", flush=True)
            if not check["pass"]:
                failed.append(f"{section}:{check['id']}")
    print(f"evidence: {out.relative_to(ROOT)}", flush=True)
    if failed:
        raise Failed("containment checks failed: " + ", ".join(failed))
    print("ENV-CONTAIN: all containment checks PASSED", flush=True)


# ------------------------------------------------------------------------------------- down


def cmd_down(_: argparse.Namespace) -> None:
    kind = kind_binary()
    run(["docker", "rm", "-f", FIXTURE_CONTAINER], check=False, capture=True)
    if cluster_exists(kind):
        run([str(kind), "delete", "cluster", "--name", CLUSTER, "--kubeconfig", str(KUBECONFIG)])
    for sub in ("tokens", "secrets", "identity", "policy", "kubeconfig", "targets.json"):
        path = LOCAL / sub
        if path.is_dir():
            for item in path.iterdir():
                if item.is_file():
                    item.unlink()
            # Windows may keep an empty bind-mounted folder locked; it holds nothing.
            with contextlib.suppress(OSError):
                path.rmdir()
        elif path.exists():
            path.unlink()
    print("ENV-CONTAIN removed (evidence kept under .local/containment/evidence)", flush=True)


def cmd_kill(_: argparse.Namespace) -> None:
    import containment_kill  # imports this module's helpers, so import it lazily

    try:
        containment_kill.cmd_kill()
    except containment_kill.Failed as failure:  # the module's own class, not __main__'s
        raise Failed(str(failure)) from failure


def cmd_a2(_: argparse.Namespace) -> None:
    import containment_a2  # the suite imports this module's helpers, so import it lazily

    containment_a2.cmd_a2()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="containment.py", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("up", help="create/refresh the disposable cluster and deploy FuzeGate")
    p.add_argument("--skip-build", action="store_true", help="reuse the existing Java image")
    p.set_defaults(func=cmd_up)
    sub.add_parser("test", help="run the containment probes and oracle checks").set_defaults(
        func=cmd_test
    )
    sub.add_parser("down", help="delete the cluster and fixture").set_defaults(func=cmd_down)
    sub.add_parser("a2", help="Checkpoint A2 integration suite (cluster must be up)").set_defaults(
        func=cmd_a2
    )
    sub.add_parser(
        "kill", help="Phase 11 independent kill path checks (cluster up; stops the agent)"
    ).set_defaults(func=cmd_kill)
    args = parser.parse_args(argv)
    if shutil.which("docker") is None or shutil.which("kubectl") is None:
        print("BLOCKED: docker and kubectl are required for ENV-CONTAIN", file=sys.stderr)
        return 2
    os.environ.pop("KUBECONFIG", None)
    try:
        args.func(args)
    except Failed as failure:
        print(f"FAILED: {failure}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
