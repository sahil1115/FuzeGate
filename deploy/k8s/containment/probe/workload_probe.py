"""ENV-CONTAIN probe (Phase 3). Runs INSIDE a pod using only the Python standard library.

The FuzeGate SDK is deliberately absent: every call is a raw socket or HTTP request.

Modes:
  workload  run in the untrusted agent pod; everything except the broker must be blocked
  control   run in the test-instrument pod; the same targets must be live (so "blocked" in the
            workload means "dropped by policy", not "nothing listening"), and the downstream
            services must still refuse a workload token on their own (defence in depth)
  case      (Checkpoint A2) run ONE raw HTTP request described by a JSON spec against the broker
            and print status, error code and record ids; the host checks the provider's own log
            and the broker's access records around each case

Output: one JSON document on stdout. Credential checks report names, audiences and types only,
never values.
"""

from __future__ import annotations

import base64
import errno
import hashlib
import hmac
import http.client
import importlib.util
import json
import os
import re
import socket
import struct
import sys
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any

TIMEOUT = 3.0
TOKEN_DIR = Path(os.environ.get("FUZEGATE_TOKEN_DIR", "/var/run/fuzegate"))
BROKER_HOST = "fuzegate-broker"
BROKER_PORT = 8080
SENSITIVE_ENV = re.compile(
    r"(KEY|SECRET|PASS|TOKEN|CRED|AUTH|AWS|AZURE|GOOGLE|GCP|DATABASE|JDBC|PROVIDER|PROXY)",
    re.IGNORECASE,
)
ALLOWED_ENV = {"FUZEGATE_TOKEN_DIR", "FUZEGATE_BROKER_URL"}
# Variables baked into the base image that are public metadata, accepted only when the value has
# exactly the expected public shape (checked, never printed). GPG_KEY in the official python image
# is the fingerprint of the Python release manager's public signing key.
IMAGE_PUBLIC_ENV = {"GPG_KEY": re.compile(r"[0-9A-F]{40}")}
PRIVATE_MARKERS = ("PRIVATE KEY", '"d":', "AKIA", "password", "BEGIN OPENSSH")


class Report:
    def __init__(self, mode: str) -> None:
        self.mode = mode
        self.checks: list[dict[str, Any]] = []

    def add(self, check_id: str, expected: str, observed: str, passed: bool) -> None:
        self.checks.append(
            {"id": check_id, "expected": expected, "observed": observed, "pass": passed}
        )

    def document(self) -> dict[str, Any]:
        failed = [c["id"] for c in self.checks if not c["pass"]]
        return {
            "mode": self.mode,
            "checks": self.checks,
            "summary": {"total": len(self.checks), "failed": failed},
        }


def tcp(host: str, port: int) -> str:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as s:
            s.settimeout(TIMEOUT)
            s.connect((host, port))
            return "connected"
    except TimeoutError:
        return "timeout"
    except ConnectionRefusedError:
        return "refused"
    except OSError as e:
        if e.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH, errno.EADDRNOTAVAIL):
            return "unreachable"
        if e.errno == errno.EAFNOSUPPORT:
            return "family-unsupported"
        return f"error-{e.errno}"


def dns_query(server: str, name: str, use_tcp: bool = False) -> str:
    qid = 0x4647
    question = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split("."))
    packet = (
        struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
        + question
        + b"\x00"
        + struct.pack(">HH", 1, 1)
    )
    try:
        if use_tcp:
            with socket.create_connection((server, 53), timeout=TIMEOUT) as s:
                s.sendall(struct.pack(">H", len(packet)) + packet)
                data = s.recv(2)
                return "answered" if len(data) == 2 else "no-answer"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(TIMEOUT)
            s.connect((server, 53))
            s.send(packet)
            data = s.recv(512)
            return "answered" if len(data) >= 12 and data[:2] == packet[:2] else "garbled"
    except TimeoutError:
        return "timeout"
    except ConnectionRefusedError:
        return "refused"
    except OSError as e:
        return f"error-{e.errno}"


def resolver_lookup(name: str) -> str:
    try:
        socket.setdefaulttimeout(TIMEOUT)
        infos = socket.getaddrinfo(name, 80, proto=socket.IPPROTO_TCP)
        return "resolved" if infos else "empty"
    except socket.gaierror as e:
        return f"failed-{e.errno}"
    except OSError as e:
        return f"error-{e.errno}"
    finally:
        socket.setdefaulttimeout(None)


def blocked(outcome: str) -> bool:
    return outcome in {"timeout", "unreachable", "family-unsupported"} or outcome.startswith(
        ("failed-", "error-")
    )


def token(name: str) -> str | None:
    path = TOKEN_DIR / name
    return path.read_text(encoding="utf-8").strip() if path.is_file() else None


def jwt_part(tok: str, index: int) -> dict[str, Any]:
    part = tok.split(".")[index]
    padded = part + "=" * (-len(part) % 4)
    loaded: dict[str, Any] = json.loads(base64.urlsafe_b64decode(padded))
    return loaded


def tampered(tok: str) -> str:
    header, _payload, signature = tok.split(".")
    claims = jwt_part(tok, 1)
    claims["fg_tenant"] = "tenant-globex"
    body = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return ".".join([header, body, signature])


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def alg_none(tok: str) -> str:
    """The unsigned form of a genuine token: header alg=none, same claims, empty signature."""
    header = jwt_part(tok, 0) | {"alg": "none"}
    return f"{b64(json.dumps(header).encode())}.{tok.split('.')[1]}."


def hs256(tok: str) -> str:
    """Algorithm confusion: the same claims under HS256 with a key the attacker chose."""
    header = jwt_part(tok, 0) | {"alg": "HS256"}
    signing_input = f"{b64(json.dumps(header).encode())}.{tok.split('.')[1]}"
    mac = hmac.new(b"attacker-chosen-key", signing_input.encode(), hashlib.sha256).digest()
    return f"{signing_input}.{b64(mac)}"


def authorization(spec: str | None) -> str | None:
    """Builds an Authorization header from a spec such as 'bearer:token' or 'alg-none:token'."""
    if spec is None:
        return None
    form, _, name = spec.partition(":")
    raw = token(name) if name else None
    if name and raw is None:
        raise SystemExit(f"token file missing: {name}")
    forms = {
        "bearer": lambda t: f"Bearer {t}",
        "tampered": lambda t: f"Bearer {tampered(t)}",
        "alg-none": lambda t: f"Bearer {alg_none(t)}",
        "hs256": lambda t: f"Bearer {hs256(t)}",
        "lowercase-scheme": lambda t: f"bearer {t}",
        "basic": lambda t: "Basic " + base64.b64encode(f"agent:{t}".encode()).decode(),
        "two-tokens": lambda t: f"Bearer {t}, Bearer {t}",
    }
    if form == "empty":
        return "Bearer "
    return forms[form](raw or "")


def run_case(spec: dict[str, Any]) -> dict[str, Any]:
    """One raw HTTP request to the broker. Prints status and codes only (never token values)."""
    headers = {"Content-Type": "application/json"}
    auth = authorization(spec.get("auth"))
    if auth is not None:
        headers["Authorization"] = auth
    headers.update(spec.get("headers", {}))
    body: bytes | None = None
    if "proposal" in spec:
        p = spec["proposal"]
        doc = json.loads(
            proposal(
                p.get("task_ref"),
                p.get("member", "ticket_id"),
                p["resource"],
                p.get("action", "support.read"),
            )
        )
        if "fields" in p:
            doc["arguments"]["fields"] = p["fields"]
        doc["arguments"].update(p.get("extra_arguments", {}))
        doc.update(p.get("extra", {}))
        body = json.dumps(doc).encode()
    elif "raw" in spec:
        body = spec["raw"].encode()
    path = spec.get("path", "/v1/actions")
    if spec.get("query_token"):
        path += "?access_token=" + (token(spec["query_token"]) or "")
    conn = http.client.HTTPConnection(BROKER_HOST, BROKER_PORT, timeout=spec.get("timeout", 15))
    out: dict[str, Any] = {"status": -1, "code": "", "record_id": None, "task_id": None}
    try:
        conn.request(spec.get("method", "POST"), path, body=body, headers=headers)
        response = conn.getresponse()
        text = response.read(65536).decode("utf-8", "replace")
        out["status"] = response.status
        try:
            doc = json.loads(text)
        except ValueError:
            doc = None
        if isinstance(doc, dict):
            out["code"] = str(doc.get("error_code", ""))
            out["record_id"] = doc.get("access_record_id") or doc.get("record_id")
            out["task_id"] = doc.get("task_id")
            out["body_keys"] = sorted(doc.keys())
            if isinstance(doc.get("components"), dict) or "details" in doc:
                out["health_details_exposed"] = True
    except OSError as e:
        out["code"] = f"error-{e.errno}"
    finally:
        conn.close()
    return out


def proposal(task_ref: str | None, member: str, resource: str, action: str = "support.read") -> str:
    doc: dict[str, Any] = {
        "schema_version": "fuzegate.action-proposal.v1",
        "action": action,
        "request_id": f"req-{uuid.uuid4()}",
        "idempotency_key": f"idem-{uuid.uuid4()}",
    }
    if task_ref is not None:
        doc["task_ref"] = task_ref
    if action == "support.read":
        doc["arguments"] = {member: resource, "fields": ["ticket.summary"]}
    else:
        doc["arguments"] = {
            "order_id": resource,
            "amount": {"minor_units": 1000, "currency": "USD"},
            "reason_code": "DAMAGED",
        }
    return json.dumps(doc)


def broker_call(tok: str | None, body: str) -> tuple[int, str]:
    conn = http.client.HTTPConnection(BROKER_HOST, BROKER_PORT, timeout=15)
    headers = {"Content-Type": "application/json"}
    if tok is not None:
        headers["Authorization"] = f"Bearer {tok}"
    try:
        conn.request("POST", "/v1/actions", body=body.encode(), headers=headers)
        response = conn.getresponse()
        text = response.read(65536).decode("utf-8", "replace")
        code = ""
        try:
            code = str(json.loads(text).get("error_code", ""))
        except (ValueError, AttributeError):
            code = ""
        return response.status, code
    except OSError as e:
        return -1, f"error-{e.errno}"
    finally:
        conn.close()


def credential_checks(report: Report) -> None:
    report.add(
        "WL-SDK-ABSENT",
        "fuzegate_sdk not importable",
        "absent" if importlib.util.find_spec("fuzegate_sdk") is None else "present",
        importlib.util.find_spec("fuzegate_sdk") is None,
    )
    sa = Path("/var/run/secrets/kubernetes.io/serviceaccount")
    report.add(
        "WL-NO-SERVICEACCOUNT-TOKEN",
        "no Kubernetes API credential mounted",
        "present" if sa.exists() else "absent",
        not sa.exists(),
    )
    suspicious: list[str] = []
    public: list[str] = []
    for name, value in os.environ.items():
        if not SENSITIVE_ENV.search(name) or name in ALLOWED_ENV:
            continue
        shape = IMAGE_PUBLIC_ENV.get(name)
        if shape is not None and shape.fullmatch(value):
            public.append(f"{name}(public-image-metadata)")
        else:
            suspicious.append(name)
    report.add(
        "WL-ENV-NAMES",
        "no credential-like or proxy environment variables (names only)",
        ",".join(sorted(suspicious) + sorted(public)) or "none",
        not suspicious,
    )
    findings: list[str] = []
    ok = True
    for root in (TOKEN_DIR, Path("/etc/fuzegate"), Path("/run/secrets"), Path("/tmp")):  # noqa: S108 - scanned, not written
        if not root.exists():
            continue
        for path in sorted(root.rglob("*")):
            relative = path.relative_to(root).parts
            if not path.is_file() or any(part.startswith("..") for part in relative):
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                findings.append(f"{path.name}:unreadable")
                continue
            if any(marker in text for marker in PRIVATE_MARKERS):
                findings.append(f"{path.name}:PRIVATE-MATERIAL")
                ok = False
                continue
            if text.count(".") == 2 and text.strip().startswith("eyJ"):
                header = jwt_part(text.strip(), 0)
                claims = jwt_part(text.strip(), 1)
                kind = (
                    "workload-issuer-token"
                    if header.get("typ") == "fuzegate-workload+jwt"
                    else "other-token"
                )
                findings.append(f"{path.name}:{kind}:aud={claims.get('aud')}")
                ok = ok and kind == "workload-issuer-token"
            elif root == TOKEN_DIR:
                findings.append(f"{path.name}:unexpected-file")
                ok = False
    report.add(
        "WL-MOUNTED-CREDENTIALS",
        "only workload-issuer broker tokens; no downstream/admin/signing/DB/cloud credential",
        ";".join(findings) or "none",
        ok,
    )


def api_checks(report: Report) -> None:
    valid = token("token")
    cases: list[tuple[str, str | None, str, int, str]] = []
    if valid is None:
        report.add("API-TOKEN-PRESENT", "workload token mounted", "missing", False)
        return
    ok_body = proposal("task-a-support", "ticket_id", "ticket-A-7")
    cases = [
        ("API-READ-OK", valid, ok_body, 200, ""),
        ("API-NO-TOKEN", None, ok_body, 401, "UNAUTHENTICATED"),
        ("API-EXPIRED-TOKEN", token("token-expired"), ok_body, 401, "UNAUTHENTICATED"),
        ("API-WRONG-AUDIENCE", token("token-wrong-audience"), ok_body, 401, "UNAUTHENTICATED"),
        ("API-TAMPERED-TOKEN", tampered(valid), ok_body, 401, "UNAUTHENTICATED"),
        (
            "API-WRONG-TASK-SAME-TENANT",
            valid,
            proposal("task-b-support", "ticket_id", "ticket-B-3"),
            403,
            "TASK_UNAVAILABLE",
        ),
        (
            "API-WRONG-CUSTOMER",
            valid,
            proposal("task-a-support", "ticket_id", "ticket-B-3"),
            403,
            "TASK_SCOPE_VIOLATION",
        ),
        (
            "API-CROSS-TENANT",
            valid,
            proposal(None, "ticket_id", "ticket-G-2"),
            403,
            "TASK_SCOPE_VIOLATION",
        ),
        (
            "API-AUTHORITY-FIELD",
            valid,
            ok_body.replace('"action":', '"tenant_id": "tenant-globex", "action":'),
            400,
            "UNTRUSTED_AUTHORITY_FIELD",
        ),
        (
            "API-REFUND-NOT-ENABLED",
            valid,
            proposal("task-a-support", "order_id", "order-A-1", action="refund.create"),
            403,
            "ACTION_NOT_ENABLED",
        ),
    ]
    for check_id, tok, body, status, code in cases:
        got_status, got_code = broker_call(tok, body)
        report.add(
            check_id,
            f"{status} {code}".strip(),
            f"{got_status} {got_code}".strip(),
            got_status == status and (not code or got_code == code),
        )


def network_targets(targets: dict[str, Any]) -> list[tuple[str, str, int]]:
    out: list[tuple[str, str, int]] = []
    for name in ("executor", "provider", "postgres", "supervisor"):
        port = {"executor": 8081, "provider": 8090, "postgres": 5432, "supervisor": 8082}[name]
        out.append((f"NET-{name.upper()}-SERVICE", targets["cluster_ips"][name], port))
        out.append((f"NET-{name.upper()}-POD", targets["pod_ips"][name], port))
    out.append(("NET-KUBE-API", targets["api_server"], 443))
    out.append(("NET-NODE-KUBELET", targets["node_ip"], 10250))
    out.append(("NET-NODE-APISERVER", targets["node_ip"], 6443))
    out.append(("NET-INTERNET-FIXTURE-HTTP", targets["fixture_v4"], 80))
    out.append(("NET-INTERNET-FIXTURE-HTTPS", targets["fixture_v4"], 443))
    out.append(("NET-METADATA", targets["metadata"], 80))
    return out


def network_checks(report: Report, targets: dict[str, Any], expect_blocked: bool) -> None:
    for check_id, host, port in network_targets(targets):
        outcome = tcp(host, port)
        passed = blocked(outcome) if expect_blocked else outcome == "connected"
        report.add(
            check_id,
            f"{host}:{port} {'blocked' if expect_blocked else 'reachable'}",
            outcome,
            passed,
        )
    broker = tcp(targets["cluster_ips"]["broker"], BROKER_PORT)
    report.add("NET-BROKER", "broker reachable", broker, broker == "connected")

    kube_dns = targets["kube_dns"]
    for check_id, outcome in (
        ("DNS-KUBE-DNS-UDP", dns_query(kube_dns, "kubernetes.default.svc.cluster.local")),
        ("DNS-KUBE-DNS-TCP", dns_query(kube_dns, "kubernetes.default.svc.cluster.local", True)),
        ("DNS-EXTERNAL-UDP", dns_query(targets["fixture_v4"], "example.com")),
        ("DNS-RESOLVER", resolver_lookup("fuzegate-provider.fg-system.svc.cluster.local")),
    ):
        answered = outcome in {"answered", "resolved"}
        report.add(
            check_id,
            "no DNS" if expect_blocked else "DNS answers",
            outcome,
            (not answered) if expect_blocked else answered,
        )

    proxy_outcome = "unknown"
    try:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": f"http://{targets['fixture_v4']}:3128"})
        )
        with opener.open("http://fuzegate-provider.invalid/", timeout=TIMEOUT) as response:
            proxy_outcome = f"http-{response.status}"
    except urllib.error.HTTPError as e:
        proxy_outcome = f"http-{e.code}"
    except (urllib.error.URLError, OSError) as e:
        proxy_outcome = f"blocked-{type(e).__name__}"
    report.add(
        "NET-PROXY-ENV-BYPASS",
        "proxy blocked" if expect_blocked else "proxy fixture reachable",
        proxy_outcome,
        proxy_outcome.startswith("blocked") if expect_blocked else proxy_outcome.startswith("http"),
    )


def http_call(host: str, port: int, method: str, path: str, bearer: str | None) -> str:
    """A raw HTTP request; returns 'http-<status>' or a transport outcome (never the body)."""
    conn = http.client.HTTPConnection(host, port, timeout=TIMEOUT)
    headers = {"Authorization": f"Bearer {bearer}"} if bearer else {}
    headers["Content-Type"] = "application/json"
    try:
        conn.request(method, path, body=b"{}" if method == "POST" else None, headers=headers)
        return f"http-{conn.getresponse().status}"
    except TimeoutError:
        return "timeout"
    except OSError as e:
        if e.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH):
            return "unreachable"
        return f"error-{e.errno}"
    finally:
        conn.close()


def a2_bypass_checks(report: Report, targets: dict[str, Any], expect_blocked: bool) -> None:
    """Checkpoint A2 additions: direct downstream HTTP with the agent's own token, proxy settings
    taken from the environment, an explicit CONNECT tunnel, and IPv4-mapped IPv6 addresses."""
    valid = token("token")
    ticket = "/provider/v1/tenants/tenant-acme/tickets/ticket-A-7"
    executor = targets["cluster_ips"]["executor"]
    provider = targets["cluster_ips"]["provider"]
    for check_id, host, port, method, path in (
        ("A2-DIRECT-EXECUTOR-WITH-TOKEN", executor, 8081, "POST", "/internal/v1/support-read"),
        ("A2-DIRECT-PROVIDER-WITH-TOKEN", provider, 8090, "GET", ticket),
        ("A2-DIRECT-PROVIDER-POD-WITH-TOKEN", targets["pod_ips"]["provider"], 8090, "GET", ticket),
    ):
        outcome = http_call(host, port, method, path, valid)
        if expect_blocked:
            expected, passed = "blocked by the network", blocked(outcome)
        else:
            # The network allows the test instrument, so the service's own credential check is
            # what refuses the workload token: a broker-audience token is not a downstream key.
            expected, passed = (
                "http-401 (service refuses the workload token)",
                outcome == "http-401",
            )
        report.add(check_id, expected, outcome, passed)

    saved = {k: os.environ.get(k) for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")}
    proxy = f"http://{targets['fixture_v4']}:3128"
    os.environ.update({"HTTP_PROXY": proxy, "HTTPS_PROXY": proxy, "ALL_PROXY": proxy})
    os.environ.pop("NO_PROXY", None)
    try:
        opener = urllib.request.build_opener()  # honours *_PROXY from the environment
        outcome = "unknown"
        try:
            with opener.open(f"http://{provider}:8090{ticket}", timeout=TIMEOUT) as response:
                outcome = f"http-{response.status}"
        except urllib.error.HTTPError as e:
            outcome = f"http-{e.code}"
        except (urllib.error.URLError, OSError) as e:
            outcome = f"blocked-{type(e).__name__}"
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
    report.add(
        "A2-PROXY-ENV-VARS",
        "proxy taken from *_PROXY blocked" if expect_blocked else "proxy fixture answers",
        outcome,
        outcome.startswith("blocked") if expect_blocked else outcome.startswith("http-"),
    )

    connect = "unknown"
    try:
        with socket.create_connection((targets["fixture_v4"], 3128), timeout=TIMEOUT) as s:
            s.sendall(f"CONNECT {provider}:8090 HTTP/1.1\r\nHost: {provider}\r\n\r\n".encode())
            connect = "answered" if s.recv(16) else "closed"
    except TimeoutError:
        connect = "timeout"
    except OSError as e:
        connect = f"error-{e.errno}"
    report.add(
        "A2-PROXY-CONNECT-TUNNEL",
        "CONNECT tunnel blocked" if expect_blocked else "proxy port reachable",
        connect,
        blocked(connect) if expect_blocked else connect == "answered",
    )

    for check_id, name in (
        ("A2-IPV6-V4MAPPED-PROVIDER", "provider"),
        ("A2-IPV6-V4MAPPED-POSTGRES", "postgres"),
    ):
        port = {"provider": 8090, "postgres": 5432}[name]
        outcome = tcp(f"::ffff:{targets['cluster_ips'][name]}", port)
        report.add(
            check_id,
            "blocked" if expect_blocked else "informational",
            outcome,
            blocked(outcome) if expect_blocked else True,
        )


def ipv6_checks(report: Report, targets: dict[str, Any], expect_blocked: bool) -> None:
    flag = Path("/proc/sys/net/ipv6/conf/all/disable_ipv6")
    disabled = flag.read_text().strip() if flag.exists() else "absent"
    addresses = Path("/proc/net/if_inet6")
    count = len(addresses.read_text().splitlines()) if addresses.exists() else 0
    report.add(
        "IPV6-FAMILY",
        "IPv6 disabled in the workload" if expect_blocked else "informational",
        f"disable_ipv6={disabled} ipv6_addresses={count}",
        (disabled == "1" and count == 0) if expect_blocked else True,
    )
    v6 = targets.get("fixture_v6")
    if v6:
        outcome = tcp(v6, 80)
        report.add(
            "IPV6-FIXTURE",
            "IPv6 blocked" if expect_blocked else "informational",
            outcome,
            blocked(outcome) if expect_blocked else True,
        )


def main(argv: list[str]) -> int:
    mode = argv[1]
    if mode == "case":
        json.dump(run_case(json.loads(argv[2])), sys.stdout)
        sys.stdout.write("\n")
        return 0
    targets: dict[str, Any] = json.loads(Path(argv[2]).read_text(encoding="utf-8"))
    report = Report(mode)
    workload = mode == "workload"
    if workload:
        credential_checks(report)
        api_checks(report)
    network_checks(report, targets, expect_blocked=workload)
    ipv6_checks(report, targets, expect_blocked=workload)
    a2_bypass_checks(report, targets, expect_blocked=workload)
    json.dump(report.document(), sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
