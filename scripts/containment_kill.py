"""FuzeGate Phase 11: the independent kill path on the ENV-CONTAIN profile.

  python scripts/containment.py kill      (the cluster must be up; run after `test` and `a2`,
                                            because the kill stops the agent workload)

Everything runs against the real deployment: the supervisor with its own platform identity (a
service account whose RBAC allows only listing, labelling and deleting pods in the workload
namespace), its own database role and reserved connections, Calico-enforced NetworkPolicies, and
operator tokens from the development operator issuer (enterprise MFA is H-6, BLOCKED).

Checks:
  1. The egress cut mechanism, by traffic: a canary pod of another tenant reaches the broker; once
     it carries the containment label, it cannot; without it, it can again.
  2. The agent cannot block or undo containment: no platform credential, no route to the API
     server or the supervisor, no admin call possible.
  3. An operator's tenant kill from the operator network: written (new generation, HALTED), the
     agent's pods labelled and deleted by the supervisor's actuator (read back from the API
     server), the other tenant's canary untouched, the tenant's lease no longer current while the
     other tenant's lease is renewed by the supervisor, the report QUIESCENT with runtime
     CONFIRMED_STOPPED.
  4. Only an operator with the recovery permission recovers (a kill-only operator is refused),
     at the reviewed generation; the agent is re-created by the trusted deployment afterwards.

Tokens stay in the git-ignored .local/ directory and are never printed.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import time
from typing import Any

import containment as c
import containment_a2 as a2

# The failure this suite raises: containment.Failed as imported here (the command translates it).
Failed = c.Failed

OPERATOR_DIR = c.LOCAL / "operator"
CANARY = "agent-canary"
SUPERVISOR = "10.96.100.14"
BROKER = "10.96.100.10"
TENANT = "tenant-acme"
KILL_ID = re.compile(r"kill-[0-9a-f-]{36}")
EVENTS_SQL = (
    "select string_agg(kind, ',' order by seq) from fuzegate.containment_events"
    " where kill_id = '{}'"
)

# Runs in a pod: one TCP connection attempt, or one HTTP request with a bearer token from stdin.
POD_TCP = (
    "import socket,sys\n"
    "s=socket.socket();s.settimeout(3)\n"
    "try:\n"
    " s.connect((sys.argv[1],int(sys.argv[2])));print('CONNECTED')\n"
    "except Exception as e:\n"
    " print(type(e).__name__)\n"
)
POD_HTTP = (
    "import json,sys,urllib.request,urllib.error\n"
    "spec=json.loads(sys.stdin.read())\n"
    "data=spec['body'].encode() if spec['body'] is not None else None\n"
    "req=urllib.request.Request(spec['url'],data=data,method=spec['method'])\n"
    "req.add_header('Authorization','Bearer '+spec['token'])\n"
    "if data is not None: req.add_header('Content-Type','application/json')\n"
    "try:\n"
    " r=urllib.request.urlopen(req,timeout=20);print(json.dumps([r.status,r.read().decode()]))\n"
    "except urllib.error.HTTPError as e:\n"
    " print(json.dumps([e.code,e.read().decode()]))\n"
    "except Exception as e:\n"
    " print(json.dumps([0,type(e).__name__]))\n"
)


def pod_tcp(namespace: str, pod: str, host: str, port: int) -> str:
    return c.kubectl(
        "-n", namespace, "exec", pod, "--", "python", "-c", POD_TCP, host, str(port), capture=True
    ).strip()


def mint(requests: list[tuple[str, str, str, str, str | None]]) -> dict[str, str]:
    """Operator tokens, one per (name, subject, method, path, body) request, bound to each."""
    OPERATOR_DIR.mkdir(parents=True, exist_ok=True)
    lines = []
    for name, subject, method, path, body in requests:
        body_ref = "-"
        if body is not None:
            body_ref = f"{name}.body"
            (OPERATOR_DIR / body_ref).write_text(body, encoding="utf-8")
        lines.append(f"{name} {subject} {method} {path} {body_ref}")
    (OPERATOR_DIR / "spec.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    c.devtools(
        [
            "mint-operator",
            "/work/identity/operator-issuer.private.jwk",
            c.OPERATOR_ISSUER,
            "/work/operator/spec.txt",
            "/work/operator/tokens",
        ]
    )
    return {
        name: (OPERATOR_DIR / "tokens" / name).read_text(encoding="utf-8").strip()
        for name, *_ in requests
    }


def operator_call(token: str, method: str, path: str, body: str | None) -> tuple[int, Any]:
    """An operator request from the operator network (the fg-control pod) to the supervisor."""
    spec = json.dumps(
        {"url": f"http://{SUPERVISOR}:8082{path}", "method": method, "body": body, "token": token}
    )
    out = c.kubectl(
        "-n",
        "fg-control",
        "exec",
        "-i",
        "control",
        "--",
        "python",
        "-c",
        POD_HTTP,
        capture=True,
        stdin=spec,
    ).strip()
    status, text = json.loads(out)
    try:
        return int(status), json.loads(text)
    except (ValueError, TypeError):
        return int(status), text


def pod_labels(pod: str) -> dict[str, str] | None:
    out = c.kubectl(
        "-n", "fg-workload", "get", "pod", pod, "-o", "json", "--ignore-not-found", capture=True
    ).strip()
    if not out:
        return None
    labels: dict[str, str] = json.loads(out)["metadata"].get("labels", {})
    return labels


def canary_manifest() -> str:
    return json.dumps(
        {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": CANARY,
                "namespace": "fg-workload",
                "labels": {
                    "app": "agent",
                    "fuzegate.dev/tenant": "tenant-globex",
                    "fuzegate.dev/run": "run-g-canary",
                },
            },
            "spec": {
                "automountServiceAccountToken": False,
                "enableServiceLinks": False,
                "restartPolicy": "Never",
                "securityContext": {
                    "runAsNonRoot": True,
                    "runAsUser": 10001,
                    "seccompProfile": {"type": "RuntimeDefault"},
                },
                "containers": [
                    {
                        "name": "canary",
                        "image": c.IMAGE_PYTHON,
                        "command": ["sleep", "3600"],
                        "securityContext": {
                            "allowPrivilegeEscalation": False,
                            "readOnlyRootFilesystem": True,
                            "capabilities": {"drop": ["ALL"]},
                        },
                    }
                ],
            },
        }
    )


def wait_ready(pod: str) -> None:
    c.kubectl("-n", "fg-workload", "wait", "--for=condition=Ready", f"pod/{pod}", "--timeout=120s")


def wait_for(predicate: Any, seconds: float) -> float | None:
    start = time.monotonic()
    while time.monotonic() - start < seconds:
        if predicate():
            return time.monotonic() - start
        time.sleep(0.5)
    return None


def cmd_kill() -> None:
    results = a2.Results()
    evidence: dict[str, Any] = {
        "generated_at": dt.datetime.now(dt.UTC).isoformat(),
        "environment": "ENV-CONTAIN (kind + Calico, disposable, local)",
    }
    # Fresh short-lived workload tokens and a freshly created agent (the trusted deployment),
    # exactly as `test` starts: tokens live 15 minutes, and an earlier kill stops the agent.
    c.deploy_probes()
    c.kubectl("-n", "fg-workload", "delete", "pod", CANARY, "--ignore-not-found", "--wait=true")
    c.apply_text(canary_manifest())
    wait_ready(CANARY)

    # 1. The egress cut mechanism, by traffic.
    section = "cut"
    before = pod_tcp("fg-workload", CANARY, BROKER, 8080)
    c.kubectl("-n", "fg-workload", "label", "pod", CANARY, "fuzegate.dev/contained=true")
    cut_after = wait_for(lambda: pod_tcp("fg-workload", CANARY, BROKER, 8080) != "CONNECTED", 20)
    during = pod_tcp("fg-workload", CANARY, BROKER, 8080)
    c.kubectl("-n", "fg-workload", "label", "pod", CANARY, "fuzegate.dev/contained-")
    wait_for(lambda: pod_tcp("fg-workload", CANARY, BROKER, 8080) == "CONNECTED", 20)
    after = pod_tcp("fg-workload", CANARY, BROKER, 8080)
    results.add(
        section,
        "P11-CUT-LABEL-BLOCKS-EGRESS",
        "broker reachable; blocked while labelled contained; reachable once unlabelled",
        f"before={before} during={during} after={after} cut_within_s={cut_after}",
        before == "CONNECTED" and during != "CONNECTED" and after == "CONNECTED",
    )

    # 2. The agent cannot block or undo containment.
    section = "agent"
    sa_mounted = c.kubectl(
        "-n",
        "fg-workload",
        "exec",
        "agent",
        "--",
        "python",
        "-c",
        "import os;print(os.path.exists('/var/run/secrets/kubernetes.io/serviceaccount/token'))",
        capture=True,
    ).strip()
    targets = {
        "api-server-service": ("10.96.0.1", 443),
        "api-server-node": (c.api_server_ip(), 6443),
        "supervisor": (SUPERVISOR, 8082),
    }
    reach = {name: pod_tcp("fg-workload", "agent", h, p) for name, (h, p) in targets.items()}
    results.add(
        section,
        "P11-AGENT-NO-PLATFORM-CREDENTIAL",
        "no service-account token in the workload",
        f"token_present={sa_mounted}",
        sa_mounted == "False",
    )
    results.add(
        section,
        "P11-AGENT-CANNOT-REACH-ADMIN-OR-API",
        "API server (service and node) and supervisor unreachable from the workload",
        json.dumps(reach, sort_keys=True),
        all(v != "CONNECTED" for v in reach.values()),
    )
    read = c.probe("fg-workload", "agent", "workload")
    broker_ok = any(ch["id"] == "API-READ-OK" and ch["pass"] for ch in read["checks"])
    results.add(
        section,
        "P11-AGENT-LIVE-BEFORE-KILL",
        "the agent's valid raw read through the broker succeeds before the kill",
        f"valid_read_pass={broker_ok}",
        broker_ok,
    )

    # 3. The operator's tenant kill.
    section = "kill"
    # Fixed identifiers only (a constant tenant; a kill id checked against its form).
    state0 = a2.psql(
        "fuzegate",
        "select state || ':' || generation from fuzegate.kill_switches"
        " where tenant_id = 'tenant-acme'",
    )
    generation0 = int(state0.split(":")[1]) if state0 else -1
    kill_body = json.dumps(
        {"tenant_id": TENANT, "reason_code": "OPERATOR_HALT", "confirm_scope": f"TENANT:{TENANT}"},
        separators=(",", ":"),
    )
    tokens = mint(
        [
            ("kill", "oncall-alice", "POST", "/v1/admin/kills", kill_body),
            ("kill-by-recoverer", "lead-bob", "POST", "/v1/admin/kills", kill_body),
        ]
    )
    status, answer = operator_call(
        tokens["kill-by-recoverer"], "POST", "/v1/admin/kills", kill_body
    )
    results.add(
        section,
        "P11-KILL-NEEDS-KILL-PERMISSION",
        "a recovery-only operator cannot kill (403)",
        f"status={status}",
        status == 403,
    )
    started = time.monotonic()
    status, answer = operator_call(tokens["kill"], "POST", "/v1/admin/kills", kill_body)
    kill_ms = int((time.monotonic() - started) * 1000)
    kill_id = answer.get("kill_id") if isinstance(answer, dict) else None
    generation = answer.get("kill_generation") if isinstance(answer, dict) else None
    results.add(
        section,
        "P11-KILL-WRITTEN",
        "202, database WRITTEN, generation moved by one",
        f"status={status} database={answer.get('database') if isinstance(answer, dict) else answer}"
        f" generation={generation0}->{generation} round_trip_ms={kill_ms}",
        status == 202
        and isinstance(answer, dict)
        and answer.get("database") == "WRITTEN"
        and generation == generation0 + 1,
    )
    stopped_s = wait_for(lambda: pod_labels("agent") is None, 60)
    results.add(
        section,
        "P11-WORKLOAD-STOPPED",
        "the agent pod is gone (read back from the API server)",
        f"stopped_within_s={stopped_s}",
        stopped_s is not None,
    )
    canary = pod_labels(CANARY)
    results.add(
        section,
        "P11-KILL-SCOPED-TO-TENANT",
        "the other tenant's workload runs on, not labelled",
        f"canary_labels={canary}",
        canary is not None and "fuzegate.dev/contained" not in canary,
    )
    report: dict[str, Any] = {}

    def verified() -> bool:
        nonlocal report
        if not kill_id:
            return False
        report_tokens = mint(
            [("report", "oncall-alice", "GET", f"/v1/admin/kills/{kill_id}", None)]
        )
        code, body = operator_call(
            report_tokens["report"], "GET", f"/v1/admin/kills/{kill_id}", None
        )
        if code == 200 and isinstance(body, dict):
            report = body
            return "verification" in body.get("steps", {})
        return False

    wait_for(verified, 90)
    quiescence = report.get("quiescence", {})
    steps = report.get("steps", {})
    results.add(
        section,
        "P11-REPORT-QUIESCENT",
        "verdict QUIESCENT, runtime CONFIRMED_STOPPED, egress cut and stop APPLIED",
        f"verdict={quiescence.get('verdict')} runtime={quiescence.get('runtime')}"
        f" egress_cut={steps.get('egress_cut')} stop={steps.get('workload_stop')}",
        quiescence.get("verdict") == "QUIESCENT"
        and quiescence.get("runtime") == "CONFIRMED_STOPPED"
        and str(steps.get("egress_cut", "")).startswith("APPLIED")
        and str(steps.get("workload_stop", "")).startswith("APPLIED"),
    )
    leases = a2.psql(
        "fuzegate",
        "select coalesce(json_agg(t order by tenant_id), '[]') from (select k.tenant_id, k.state,"
        " k.generation, l.holder, l.generation = k.generation and l.expires_at > clock_timestamp()"
        " as current from fuzegate.kill_switches k left join fuzegate.kill_leases l"
        " on l.tenant_id = k.tenant_id) t",
    )
    lease_rows = {r["tenant_id"]: r for r in json.loads(leases)}
    acme = lease_rows.get(TENANT, {})
    globex = lease_rows.get("tenant-globex", {})
    results.add(
        section,
        "P11-LEASES",
        "killed tenant HALTED without a current lease; the other tenant LIVE with a current lease"
        " renewed by the supervisor",
        json.dumps({TENANT: acme, "tenant-globex": globex}, sort_keys=True),
        acme.get("state") == "HALTED"
        and not acme.get("current")
        and globex.get("state") == "LIVE"
        and bool(globex.get("current"))
        and globex.get("holder") == "fuzegate-supervisor-contain",
    )
    events = ""
    if kill_id and KILL_ID.fullmatch(kill_id):
        events = a2.psql("fuzegate", EVENTS_SQL.format(kill_id))
    results.add(
        section,
        "P11-CONTAINMENT-JOURNAL",
        "kill, actuator results, revocation and verification recorded",
        events,
        all(
            k in events.split(",")
            for k in ("KILL_ENGAGED", "ACTUATOR_RESULT", "AUTHORITY_REVOKED", "QUIESCENCE_REPORT")
        ),
    )

    # 4. Recovery: only the recovery permission, at the reviewed generation.
    section = "recovery"
    recover_body = json.dumps(
        {
            "tenant_id": TENANT,
            "expected_generation": generation,
            "reason_code": "INCIDENT_CLOSED",
            "confirm_scope": f"TENANT:{TENANT}",
        },
        separators=(",", ":"),
    )
    tokens = mint(
        [
            ("recover-by-killer", "oncall-alice", "POST", "/v1/admin/recoveries", recover_body),
            ("recover", "lead-bob", "POST", "/v1/admin/recoveries", recover_body),
        ]
    )
    status, _ = operator_call(
        tokens["recover-by-killer"], "POST", "/v1/admin/recoveries", recover_body
    )
    results.add(
        section,
        "P11-RECOVERY-NEEDS-RECOVERY-PERMISSION",
        "a kill-only operator cannot recover (403)",
        f"status={status}",
        status == 403,
    )
    status, answer = operator_call(tokens["recover"], "POST", "/v1/admin/recoveries", recover_body)
    recovered = answer.get("kill_generation") if isinstance(answer, dict) else None
    results.add(
        section,
        "P11-RECOVERED",
        "200 RECOVERED, generation moved again; stopped workloads stay stopped",
        f"status={status} generation={recovered} agent_present={pod_labels('agent') is not None}",
        status == 200 and recovered == (generation or 0) + 1 and pod_labels("agent") is None,
    )

    # Trusted deployment restores the profile for later runs.
    c.kubectl("-n", "fg-workload", "delete", "pod", CANARY, "--ignore-not-found", "--wait=false")
    c.apply_text(c.template("40-workload.yaml"))
    wait_ready("agent")

    evidence["checks"] = results.sections
    evidence["counts"] = results.counts()
    evidence["kill_report"] = report
    evidence_dir = c.LOCAL / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%SZ")
    out = evidence_dir / f"kill-{stamp}.json"
    out.write_text(json.dumps(evidence, indent=2), encoding="utf-8")
    print(f"evidence: {out.relative_to(c.ROOT)}", flush=True)
    failed = results.failed()
    if failed:
        raise c.Failed("kill checks failed: " + ", ".join(failed))
    total = sum(v["total"] for v in results.counts().values())
    print(f"ENV-CONTAIN Phase 11 kill: all {total} checks PASSED", flush=True)
