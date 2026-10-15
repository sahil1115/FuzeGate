"""Local synthetic demo runtime (DEMO-01; ADR-0021 local-demo runtime note).

Commands (through ``python scripts/dev.py demo-<command>``):

  up      start a fresh invocation (private networks, PostgreSQL, TEST-ONLY host, supervisor,
          console, broker forwarder); refuses non-loopback publication, production-like settings,
          a reused id and a second live invocation
  status  observed component health and fixture state (task, kill, lease, provider records)
  token   mint a short-lived human token or a request-bound operator kill token into custody files
  agent   one deterministic SDK agent step, holding only its workload token
  identify  read-only: the applied Flyway versions in that invocation's database and the file
          hashes of V26 and the ledger classes on its resolved classpath (not a class-loader probe)
  down    archive redacted logs and state create-new, then remove only that invocation's
          inventoried, labelled resources

Nothing here prints a token, key or password, or puts one in a URL or a process argument. Every
container, network and file belongs to one invocation id. The product ``up``/``status``/``down``
and the Compose stack are untouched.
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import stat
import string
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEMO_DIR = ROOT / ".local" / "demo"
RUNTIME_EVIDENCE = ROOT / "docs" / "test-reports" / "local-demo" / "runtime"
LABEL = "dev.fuzegate.demo"
ID_PATTERN = re.compile(r"d[0-9]{8}t[0-9]{6}-[a-z0-9]{6}")
LOOPBACK = "127.0.0.1"
CONSOLE_PORT = 4173
SUPERVISOR_PORT = 8090
FORWARDER_PORT = 8080
M2_VOLUME = "fuzegate-m2"
CONSOLE_MODULES_VOLUME = "fuzegate-console-node-modules"
CONSOLE_DIR = ROOT / "typescript" / "console"
E2E_TEST_CLASSES = ROOT / "java" / "fuzegate-e2e" / "target" / "test-classes"
DEVTOOLS_JAR = ROOT / "java" / "fuzegate-devtools" / "target" / "fuzegate-devtools-exec.jar"
FORWARDER = ROOT / "scripts" / "demo_forwarder.py"
DEV_ENV = ["-e", "FUZEGATE_ENVIRONMENT=DEV", "-e", "FUZEGATE_DEV_SYNTHETIC_FIXTURES_ENABLED=true"]
KILLS = "/v1/admin/kills"
REASON = re.compile(r"[A-Z][A-Z0-9_]{1,63}")
IDENTIFIER = re.compile(r"[A-Za-z0-9]([A-Za-z0-9._-]{0,126}[A-Za-z0-9])?")
SECRET_PATTERNS = [
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    re.compile(r'"d"\s*:\s*"[A-Za-z0-9_-]{20,}"'),
]


class DemoFailed(Exception):
    """The demo refused or failed; the message never contains a secret."""


# ------------------------------------------------------------------------------------- images


def _java_constant(relative: str, name: str) -> str:
    """A pinned image reference, read from the Java source that pins it (one source of truth)."""
    text = (ROOT / relative).read_text(encoding="utf-8")
    match = re.search(name + r"\s*=\s*(?:DockerImageName\.parse\(\s*)?\"([^\"]+)\"", text)
    if not match:
        raise DemoFailed(f"pinned image {name} not found in {relative}")
    return match.group(1)


def images() -> dict[str, str]:
    sys.path.insert(0, str(ROOT / "scripts"))
    import dev

    return {
        "postgres": _java_constant(
            "java/fuzegate-testing/src/main/java/dev/fuzegate/testing/PostgresFixture.java",
            "IMAGE",
        ),
        "python": _java_constant(
            "java/fuzegate-e2e/src/test/java/dev/fuzegate/e2e/SdkClients.java", "PYTHON"
        ),
        "maven": dev.MAVEN_IMAGE,
        "node": dev.CONSOLE_IMAGE,
    }


# ------------------------------------------------------------------------------------- docker


def docker(
    *args: str, capture: bool = False, check: bool = True
) -> subprocess.CompletedProcess[str]:
    """Runs docker with an argv built here (never a shell, never a secret value)."""
    result = subprocess.run(  # noqa: S603 - argv built here
        ["docker", *args],  # noqa: S607 - docker from PATH, fixed argv
        capture_output=capture,
        text=True,
        check=False,
    )
    if check and result.returncode != 0:
        detail = (result.stderr or "").strip().splitlines()[-1:] if capture else []
        raise DemoFailed(f"docker {args[0]} failed (exit {result.returncode}) {' '.join(detail)}")
    return result


def labelled(kind: str, invocation: str | None = None) -> list[str]:
    selector = f"label={LABEL}" + (f"={invocation}" if invocation else "")
    if kind == "container":
        out = docker("ps", "-a", "--filter", selector, "--format", "{{.Names}}", capture=True)
    else:
        out = docker("network", "ls", "--filter", selector, "--format", "{{.Name}}", capture=True)
    return [line for line in out.stdout.splitlines() if line]


def label_of(kind: str, name: str) -> str | None:
    inspect = ["inspect"] if kind == "container" else ["network", "inspect"]
    out = docker(
        *inspect,
        "--format",
        "{{json .Config.Labels}}" if kind == "container" else "{{json .Labels}}",
        name,
        capture=True,
        check=False,
    )
    if out.returncode != 0:
        return None
    labels = json.loads(out.stdout.strip() or "null") or {}
    value = labels.get(LABEL)
    return str(value) if value is not None else None


# ------------------------------------------------------------------------------------- layout


class Invocation:
    """One demo invocation's directory and resource names."""

    def __init__(self, invocation: str) -> None:
        if not ID_PATTERN.fullmatch(invocation):
            raise DemoFailed("not a demo invocation id")
        self.id = invocation
        self.dir = DEMO_DIR / invocation
        self.custody = self.dir / "custody"
        self.state = self.dir / "state"
        self.agent = self.dir / "agent"
        self.latch = self.dir / "supervisor-latch"
        self.faults = self.dir / "faults"
        self.prefix = f"fuzegate-demo-{invocation}"

    def name(self, part: str) -> str:
        return f"{self.prefix}-{part}"

    @property
    def resources_file(self) -> Path:
        return self.dir / "resources.json"

    def resources(self) -> dict[str, list[str]]:
        if not self.resources_file.exists():
            return {"containers": [], "networks": []}
        data: dict[str, list[str]] = json.loads(self.resources_file.read_text(encoding="utf-8"))
        return data

    def record(self, kind: str, name: str) -> None:
        """Inventories a resource BEFORE it is created, so a failure never leaves it unknown."""
        data = self.resources()
        data.setdefault(kind, []).append(name)
        self.resources_file.write_text(json.dumps(data, indent=1), encoding="utf-8")

    def host_facts(self) -> dict[str, Any]:
        file = self.state / "host.json"
        if not file.exists():
            raise DemoFailed("the demo host has not published its facts yet")
        facts: dict[str, Any] = json.loads(file.read_text(encoding="utf-8"))
        return facts


def new_id() -> str:
    stamp = datetime.now(UTC).strftime("d%Y%m%dt%H%M%S")
    suffix = "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(6))
    return f"{stamp}-{suffix}"


def live_invocations() -> list[str]:
    ids = set()
    for kind in ("container", "network"):
        for name in labelled(kind):
            value = label_of(kind, name)
            if value:
                ids.add(value)
    return sorted(ids)


def latest(explicit: str | None) -> Invocation:
    if explicit:
        return Invocation(explicit)
    live = live_invocations()
    if len(live) == 1:
        return Invocation(live[0])
    if not live:
        raise DemoFailed("no live demo invocation (python scripts/dev.py demo-up)")
    raise DemoFailed("several live invocations; pass --id")


def mount(source: Path, target: str, read_only: bool = True) -> list[str]:
    return ["-v", f"{source}:{target}" + (":ro" if read_only else "")]


def write_secret(file: Path, value: str) -> None:
    file.parent.mkdir(parents=True, exist_ok=True)
    with file.open("x", encoding="ascii") as handle:  # create-new: never overwrite a secret
        handle.write(value)
    # Windows: chmod has no effect on ACLs; the file inherits the directory's ACL (a limitation).
    with contextlib.suppress(OSError):
        file.chmod(0o600)


# ------------------------------------------------------------------------------------- guards


def refuse_production(bind: str, port: int) -> None:
    if bind != LOOPBACK:
        raise DemoFailed(f"FG-DEMO-REFUSED: the console is published only on {LOOPBACK}")
    if port != CONSOLE_PORT:
        raise DemoFailed(
            f"FG-DEMO-REFUSED: the console origin is fixed at {LOOPBACK}:{CONSOLE_PORT}"
        )
    environment = os.environ.get("FUZEGATE_ENVIRONMENT", "DEV").strip().upper()
    if environment not in {"DEV", "CI"}:
        raise DemoFailed("FG-DEMO-REFUSED: FUZEGATE_ENVIRONMENT is not DEV/CI")
    for variable in ("SPRING_PROFILES_ACTIVE", "FUZEGATE_PROFILE"):
        if "prod" in os.environ.get(variable, "").lower():
            raise DemoFailed(f"FG-DEMO-REFUSED: {variable} names a production profile")


def prerequisites(pinned: dict[str, str]) -> None:
    missing = [
        str(p.relative_to(ROOT))
        for p in (E2E_TEST_CLASSES / "dev/fuzegate/e2e/LocalDemoHost.class", DEVTOOLS_JAR)
        if not p.exists()
    ]
    if missing:
        raise DemoFailed("build first (install with tests skipped): missing " + ", ".join(missing))
    for volume in (M2_VOLUME, CONSOLE_MODULES_VOLUME):
        if docker("volume", "inspect", volume, capture=True, check=False).returncode != 0:
            raise DemoFailed(
                f"missing Docker volume {volume} (python scripts/dev.py console-install)"
            )
    for image in pinned.values():
        if docker("image", "inspect", image, capture=True, check=False).returncode != 0:
            raise DemoFailed(f"pinned image not present locally: {image.split('@')[0]}")


def check_console_port(bind: str, port: int) -> None:
    """Early check that the console's loopback address and port can be bound (nothing is changed).

    A bind (never an HTTP request: the holder may be a non-HTTP listener). On Windows the probe
    sets SO_EXCLUSIVEADDRUSE so it can never share a port another program already holds; on POSIX
    it uses SO_REUSEADDR, which there only permits a port whose sockets are all closed (TIME_WAIT)
    and still fails while any program listens. The socket is closed immediately. This is an EARLY
    check only: another program can still take the port afterwards, and the startup-failure
    cleanup in ``cmd_up`` covers that race. It stops, kills and reconfigures nothing and never
    selects another port.
    """
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if os.name == "nt":
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)  # type: ignore[attr-defined,unused-ignore]
        else:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        probe.bind((bind, port))
    except OSError as error:
        code = errno.errorcode.get(error.errno or 0, str(error.errno))
        raise DemoFailed(
            f"FG-DEMO-PORT-BUSY: cannot bind {bind}:{port} ({code}). Another program holds the"
            " console port or the system reserves it. Nothing was started, stopped or changed, and"
            " no other port is chosen. To see the holder, Windows: `netstat -ano -p tcp` (find"
            f' {bind}:{port} or 0.0.0.0:{port} in LISTENING, then `tasklist /FI "PID eq <pid>"`);'
            f" Linux/macOS: `ss -ltnp 'sport = :{port}'` or `lsof -nP -iTCP:{port} -sTCP:LISTEN`."
            " If the bind was denied rather than in use, Windows may have reserved the range:"
            " `netsh int ipv4 show excludedportrange protocol=tcp`. Stop the holder yourself if it"
            " is yours, then rerun demo-up. This is an early check only; another program can still"
            " take the port afterwards."
        ) from error
    finally:
        probe.close()


# ------------------------------------------------------------------------------------- java


def classpath(inv: Invocation, pinned: dict[str, str]) -> str:
    """The e2e test classpath as container paths, resolved offline from the Maven cache."""
    out = inv.state / "classpath.txt"
    docker(
        "run",
        "--rm",
        "--label",
        f"{LABEL}={inv.id}",
        *mount(ROOT, "/workspace"),
        *mount(inv.state, "/demo/state", read_only=False),
        "-w",
        "/workspace",
        "-v",
        f"{M2_VOLUME}:/root/.m2:ro",
        pinned["maven"],
        "mvn",
        "-B",
        "-ntp",
        "-o",
        "-q",
        "-pl",
        "java/fuzegate-e2e",
        "org.apache.maven.plugins:maven-dependency-plugin:3.7.0:build-classpath",
        "-Dmdep.includeScope=test",
        "-Dmdep.outputFile=/demo/state/classpath.txt",
    )
    return "/demo/test-classes:" + out.read_text(encoding="utf-8").strip()


def java_tool(inv: Invocation, pinned: dict[str, str], mounts: list[str], *command: str) -> None:
    """A short-lived development tool in the pinned JDK image, offline, no network at all."""
    docker(
        "run",
        "--rm",
        "--network",
        "none",
        "--label",
        f"{LABEL}={inv.id}",
        *DEV_ENV,
        *mounts,
        pinned["maven"],
        *command,
    )


# ------------------------------------------------------------------------------------- up


def wait_for(check: Any, what: str, seconds: int) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(2)
    raise DemoFailed(f"timed out waiting for {what}")


def running(name: str) -> bool:
    out = docker("inspect", "--format", "{{.State.Running}}", name, capture=True, check=False)
    return out.stdout.strip() == "true"


def http_status(url: str) -> int:
    try:
        with urllib.request.urlopen(url, timeout=5) as response:  # noqa: S310 - loopback only
            return int(response.status)
    except urllib.error.HTTPError as error:
        return int(error.code)
    except (urllib.error.URLError, OSError):
        return 0


def cmd_up(args: argparse.Namespace) -> None:
    refuse_production(args.bind, args.port)
    pinned = images()
    prerequisites(pinned)
    live = live_invocations()
    if live:
        raise DemoFailed(f"a demo invocation is live ({live[0]}); run demo-down first")
    check_console_port(args.bind, args.port)  # before any directory, key or container exists
    print(
        f"demo: console port {args.bind}:{args.port} could be bound just now (early check only;"
        " nothing guarantees it stays free)"
    )
    inv = Invocation(new_id())
    try:
        inv.dir.mkdir(parents=True, exist_ok=False)  # a reused id is refused
    except FileExistsError as error:
        raise DemoFailed("invocation id already used") from error
    for d in (
        inv.custody / "keys",
        inv.custody / "db",
        inv.custody / "tokens",
        inv.state,
        inv.agent / "state",
        inv.latch,
        inv.faults,
    ):
        d.mkdir(parents=True)
    print(f"demo: invocation {inv.id}")
    try:
        start(inv, pinned)
    except (DemoFailed, KeyboardInterrupt) as failure:
        print(
            f"demo: start failed ({failure}); archiving and removing this invocation",
            file=sys.stderr,
        )
        teardown(inv, reason=f"start failed: {failure}")
        raise


def start(inv: Invocation, pinned: dict[str, str]) -> None:
    label = ["--label", f"{LABEL}={inv.id}"]
    # 1. Custody: keys by the existing devtools (EC issuers) and the demo tool (IdP), offline.
    java_tool(
        inv,
        pinned,
        [
            *mount(DEVTOOLS_JAR, "/tools/devtools.jar"),
            *mount(inv.custody / "keys", "/custody/keys", read_only=False),
        ],
        "java",
        "-jar",
        "/tools/devtools.jar",
        "keys",
        "/custody/keys",
    )
    cp = classpath(inv, pinned)
    (inv.state / "tool.args").write_text(f"-cp {cp}\n", encoding="utf-8")
    java_tool(
        inv,
        pinned,
        [
            *mount(E2E_TEST_CLASSES, "/demo/test-classes"),
            "-v",
            f"{M2_VOLUME}:/root/.m2:ro",
            *mount(inv.state / "tool.args", "/demo/tool.args"),
            *mount(inv.custody / "keys", "/custody/keys", read_only=False),
        ],
        "java",
        "@/demo/tool.args",
        "dev.fuzegate.e2e.LocalDemoTokens",
        "idp-key",
        "/custody/keys/dev-idp.private.jwk",
    )
    write_secret(inv.custody / "db" / "admin.password", secrets.token_urlsafe(32))

    # 2. Networks: core (internal), agent (internal; the agent and the forwarder only) and edge
    #    (the console's published port only).
    for part, internal in (("core", True), ("agent", True), ("edge", False)):
        name = inv.name(part)
        inv.record("networks", name)
        docker(
            "network", "create", *label, *(["--internal"] if internal else []), name, capture=True
        )

    # 3. PostgreSQL: no host port.
    pg = inv.name("postgres")
    inv.record("containers", pg)
    docker(
        "run",
        "-d",
        "--name",
        pg,
        *label,
        "--network",
        inv.name("core"),
        "--network-alias",
        "postgres",
        "-e",
        "POSTGRES_USER=fuzegate_admin",
        "-e",
        "POSTGRES_DB=fuzegate",
        "-e",
        "POSTGRES_PASSWORD_FILE=/run/secrets/admin",
        *mount(inv.custody / "db" / "admin.password", "/run/secrets/admin"),
        pinned["postgres"],
        "postgres",
        "-c",
        "reserved_connections=4",
        capture=True,
    )
    wait_for(
        lambda: (
            docker(
                "exec",
                pg,
                "pg_isready",
                "-U",
                "fuzegate_admin",
                "-d",
                "fuzegate",
                capture=True,
                check=False,
            ).returncode
            == 0
        ),
        "PostgreSQL",
        120,
    )

    # 4. The TEST-ONLY host (harness, broker controller, control gateway, synthetic provider).
    host = inv.name("host")
    supervisor_name = inv.name("supervisor")
    (inv.state / "host.args").write_text(
        "\n".join(
            [
                "-Dfuzegate.test.postgres.attach=postgres:5432",
                "-Dfuzegate.test.postgres.attach.admin-password-file=/demo/run/custody/db/admin.password",
                "-Dfuzegate.test.dev-idp.key-file=/demo/run/custody/keys/dev-idp.private.jwk",
                "-Dfuzegate.test.fixture-leases=false",
                f"-cp {cp}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    inv.record("containers", host)
    docker(
        "run",
        "-d",
        "--name",
        host,
        *label,
        "--network",
        inv.name("core"),
        "--network-alias",
        "demo-host",
        *DEV_ENV,
        "-e",
        f"FUZEGATE_DEMO_INVOCATION={inv.id}",
        "-v",
        f"{M2_VOLUME}:/root/.m2:ro",
        *mount(E2E_TEST_CLASSES, "/demo/test-classes"),
        *mount(inv.state, "/demo/run/state", read_only=False),
        # Slice 2 (LUW-D6c): the host-only fault directory; mounted into no other container.
        *mount(inv.faults, "/demo/run/faults", read_only=False),
        *mount(inv.custody / "db", "/demo/run/custody/db", read_only=False),
        *mount(
            inv.custody / "keys" / "workload-issuer.private.jwk",
            "/demo/run/custody/keys/workload-issuer.private.jwk",
        ),
        *mount(
            inv.custody / "keys" / "dev-idp.private.jwk",
            "/demo/run/custody/keys/dev-idp.private.jwk",
        ),
        pinned["maven"],
        "java",
        "@/demo/run/state/host.args",
        "dev.fuzegate.e2e.LocalDemoHost",
        inv.id,
        "/demo/run",
        f"http://supervisor:{SUPERVISOR_PORT}/actuator/health/readiness",
        capture=True,
    )

    def host_ready() -> bool:
        if not running(host):
            raise DemoFailed("the demo host exited during start-up (see its archived log)")
        return (inv.state / "host.json").exists()

    wait_for(host_ready, "the demo host", 600)
    facts = inv.host_facts()

    # 5. The supervisor: its own JVM, role and latch directory; the only lease renewer.
    properties = {
        "server.port": str(SUPERVISOR_PORT),
        "fuzegate.environment": "CI",
        "spring.datasource.url": f"jdbc:postgresql://postgres:5432/{facts['database']}",
        "spring.datasource.username": "fuzegate_supervisor",
        "fuzegate.supervisor.instance-id": "sup-demo",
        "fuzegate.supervisor.operator-issuer": facts["operator_issuer"],
        "fuzegate.supervisor.operator-trust-root-file": "/demo/operators.jwks.json",
        "fuzegate.supervisor.leases.enabled": "true",
        "fuzegate.supervisor.leases.ttl": "PT15S",
        "fuzegate.supervisor.leases.renew-interval": "PT2S",
        "fuzegate.supervisor.task-stop.scan-interval": "PT1H",
        "fuzegate.supervisor.latch-directory": "/demo/latch",
    }
    (inv.state / "supervisor.properties").write_text(
        "".join(f"{k}={v}\n" for k, v in properties.items()), encoding="utf-8"
    )
    (inv.state / "supervisor.args").write_text(f"-cp {cp}\n", encoding="utf-8")
    inv.record("containers", supervisor_name)
    docker(
        "run",
        "-d",
        "-i",
        "--name",
        supervisor_name,
        *label,
        "--network",
        inv.name("core"),
        "--network-alias",
        "supervisor",
        "-e",
        "FG_TEST_ACTUATOR_LOG=/demo/state/supervisor-actuator.log",
        "-v",
        f"{M2_VOLUME}:/root/.m2:ro",
        *mount(E2E_TEST_CLASSES, "/demo/test-classes"),
        *mount(inv.state / "supervisor.args", "/demo/supervisor.args"),
        *mount(inv.state / "supervisor.properties", "/demo/supervisor.properties"),
        *mount(
            inv.custody / "keys" / "operator-issuer.trust-root.jwks.json",
            "/demo/operators.jwks.json",
        ),
        *mount(inv.custody / "db" / "supervisor.password", "/run/secrets/db"),
        *mount(inv.latch, "/demo/latch", read_only=False),
        *mount(inv.state, "/demo/state", read_only=False),
        pinned["maven"],
        "bash",
        "-c",
        # The password reaches the JVM's environment from the mounted file, never an argument.
        'FG_SUPERVISOR_CHILD_DB_PASSWORD="$(cat /run/secrets/db)" exec java @/demo/supervisor.args'
        " dev.fuzegate.e2e.SupervisorProcess /demo/supervisor.properties",
        capture=True,
    )

    def supervisor_ready() -> bool:
        if not running(supervisor_name):
            raise DemoFailed("the supervisor exited during start-up (see its archived log)")
        logs = docker("logs", supervisor_name, capture=True, check=False).stdout
        return "READY " in logs

    wait_for(supervisor_ready, "the supervisor", 300)

    # 6. The single-target broker forwarder: the agent's only peer.
    forwarder = inv.name("broker")
    inv.record("containers", forwarder)
    docker(
        "run",
        "-d",
        "--name",
        forwarder,
        *label,
        "--network",
        inv.name("agent"),
        "--network-alias",
        "broker",
        *mount(FORWARDER, "/demo/forwarder.py"),
        pinned["python"],
        "python",
        "/demo/forwarder.py",
        str(FORWARDER_PORT),
        "demo-host",
        str(facts["broker_port"]),
        capture=True,
    )
    docker("network", "connect", inv.name("core"), forwarder, capture=True)

    # 7. The console: built, then previewed with the production security headers. Inside the
    #    container it listens on all of its interfaces (needed for the port publish); on the host it
    #    is published only on 127.0.0.1.
    build_console(inv, pinned)
    console = inv.name("console")
    inv.record("containers", console)
    docker(
        "run",
        "-d",
        "--init",
        "--name",
        console,
        *label,
        "--network",
        inv.name("edge"),
        "-p",
        f"{LOOPBACK}:{CONSOLE_PORT}:{CONSOLE_PORT}",
        "-e",
        f"FUZEGATE_CONTROL_URL=http://demo-host:{facts['control_port']}",
        "-e",
        f"FUZEGATE_SUPERVISOR_URL=http://supervisor:{SUPERVISOR_PORT}",
        *mount(CONSOLE_DIR, "/console"),
        "-v",
        f"{CONSOLE_MODULES_VOLUME}:/console/node_modules:ro",
        "-w",
        "/console",
        pinned["node"],
        "npx",
        "vite",
        "preview",
        "--host",
        "0.0.0.0",  # noqa: S104 - listener inside the container; the host publish is loopback
        "--port",
        str(CONSOLE_PORT),
        "--strictPort",
        "--configLoader",
        "runner",
        capture=True,
    )
    docker("network", "connect", inv.name("core"), console, capture=True)
    wait_for(lambda: http_status(f"http://{LOOPBACK}:{CONSOLE_PORT}/") == 200, "the console", 180)

    up = {
        "invocation": inv.id,
        "started_at": datetime.now(UTC).isoformat(),
        "console_url": f"http://{LOOPBACK}:{CONSOLE_PORT}/",
        "resources": inv.resources(),
        "tokens_directory": str(inv.custody / "tokens"),
        "qualification": facts["qualification"],
    }
    (inv.state / "up.json").write_text(json.dumps(up, indent=1), encoding="utf-8")
    print(f"demo: READY {inv.id}")
    print(f"  console:  http://{LOOPBACK}:{CONSOLE_PORT}/ (published on loopback only)")
    print(f"  task:     {facts['task_id']} (tenant {facts['tenant']}, run {facts['run']})")
    print("  approver: python scripts/dev.py demo-token human   (writes a token file)")
    print(
        "  operator: python scripts/dev.py demo-token operator (writes a request-bound token file)"
    )
    print("  agent:    python scripts/dev.py demo-agent -- tasks")
    print("  status:   python scripts/dev.py demo-status     stop: python scripts/dev.py demo-down")


def build_console(inv: Invocation, pinned: dict[str, str]) -> None:
    """The console's production build (typescript/console/dist), offline, no network."""
    docker(
        "run",
        "--rm",
        "--init",
        "--network",
        "none",
        "--label",
        f"{LABEL}={inv.id}",
        *mount(CONSOLE_DIR, "/console", read_only=False),
        "-v",
        f"{CONSOLE_MODULES_VOLUME}:/console/node_modules:ro",
        "-w",
        "/console",
        "-e",
        "CI=1",
        pinned["node"],
        "npx",
        "vite",
        "build",
        "--configLoader",
        "runner",
        capture=True,
    )


# ------------------------------------------------------------------------------------- status


def cmd_status(args: argparse.Namespace) -> None:
    inv = latest(args.id)
    print(json.dumps(status(inv), indent=1))


def status(inv: Invocation) -> dict[str, Any]:
    containers = {}
    for name in inv.resources().get("containers", []):
        out = docker("inspect", "--format", "{{.State.Status}}", name, capture=True, check=False)
        containers[name.removeprefix(inv.prefix + "-")] = out.stdout.strip() or "absent"
    observed: dict[str, Any] = {}
    file = inv.state / "status.json"
    if file.exists():
        observed = json.loads(file.read_text(encoding="utf-8"))
        age = datetime.now(UTC) - datetime.fromisoformat(observed["observed_at"])
        observed["age_seconds"] = round(age.total_seconds(), 1)
    console = f"http://{LOOPBACK}:{CONSOLE_PORT}"
    return {
        "invocation": inv.id,
        "containers": containers,
        "console": {
            "root_http": http_status(console + "/"),
            # Through the console's proxy to the control gateway: 401 without a session.
            "session_http_without_cookie": http_status(console + "/console/v1/session"),
        },
        "observed": observed,
        "labels": {
            "mfa": "SIMULATED (development IdP)",
            "containment_actuator": "SIMULATED (SyntheticActuator; no network isolation proven)",
            "custody": "LOCAL FILES (not managed custody)",
            "effects": "TEST-ONLY host (harness permit); public sensitive dispatch disabled",
        },
    }


# ------------------------------------------------------------------------------------- tokens


def cmd_token(args: argparse.Namespace) -> None:
    inv = latest(args.id)
    pinned = images()
    facts = inv.host_facts()
    tokens = inv.custody / "tokens"
    if args.kind == "human":
        # One file per sign-in: a human token starts one console session.
        out = tokens / f"human-{args.subject}-{datetime.now(UTC).strftime('%H%M%S%f')}.token"
        java_tool(
            inv,
            pinned,
            [
                *mount(E2E_TEST_CLASSES, "/demo/test-classes"),
                "-v",
                f"{M2_VOLUME}:/root/.m2:ro",
                *mount(inv.state / "tool.args", "/demo/tool.args"),
                *mount(inv.custody / "keys" / "dev-idp.private.jwk", "/demo/idp.jwk"),
                *mount(tokens, "/demo/tokens", read_only=False),
            ],
            "java",
            "@/demo/tool.args",
            "dev.fuzegate.e2e.LocalDemoTokens",
            "human",
            "/demo/idp.jwk",
            facts["idp_issuer"],
            args.subject,
            f"/demo/tokens/{out.name}",
        )
        print(
            f"demo: human token for {args.subject} written to {out} (5 minutes; paste it once"
            " into the console sign-in; never share or print it)"
        )
        return
    tenant = facts["tenant"]
    run = args.run or ""
    if run and not IDENTIFIER.fullmatch(run):
        raise DemoFailed("run must be an identifier")
    if not REASON.fullmatch(args.reason):
        raise DemoFailed("reason must be UPPER_SNAKE_CASE")
    scope = f"RUN:{run}" if run else f"TENANT:{tenant}"
    fields: dict[str, str] = {
        "tenant_id": tenant,
        "reason_code": args.reason,
        "confirm_scope": scope,
    }
    if run:
        fields["run_id"] = run
    # The console's canonical body: sorted keys, no whitespace (console src/api/admin.ts).
    body = "{" + ",".join(f"{json.dumps(k)}:{json.dumps(fields[k])}" for k in sorted(fields)) + "}"
    stamp = datetime.now(UTC).strftime("%H%M%S")
    name = f"operator-kill-{stamp}"
    (tokens / f"{name}.body.json").write_text(body, encoding="utf-8")
    (tokens / f"{name}.spec").write_text(
        f"{name}.token {facts['operator_subject']} POST {KILLS} {name}.body.json\n",
        encoding="utf-8",
    )
    java_tool(
        inv,
        pinned,
        [
            *mount(DEVTOOLS_JAR, "/tools/devtools.jar"),
            *mount(inv.custody / "keys" / "operator-issuer.private.jwk", "/demo/op.jwk"),
            *mount(tokens, "/demo/tokens", read_only=False),
        ],
        "java",
        "-jar",
        "/tools/devtools.jar",
        "mint-operator",
        "/demo/op.jwk",
        facts["operator_issuer"],
        f"/demo/tokens/{name}.spec",
        "/demo/tokens",
    )
    print(
        f"demo: operator token written to {tokens / (name + '.token')} (2 minutes, single use,"
        f" bound to POST {KILLS} with exactly this body):"
    )
    print(f"  {body}")
    print(
        f"  In the console's Containment view: tenant {tenant}, run '{run}', reason"
        f" {args.reason}, rotate credentials OFF, type the scope {scope}, then paste the token."
    )


# ------------------------------------------------------------------------------------- agent


def placeholders(facts: dict[str, Any]) -> dict[str, str]:
    """Non-secret fixture facts a walkthrough command may name: {task}, {ticket}, {a0}..{a3}
    (customer A; {a0}..{a2} are in the task, {a3} is not) and {b0} (customer B)."""
    values = {"task": str(facts["task_id"]), "ticket": str(facts["ticket"])}
    for i, order in enumerate(facts["orders_customer_a"]):
        values[f"a{i}"] = str(order)
    for i, order in enumerate(facts["orders_customer_b"]):
        values[f"b{i}"] = str(order)
    return values


def substitute(step: str, facts: dict[str, Any]) -> str:
    values = placeholders(facts)

    def one(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in values:
            raise DemoFailed(f"unknown placeholder {{{name}}}")
        return values[name]

    return re.sub(r"\{([a-z0-9]+)\}", one, step)


def agent_argv(inv: Invocation, pinned: dict[str, str], steps: list[str]) -> list[str]:
    """The agent's container: the agent network only (its sole peer is the broker forwarder), the
    SDK and demo sources read-only, its token read-only, its own label state; nothing else (no
    custody, no Docker socket, no repository, no environment beyond the broker URL)."""
    return [
        "run",
        "--rm",
        "--label",
        f"{LABEL}={inv.id}",
        "--network",
        inv.name("agent"),
        *mount(ROOT / "python" / "fuzegate-sdk" / "src", "/work/py/sdk"),
        *mount(ROOT / "python" / "fuzegate-demo" / "src", "/work/py/demo"),
        *mount(inv.agent / "token", "/run/fuzegate/token"),
        *mount(inv.agent / "state", "/work/state", read_only=False),
        pinned["python"],
        "env",
        "-i",
        "PATH=/usr/local/bin:/usr/bin:/bin",
        f"FUZEGATE_BROKER_URL=http://broker:{FORWARDER_PORT}",
        "FUZEGATE_TOKEN_FILE=/run/fuzegate/token",
        "FUZEGATE_ALLOW_HTTP=1",
        "PYTHONPATH=/work/py/sdk:/work/py/demo",
        "PYTHONDONTWRITEBYTECODE=1",
        "python",
        "-m",
        "fuzegate_demo",
        *steps,
        "--state",
        "/work/state/agent.json",
    ]


def cmd_agent(args: argparse.Namespace) -> None:
    inv = latest(args.id)
    pinned = images()
    facts = inv.host_facts()
    steps = list(args.steps)
    if steps[:1] == ["--"]:
        steps = steps[1:]
    if not steps:
        raise DemoFailed("give the agent step, e.g. demo-agent -- tasks")
    steps = [substitute(step, facts) for step in steps]
    token = inv.agent / "token"
    if token.exists():
        token.unlink()
    # A fresh workload token (devtools; at most 15 minutes) for the seeded workload and run.
    java_tool(
        inv,
        pinned,
        [
            *mount(DEVTOOLS_JAR, "/tools/devtools.jar"),
            *mount(inv.custody / "keys" / "workload-issuer.private.jwk", "/demo/wl.jwk"),
            *mount(inv.agent, "/demo/agent", read_only=False),
        ],
        "java",
        "-jar",
        "/tools/devtools.jar",
        "mint",
        "/demo/wl.jwk",
        facts["workload_issuer"],
        facts["workload"],
        facts["tenant"],
        facts["run"],
        "/demo/agent/token",
        "valid",
    )
    result = docker(*agent_argv(inv, pinned, steps), capture=True, check=False)
    token.unlink(missing_ok=True)
    with (inv.state / "agent-transcript.jsonl").open("a", encoding="utf-8") as transcript:
        transcript.write(
            json.dumps(
                {
                    "at": datetime.now(UTC).isoformat(),
                    "steps": steps,
                    "exit": result.returncode,
                    "stdout": redact(result.stdout),
                }
            )
            + "\n"
        )
    sys.stdout.write(result.stdout)
    if result.returncode != 0:
        sys.stderr.write(redact(result.stderr))
        raise DemoFailed(f"agent step exited {result.returncode}")


# ------------------------------------------------------------------------------------- down


def redact(text: str, literals: tuple[str, ...] = ()) -> str:
    for pattern in SECRET_PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    for literal in literals:
        if literal:
            text = text.replace(literal, "[REDACTED]")
    return text


def known_secrets(inv: Invocation) -> tuple[str, ...]:
    values = []
    for file in (inv.custody / "db").glob("*.password") if (inv.custody / "db").exists() else []:
        values.append(file.read_text(encoding="ascii").strip())
    return tuple(values)


def archive(inv: Invocation, reason: str) -> Path:
    """Copies redacted logs and state into a NEW evidence directory with a SHA-256 manifest."""
    destination = RUNTIME_EVIDENCE / inv.id
    destination.mkdir(parents=True, exist_ok=False)  # create-new: never overwrite evidence
    literals = known_secrets(inv)
    files: dict[str, str] = {}

    def keep(relative: str, text: str) -> None:
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(redact(text, literals))
        files[relative] = hashlib.sha256(target.read_bytes()).hexdigest()

    for name in inv.resources().get("containers", []):
        logs = docker("logs", name, capture=True, check=False)
        keep(f"logs/{name.removeprefix(inv.prefix + '-')}.log", logs.stdout + logs.stderr)
    for file in sorted(inv.state.glob("*")) if inv.state.exists() else []:
        if file.is_file() and file.suffix in {".json", ".jsonl", ".log", ".properties"}:
            keep(f"state/{file.name}", file.read_text(encoding="utf-8"))
    agent_state = inv.agent / "state" / "agent.json"
    if agent_state.exists():
        keep("state/agent-labels.json", agent_state.read_text(encoding="utf-8"))
    manifest = {
        "invocation": inv.id,
        "archived_at": datetime.now(UTC).isoformat(),
        "reason": reason,
        "redaction": "JWT, PEM and JWK private-member patterns plus the"
        " invocation's database passwords",
        "status": "COMPLETE",
        "files": files,
    }
    with (destination / "manifest.json").open("x", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=1)
    return destination


def teardown(inv: Invocation, reason: str) -> dict[str, Any]:
    archived = archive(inv, reason)
    removed: dict[str, list[str]] = {"containers": [], "networks": []}
    skipped: list[str] = []
    resources = inv.resources()
    for name in resources.get("containers", []):
        owner = label_of("container", name)
        if owner == inv.id:
            docker("rm", "-f", name, capture=True)
            removed["containers"].append(name)
        elif owner is not None:
            skipped.append(f"{name} (labelled {owner})")
    for name in resources.get("networks", []):
        owner = label_of("network", name)
        if owner == inv.id:
            docker("network", "rm", name, capture=True)
            removed["networks"].append(name)
        elif owner is not None:
            skipped.append(f"{name} (labelled {owner})")
    leftovers = [n for n in labelled("container", inv.id) + labelled("network", inv.id)]
    # Secrets of this invocation only; state and the archived evidence stay.
    (inv.agent / "token").unlink(missing_ok=True)
    remove_custody(inv.custody)
    remaining = (
        [p.name for p in inv.custody.rglob("*") if p.is_file()] if inv.custody.exists() else []
    )
    record = {
        "invocation": inv.id,
        "down_at": datetime.now(UTC).isoformat(),
        "reason": reason,
        "archived_to": archived.relative_to(ROOT).as_posix(),
        "removed": removed,
        "skipped": skipped,
        "labelled_leftovers": leftovers,
        "custody_files_remaining": remaining,
        "custody_directory_removed": not inv.custody.exists(),
    }
    with (inv.dir / "down.json").open("x", encoding="utf-8") as handle:
        json.dump(record, handle, indent=1)
    return record


def remove_custody(custody: Path) -> None:
    """Deletes one invocation's custody tree; clears the Windows read-only attribute if needed."""

    def writable_then_retry(function: Any, path: str, _: BaseException) -> None:
        os.chmod(path, stat.S_IWRITE)
        function(path)

    if custody.exists():
        shutil.rmtree(custody, onexc=writable_then_retry)


def cmd_down(args: argparse.Namespace) -> None:
    inv = latest(args.id)
    if (inv.dir / "down.json").exists():
        raise DemoFailed("this invocation is already down")
    record = teardown(inv, "demo-down")
    print(json.dumps(record, indent=1))


# ------------------------------------------------------------------------------------- identify

# Read-only identification of the build one invocation runs. Everything printed is observed from
# the invocation; expected values are compared only when the caller passes them.
IDENTIFY_RESOURCES = (
    "db/migration/V26__refund_target_claims.sql",
    "dev/fuzegate/broker/budget/JdbcBudgetLedger.class",
    "dev/fuzegate/broker/budget/JdbcBudgetLedger$ClaimLockWait.class",
    "dev/fuzegate/broker/budget/JdbcBudgetLedger$TargetKeys.class",
    "dev/fuzegate/platform/schema/RequiredSchema.class",
    "dev/fuzegate/domain/budget/BudgetRejection.class",
    "dev/fuzegate/broker/action/RefundTransaction.class",
)
V26_RESOURCE = IDENTIFY_RESOURCES[0]
IDENTIFY_HASHER = ROOT / "scripts" / "demo_identify_hash.java"
FLYWAY_QUERY = (
    "SELECT installed_rank, coalesce(version, ''), success"
    " FROM fuzegate.flyway_schema_history ORDER BY installed_rank"
)
CLASSPATH_ENTRY = re.compile(r"[A-Za-z0-9_./$@+=,-]+")
SHA256 = re.compile(r"[0-9a-f]{64}")
DATABASE_NAME = re.compile(r"fuzegate_[a-z0-9_]{1,40}")
PROVENANCE = (
    "file hashes of resources at the classpath entries the demo host was started with, taken by a"
    " read-only process in the host container, and rows read from the invocation's own database"
    " with a read-only session; NOT an in-JVM class-loader probe"
)


def identify_flyway(inv: Invocation) -> dict[str, Any]:
    """Applied Flyway versions from the invocation's own database (read-only, fixed query)."""
    pg = inv.name("postgres")
    if not running(pg):
        return {
            "available": False,
            "reason": "the invocation's PostgreSQL container is not running",
        }
    # The database the demo host actually uses (its published fact), not the server's default one.
    try:
        database = str(inv.host_facts().get("database", ""))
    except (DemoFailed, OSError, ValueError):
        database = ""
    if not DATABASE_NAME.fullmatch(database):
        return {"available": False, "reason": "the host's published database name is unavailable"}
    result = docker(
        "exec",
        "-e",
        "PGOPTIONS=-c default_transaction_read_only=on",
        pg,
        "psql",
        "-X",
        "-A",
        "-t",
        "-F",
        "|",
        "-v",
        "ON_ERROR_STOP=1",
        "-U",
        "fuzegate_admin",
        "-d",
        database,
        "-c",
        FLYWAY_QUERY,
        capture=True,
        check=False,
    )
    if result.returncode != 0:
        return {
            "available": False,
            "reason": f"the read-only query failed (psql exit {result.returncode})",
        }
    versions: list[str] = []
    outcomes: list[bool] = []
    failed: list[str] = []
    for line in result.stdout.splitlines():
        parts = line.split("|")
        if len(parts) != 3 or not parts[0].isdigit() or parts[2] not in {"t", "f"}:
            return {"available": False, "reason": "unexpected row shape from the history table"}
        outcomes.append(parts[2] == "t")
        if parts[1]:
            versions.append(parts[1])
            if parts[2] == "f":
                failed.append(parts[1])
    numeric = [int(v) for v in versions if v.isdigit()]
    return {
        "available": True,
        "database": database,
        "table": "fuzegate.flyway_schema_history (read-only select)",
        "applied_count": len(versions),
        "unversioned_rows": len(outcomes) - len(versions),
        "versions": versions,
        "highest_numeric_version": max(numeric) if numeric else None,
        "all_successful": bool(outcomes) and all(outcomes),
        "failed_versions": failed,
    }


def identify_classpath(inv: Invocation) -> dict[str, Any]:
    """File hashes of the identification resources on the classpath the host was started with."""
    host = inv.name("host")
    args_file = inv.state / "host.args"
    try:
        lines = args_file.read_text(encoding="utf-8").splitlines()
    except OSError:
        return {"available": False, "reason": "the host's recorded argument file is unreadable"}
    recorded = [line[4:] for line in lines if line.startswith("-cp ")]
    if len(recorded) != 1:
        return {"available": False, "reason": "no single recorded classpath in the host arguments"}
    entries = [e for e in recorded[0].strip().split(":") if e]
    bad = [e for e in entries if not CLASSPATH_ENTRY.fullmatch(e)]
    if not entries or bad:
        return {"available": False, "reason": "the recorded classpath has an unexpected entry"}
    if not running(host):
        return {"available": False, "reason": "the demo host container is not running"}
    try:
        source = IDENTIFY_HASHER.read_text(encoding="utf-8")
    except OSError:
        return {"available": False, "reason": "the hashing helper source is unreadable"}
    result = subprocess.run(  # noqa: S603 - fixed docker argv; entries validated above
        [  # noqa: S607 - docker from PATH
            "docker",
            "exec",
            "-i",
            host,
            "java",
            "-Xmx96m",
            "-XX:TieredStopAtLevel=1",
            "--source",
            "25",
            "/dev/stdin",
            ",".join(IDENTIFY_RESOURCES),
            *entries,
        ],
        input=source,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        return {
            "available": False,
            "reason": f"the read-only hashing process failed (exit {result.returncode})",
        }
    hits: dict[str, list[dict[str, str]]] = {r: [] for r in IDENTIFY_RESOURCES}
    absent: list[str] = []
    unreadable: list[dict[str, str]] = []
    examined = None
    for line in result.stdout.splitlines():
        parts = line.split("\t")
        if (
            parts[0] == "HIT"
            and len(parts) == 4
            and parts[2] in hits
            and SHA256.fullmatch(parts[3])
        ):
            hits[parts[2]].append({"entry": parts[1], "sha256": parts[3]})
        elif parts[0] == "ABSENT_ENTRY" and len(parts) == 2:
            absent.append(parts[1])
        elif parts[0] == "UNREADABLE" and len(parts) == 3:
            unreadable.append({"entry": parts[1], "reason": parts[2]})
        elif parts[0] == "EXAMINED" and len(parts) == 2 and parts[1].isdigit():
            examined = int(parts[1])
    if examined != len(entries):
        return {"available": False, "reason": "the hashing process did not examine every entry"}
    resources = {}
    for resource, found in hits.items():
        digests = {h["sha256"] for h in found}
        if not found:
            status = "MISSING"
        elif len(digests) > 1:
            status = "CONFLICT"
        elif len(found) > 1:
            status = "DUPLICATE_IDENTICAL"
        else:
            status = "SINGLE"
        resources[resource] = {"status": status, "occurrences": found}
    return {
        "available": True,
        "entries_examined": examined,
        "entries_absent": absent,
        "entries_unreadable": unreadable,
        "resources": resources,
    }


def identify_findings(report: dict[str, Any]) -> list[str]:
    findings = []
    flyway, cp = report["flyway"], report["classpath"]
    if not flyway["available"]:
        findings.append("UNAVAILABLE: flyway history (" + flyway["reason"] + ")")
    elif not flyway["all_successful"]:
        findings.append("FLYWAY: a recorded migration is not successful or none is recorded")
    if not cp["available"]:
        findings.append("UNAVAILABLE: classpath hashes (" + cp["reason"] + ")")
    else:
        for resource, found in cp["resources"].items():
            if found["status"] in {"MISSING", "CONFLICT"}:
                findings.append(f"{found['status']}: {resource}")
        if cp["entries_unreadable"]:
            findings.append(f"UNREADABLE: {len(cp['entries_unreadable'])} classpath entries")
    return findings


def identify_comparison(
    report: dict[str, Any], schema: int | None, v26: str | None, artifacts: Path | None
) -> dict[str, Any]:
    """Expected values the CALLER supplied, kept apart from the observations. Unavailable or
    absent evidence is UNAVAILABLE, never MATCH."""
    flyway, cp = report["flyway"], report["classpath"]
    checks: dict[str, str] = {}

    def observed(resource: str) -> set[str] | None:
        if not cp["available"] or not cp["resources"][resource]["occurrences"]:
            return None
        return {h["sha256"] for h in cp["resources"][resource]["occurrences"]}

    def compare(seen: set[str] | None, expected: str) -> str:
        if seen is None:
            return "UNAVAILABLE"
        return "MATCH" if seen == {expected} else "MISMATCH"

    if schema is not None:
        if not flyway["available"]:
            checks["schema_version"] = "UNAVAILABLE"
        else:
            ok = flyway["highest_numeric_version"] == schema and flyway["applied_count"] == schema
            checks["schema_version"] = "MATCH" if ok else "MISMATCH"
    if v26 is not None:
        checks["v26_sha256"] = compare(observed(V26_RESOURCE), v26.lower())
    if artifacts is not None:
        try:
            text = artifacts.read_text(encoding="utf-8")
        except OSError:
            checks["baseline_artifacts"] = "UNAVAILABLE (baseline file unreadable)"
        else:
            pattern = r"^(dev/fuzegate/\S+\.class) built=([0-9a-f]{64})"
            expected = dict(re.findall(pattern, text, re.MULTILINE))
            for resource in IDENTIFY_RESOURCES[1:]:
                if resource in expected:
                    checks[resource] = compare(observed(resource), expected[resource])
                else:
                    checks[resource] = "UNAVAILABLE (not in the baseline file)"
    return {"performed": bool(checks), "checks": checks}


def validated_invocation(explicit: str | None) -> Invocation:
    """One existing invocation: the only live one, or an explicit id whose directory exists."""
    inv = latest(explicit)
    if not inv.dir.is_dir() or not inv.resources_file.is_file():
        raise DemoFailed(f"unknown invocation {inv.id}: no recorded demo directory")
    return inv


def cmd_identify(args: argparse.Namespace) -> None:
    """Read-only: starts, migrates, rebuilds, mints and changes nothing; prints no secret."""
    inv = validated_invocation(args.id)
    live = inv.id in live_invocations()
    up_file = inv.state / "up.json"
    started = None
    if up_file.is_file():
        with contextlib.suppress(OSError, ValueError):
            started = json.loads(up_file.read_text(encoding="utf-8")).get("started_at")
    if live:
        flyway, cp = identify_flyway(inv), identify_classpath(inv)
    else:
        reason = "the invocation is not live (no labelled resources)"
        flyway = {"available": False, "reason": reason}
        cp = {"available": False, "reason": reason}
    report: dict[str, Any] = {
        "invocation": inv.id,
        "observed_at": datetime.now(UTC).isoformat(),
        "started_at": started,
        "live": live,
        "provenance": PROVENANCE,
        "flyway": flyway,
        "classpath": cp,
    }
    report["findings"] = identify_findings(report)
    report["comparison"] = identify_comparison(
        report, args.expect_schema, args.expect_v26, args.expect_artifacts
    )
    print(json.dumps(report, indent=1))
    mismatched = [k for k, v in report["comparison"]["checks"].items() if not v.startswith("MATCH")]
    if report["findings"] or mismatched:
        raise DemoFailed(
            f"FG-DEMO-IDENTIFY-INCOMPLETE: {len(report['findings'])} finding(s),"
            f" {len(mismatched)} comparison(s) not MATCH (the report above shows each;"
            " unavailable evidence is never a match)"
        )


# ------------------------------------------------------------------------------------- main


FAULT_MODES = ("drop-request", "drop-response")
OUTAGE_MIN, OUTAGE_MAX, OUTAGE_DEFAULT = 1, 90, 60
ARM_LIFETIME_SECONDS = 120


def publish_arm(
    faults: Path, invocation: str, mode: str, outage: int | None, now: datetime
) -> dict[str, object]:
    """Publishes ONE TEST-ONLY provider fault arm for the host (slice-2 design §9).

    Concurrent launchers are serialized by an exclusively created lock file; an existing lock
    refuses. The complete arm is published by hard-linking a fresh temporary file to arm.json,
    which fails if an arm is already pending, so an arm is never overwritten or replaced. The
    host validates everything again on its own; this function only refuses early.
    """
    if not ID_PATTERN.fullmatch(invocation):
        raise DemoFailed("not a demo invocation id")
    if mode not in FAULT_MODES:
        raise DemoFailed(f"mode must be one of {', '.join(FAULT_MODES)}")
    if mode == "drop-request" and outage is not None:
        raise DemoFailed("--lookup-outage-seconds applies to drop-response only")
    if mode == "drop-response":
        outage = OUTAGE_DEFAULT if outage is None else outage
        if not OUTAGE_MIN <= outage <= OUTAGE_MAX:
            raise DemoFailed(f"--lookup-outage-seconds must be {OUTAGE_MIN}..{OUTAGE_MAX}")
    if not faults.is_dir():
        raise DemoFailed("this invocation has no faults directory (start a fresh demo-up)")
    lock = faults / ".publish.lock"
    try:
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except (FileExistsError, PermissionError) as error:  # Windows: a lock being deleted
        raise DemoFailed("another demo-fault is publishing (or left a lock); not armed") from error
    nonce = secrets.token_hex(16)
    temporary = faults / f".arm-{nonce}.tmp"
    try:
        arm = faults / "arm.json"
        if arm.exists():
            raise DemoFailed("an arm is already pending; not replaced")
        armed_at = now.astimezone(UTC).replace(microsecond=(now.microsecond // 1000) * 1000)
        body: dict[str, object] = {
            "invocation": invocation,
            "nonce": nonce,
            "mode": mode,
            "armed_at": armed_at.isoformat().replace("+00:00", "Z"),
            "expires_at": (armed_at + timedelta(seconds=ARM_LIFETIME_SECONDS))
            .isoformat()
            .replace("+00:00", "Z"),
        }
        if mode == "drop-response":
            body["lookup_outage_seconds"] = outage
        with os.fdopen(
            os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w", encoding="utf-8"
        ) as handle:
            json.dump(body, handle)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.link(temporary, arm)  # no-overwrite publication
        except FileExistsError as error:
            raise DemoFailed("an arm is already pending; not replaced") from error
        return body
    finally:
        if temporary.exists():
            temporary.unlink()
        os.close(fd)
        lock.unlink()


def cmd_fault(args: argparse.Namespace) -> None:
    """Arms ONE TEST-ONLY provider fault for the next refund write of a LIVE demo invocation."""
    inv = latest(args.id)
    if inv.id not in live_invocations():
        raise DemoFailed(f"invocation {inv.id} is not live")
    body = publish_arm(
        inv.faults,
        inv.id,
        args.mode,
        args.lookup_outage_seconds,
        datetime.now(UTC),
    )
    print(
        f"demo: fault {body['mode']} published for {inv.id}: nonce {body['nonce']},"
        f" expires {body['expires_at']}"
        + (
            f", lookup outage {body['lookup_outage_seconds']} s after the write"
            if "lookup_outage_seconds" in body
            else ""
        )
        + " (the host validates and records accepted/refused/taken/expired)"
    )


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="dev.py demo-*")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("up")
    p.add_argument("--bind", default=LOOPBACK, help=argparse.SUPPRESS)
    p.add_argument("--port", type=int, default=CONSOLE_PORT, help=argparse.SUPPRESS)
    p.set_defaults(func=cmd_up)
    for name, func in (("status", cmd_status), ("down", cmd_down)):
        p = sub.add_parser(name)
        p.add_argument("--id")
        p.set_defaults(func=func)
    p = sub.add_parser("identify")
    p.add_argument("--id")
    p.add_argument("--expect-schema", type=int, default=None)
    p.add_argument("--expect-v26", default=None)
    p.add_argument("--expect-artifacts", type=Path, default=None)
    p.set_defaults(func=cmd_identify)
    p = sub.add_parser("token")
    p.add_argument("kind", choices=("human", "operator"))
    p.add_argument("--subject", default="idp-alice")
    p.add_argument("--run", default="")
    p.add_argument("--reason", default="SUSPECTED_COMPROMISE")
    p.add_argument("--id")
    p.set_defaults(func=cmd_token)
    p = sub.add_parser("agent")
    p.add_argument("--id")
    p.add_argument("steps", nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_agent)
    p = sub.add_parser("fault")
    p.add_argument("--id")
    p.add_argument("mode", choices=FAULT_MODES)
    p.add_argument("--lookup-outage-seconds", type=int, default=None)
    p.set_defaults(func=cmd_fault)
    args = parser.parse_args(argv)
    try:
        args.func(args)
    except DemoFailed as failure:
        print(f"FAILED: {failure}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
