#!/usr/bin/env python3
"""FuzeGate portable developer commands (Windows, macOS, Linux).

Requires Python >= 3.12 and Docker. Java commands use a host JDK 25 via the Maven Wrapper when one
is installed, otherwise the pinned Maven/Temurin 25 container image (nothing is installed on the
host). Run `python scripts/dev.py --help` for the command list; see docs/development.md.
"""

from __future__ import annotations

import argparse
import contextlib
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Iterable, Sequence
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PYTHON_DIR = ROOT / "python"
VENV_DIR = ROOT / ".venv"
ENV_FILE = ROOT / ".env"
ENV_EXAMPLE = ROOT / ".env.example"
COMPOSE_FILE = ROOT / "deploy" / "compose" / "compose.yaml"
COMPOSE_PROJECT = "fuzegate"
M2_VOLUME = "fuzegate-m2"
# maven:3.9.16-eclipse-temurin-25 pinned by digest (ADR-0001, verified 2026-09-23).
MAVEN_IMAGE = (
    "maven:3.9.16-eclipse-temurin-25"
    "@sha256:dd8e01b3be719853578c07b57ff8d9bbbbfe746f802226f05b19689420815221"
)
SERVICES = {"broker": 8080, "executor": 8081, "supervisor": 8082}
# Playwright 1.63.0 on Ubuntu noble with Node 24.20.0, pinned by digest (ADR-0019, 2026-09-28).
CONSOLE_IMAGE = (
    "mcr.microsoft.com/playwright:v1.63.0-noble"
    "@sha256:eff16c30e6f3f4af0a03fa4b706120d5e9b0891c344a27d64559aff5900a4a27"
)
CONSOLE_DIR = ROOT / "typescript" / "console"
CONSOLE_MODULES_VOLUME = "fuzegate-console-node-modules"
SECRET_KEYS = (
    "FUZEGATE_DB_ADMIN_PASSWORD",
    "FUZEGATE_DB_MIGRATOR_PASSWORD",
    "FUZEGATE_DB_BROKER_PASSWORD",
    "FUZEGATE_DB_EXECUTOR_PASSWORD",
    "FUZEGATE_DB_SUPERVISOR_PASSWORD",
)
# Must stay in sync with ConfigurationRules (Java): generated values must never look like one.
PLACEHOLDER_MARKERS = ("change", "placeholder", "generate", "example", "password", "secret")


class CommandFailed(Exception):
    """A subprocess returned a non-zero exit code."""


def run(cmd: Sequence[str], cwd: Path = ROOT, env: dict[str, str] | None = None) -> None:
    print("+ " + " ".join(cmd), flush=True)
    result = subprocess.run(list(cmd), cwd=cwd, env=env, check=False)  # noqa: S603 - argv built here, no shell
    if result.returncode != 0:
        raise CommandFailed(f"exit {result.returncode}: {' '.join(cmd)}")


def compose(*args: str, env_file: Path = ENV_FILE) -> list[str]:
    return [
        "docker",
        "compose",
        "-p",
        COMPOSE_PROJECT,
        "-f",
        str(COMPOSE_FILE),
        "--env-file",
        str(env_file),
        *args,
    ]


# --------------------------------------------------------------------------- secrets


def generate_secret() -> str:
    while True:
        value = secrets.token_urlsafe(32)
        lower = value.lower()
        if not value.startswith("_") and not any(m in lower for m in PLACEHOLDER_MARKERS):
            return value


def cmd_secrets(args: argparse.Namespace) -> None:
    if ENV_FILE.exists() and not args.force:
        print(f"{ENV_FILE.name} already exists; not overwriting (use --force, then `down` first).")
        return
    lines = []
    for raw in ENV_EXAMPLE.read_text(encoding="utf-8").splitlines():
        key = raw.split("=", 1)[0].strip()
        lines.append(f"{key}={generate_secret()}" if key in SECRET_KEYS else raw)
    ENV_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with contextlib.suppress(OSError):  # chmod is best-effort on Windows
        ENV_FILE.chmod(0o600)
    print(f"Wrote {ENV_FILE} with freshly generated local secrets (git-ignored; never commit).")


# --------------------------------------------------------------------------- Java / Maven


def host_jdk25() -> bool:
    java = shutil.which("java")
    if not java:
        return False
    probe = subprocess.run([java, "-version"], capture_output=True, text=True, check=False)  # noqa: S603 - fixed argv
    match = re.search(r'version "(\d+)', probe.stderr + probe.stdout)
    return bool(match and int(match.group(1)) == 25)


def maven(goals: Iterable[str], mode: str = "auto") -> None:
    goals = list(goals)
    use_docker = mode == "docker" or (mode == "auto" and not host_jdk25())
    if not use_docker:
        wrapper = ROOT / ("mvnw.cmd" if os.name == "nt" else "mvnw")
        run([str(wrapper), "-B", "-ntp", *goals])
        return
    print("No host JDK 25 found (or --docker given): running Maven in the pinned container.")
    run(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{ROOT}:/workspace",
            "-w",
            "/workspace",
            "-v",
            f"{M2_VOLUME}:/root/.m2",
            # Testcontainers starts sibling containers on the host engine (real PostgreSQL).
            "-v",
            "/var/run/docker.sock:/var/run/docker.sock",
            "-e",
            "TESTCONTAINERS_HOST_OVERRIDE=host.docker.internal",
            "--add-host",
            "host.docker.internal:host-gateway",
            MAVEN_IMAGE,
            "mvn",
            "-B",
            "-ntp",
            *goals,
        ]
    )


def cmd_mvn(args: argparse.Namespace) -> None:
    maven(args.goals, args.java)


def console(*command: str) -> None:
    """Runs a command in the console directory inside the pinned Node/Playwright image.

    node_modules lives in a Docker volume, so platform-specific binaries never mix with the host.
    Install scripts of dependencies are never run.
    """
    run(
        [
            "docker",
            "run",
            "--rm",
            "--init",
            "--ipc=host",
            "-v",
            f"{CONSOLE_DIR}:/console",
            "-v",
            f"{CONSOLE_MODULES_VOLUME}:/console/node_modules",
            "-w",
            "/console",
            "-e",
            "npm_config_ignore_scripts=true",
            "-e",
            "npm_config_fund=false",
            "-e",
            "npm_config_audit=false",
            "-e",
            "CI=1",
            CONSOLE_IMAGE,
            *command,
        ]
    )


def cmd_console_install(_: argparse.Namespace) -> None:
    lock = CONSOLE_DIR / "package-lock.json"
    console("npm", "ci" if lock.exists() else "install")


def cmd_console_check(_: argparse.Namespace) -> None:
    # Lint, strict type check, component tests and a production build of the console.
    console(
        "sh",
        "-c",
        "npm run lint && npm run typecheck && npm test && npm run build",
    )


def cmd_console_e2e(args: argparse.Namespace) -> None:
    console("npx", "playwright", "test", *args.extra)


SDK_MODULES_VOLUME = "fuzegate-sdk-node-modules"


def sdk(*command: str) -> None:
    """Runs a command in typescript/sdk inside the pinned Node image (Phase 15, ADR-0021).

    The repository is mounted so the SDK tests read the Java-exported contracts; node_modules lives
    in its own Docker volume. Install scripts of dependencies are never run. No network is needed
    after installation, and the SDK tests reach only their own loopback test servers.
    """
    run(
        [
            "docker",
            "run",
            "--rm",
            "--init",
            "-v",
            f"{ROOT}:/repo",
            "-v",
            f"{SDK_MODULES_VOLUME}:/repo/typescript/sdk/node_modules",
            "-w",
            "/repo/typescript/sdk",
            "-e",
            "npm_config_ignore_scripts=true",
            "-e",
            "npm_config_fund=false",
            "-e",
            "npm_config_audit=false",
            "-e",
            "CI=1",
            CONSOLE_IMAGE,
            *command,
        ]
    )


def cmd_sdk_install(_: argparse.Namespace) -> None:
    lock = ROOT / "typescript" / "sdk" / "package-lock.json"
    sdk("npm", "ci" if lock.exists() else "install")


def cmd_sdk_check(_: argparse.Namespace) -> None:
    # TypeScript SDK: ESLint, strict tsc and Vitest (the Python SDK runs under test-unit).
    sdk("sh", "-c", "npm run lint && npm run typecheck && npm test")


VERIFIER_JAR = "java/fuzegate-verifier/target/fuzegate-verifier-0.1.0-SNAPSHOT-exec.jar"


def cmd_evidence_verify(args: argparse.Namespace) -> None:
    """Runs the customer evidence verifier (ADR-0020) with no network, in the pinned JDK image.

    Paths are relative to the repository root. Build the jar first with
    `dev.py mvn -- -pl java/fuzegate-verifier -am package -DskipTests`.
    """
    if not (ROOT / VERIFIER_JAR).exists():
        raise CommandFailed(f"{VERIFIER_JAR} is missing; build it with -pl java/fuzegate-verifier")
    run(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "-v",
            f"{ROOT}:/workspace:ro",
            "-w",
            "/workspace",
            MAVEN_IMAGE,
            "java",
            "-jar",
            VERIFIER_JAR,
            *(args.extra[1:] if args.extra[:1] == ["--"] else args.extra),
        ]
    )


# --------------------------------------------------------------------------- Python


def venv_python() -> Path:
    return VENV_DIR / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def require_venv() -> Path:
    python = venv_python()
    if not python.exists():
        raise CommandFailed("Python tooling not installed; run: python scripts/dev.py py-setup")
    return python


def cmd_py_setup(_: argparse.Namespace) -> None:
    if not venv_python().exists():
        run([sys.executable, "-m", "venv", str(VENV_DIR)])
    run(
        [
            str(venv_python()),
            "-m",
            "pip",
            "install",
            "--disable-pip-version-check",
            "-r",
            str(PYTHON_DIR / "requirements-dev.txt"),
        ]
    )


def py_lint() -> None:
    python = require_venv()
    # scripts/ lives outside python/, so point ruff at the shared config explicitly.
    for target in (".", "../scripts", "../deploy/k8s/containment/probe"):
        run(
            [str(python), "-m", "ruff", "check", "--config", "pyproject.toml", target],
            cwd=PYTHON_DIR,
        )
        run(
            [str(python), "-m", "ruff", "format", "--config", "pyproject.toml", "--check", target],
            cwd=PYTHON_DIR,
        )


def py_typecheck() -> None:
    run([str(require_venv()), "-m", "mypy"], cwd=PYTHON_DIR)


def py_test() -> None:
    run([str(require_venv()), "-m", "pytest"], cwd=PYTHON_DIR)


# --------------------------------------------------------------------------- aggregate checks


def cmd_lint(args: argparse.Namespace) -> None:
    maven(["validate", "spotless:check"], args.java)
    py_lint()


def cmd_format(args: argparse.Namespace) -> None:
    maven(["spotless:apply"], args.java)
    for target in (".", "../scripts", "../deploy/k8s/containment/probe"):
        run(
            [str(require_venv()), "-m", "ruff", "format", "--config", "pyproject.toml", target],
            cwd=PYTHON_DIR,
        )


def cmd_typecheck(args: argparse.Namespace) -> None:
    # javac -Xlint:all -Werror plus Error Prone over main and test sources.
    maven(["test-compile"], args.java)
    py_typecheck()


def cmd_test_unit(args: argparse.Namespace) -> None:
    maven(["test"], args.java)
    py_test()


def cmd_test_integration(args: argparse.Namespace) -> None:
    # Full Java lifecycle: unit tests, Testcontainers PostgreSQL integration tests, Spotless.
    maven(["verify"], args.java)


def cmd_export_contracts(args: argparse.Namespace) -> None:
    """Regenerates fixtures, JSON Schemas, OpenAPI and golden digests; review the diff after."""
    run([sys.executable, str(ROOT / "scripts" / "generate_contract_fixtures.py")])
    maven(
        [
            "-pl",
            "java/fuzegate-contracts",
            "-am",
            "test",
            "-Dfuzegate.contracts.write=true",
            "-Dtest=ExportedArtifactsTest,ActionProposalFixturesTest",
            "-Dsurefire.failIfNoSpecifiedTests=false",
        ],
        args.java,
    )


def cmd_check(args: argparse.Namespace) -> None:
    cmd_secret_scan(args)
    cmd_compose_config(args)
    maven(["verify"], args.java)
    py_lint()
    py_typecheck()
    py_test()


# --------------------------------------------------------------------------- Compose stack


def cmd_compose_config(_: argparse.Namespace) -> None:
    # Validates syntax/interpolation with placeholders; never prints resolved values.
    run(compose("config", "--quiet", env_file=ENV_EXAMPLE))


def require_env_file() -> None:
    if not ENV_FILE.exists():
        raise CommandFailed("Missing .env; run: python scripts/dev.py secrets")


def cmd_up(args: argparse.Namespace) -> None:
    require_env_file()
    run(compose("up", "-d", "--build"))
    wait_ready(args.timeout)


def cmd_migrate(_: argparse.Namespace) -> None:
    require_env_file()
    run(compose("up", "-d", "postgres"))
    run(compose("run", "--rm", "migrate"))


def probe(url: str) -> int:
    try:
        with urllib.request.urlopen(url, timeout=5) as response:  # noqa: S310 - fixed local URL
            return int(response.status)
    except urllib.error.HTTPError as error:
        return int(error.code)
    except (urllib.error.URLError, OSError):
        return 0


def service_states() -> dict[str, dict[str, int]]:
    return {
        name: {
            group: probe(f"http://127.0.0.1:{port}/actuator/health/{group}")
            for group in ("liveness", "readiness", "execution")
        }
        for name, port in SERVICES.items()
    }


def print_states(states: dict[str, dict[str, int]]) -> None:
    print(f"{'service':<12}{'liveness':>10}{'readiness':>11}{'execution':>11}")
    for name, codes in states.items():
        print(f"{name:<12}{codes['liveness']:>10}{codes['readiness']:>11}{codes['execution']:>11}")
    print(
        "(200 = UP; 503 = DOWN/OUT_OF_SERVICE; 0 = unreachable. Execution must be 503 in Phase 1.)"
    )


def wait_ready(timeout: int) -> None:
    deadline = time.monotonic() + timeout
    while True:
        states = service_states()
        if all(s["liveness"] == 200 and s["readiness"] == 200 for s in states.values()):
            print_states(states)
            if any(s["execution"] != 503 for s in states.values()):
                raise CommandFailed("A service reported execution readiness; Phase 1 forbids it")
            return
        if time.monotonic() > deadline:
            print_states(states)
            raise CommandFailed(f"Services not ready within {timeout}s (see `docker compose logs`)")
        time.sleep(3)


def cmd_status(_: argparse.Namespace) -> None:
    print_states(service_states())


def cmd_down(args: argparse.Namespace) -> None:
    env_file = ENV_FILE if ENV_FILE.exists() else ENV_EXAMPLE
    run(compose("down", "--volumes", "--remove-orphans", "--rmi", "local", env_file=env_file))
    if args.all:
        result = subprocess.run(["docker", "volume", "rm", M2_VOLUME], check=False)  # noqa: S603,S607 - fixed argv
        if result.returncode != 0:
            print(f"(volume {M2_VOLUME} not present)")


# --------------------------------------------------------------------------- secret scan

SECRET_PATTERNS = {
    "private-key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "aws-access-key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "github-token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    "slack-token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    "assigned-secret": re.compile(
        r"(?i)\b[A-Z0-9_]*(?:PASSWORD|SECRET|TOKEN|API_KEY)[A-Z0-9_]*\s*[=:]\s*"
        r"['\"]?([A-Za-z0-9+/_\-]{20,})"
    ),
}
# Placeholders, ${...} interpolation and ALL_CAPS identifiers (env-var names) are not secrets.
ALLOWED_ASSIGNED_VALUES = re.compile(r"^(__GENERATE_WITH_.*__|\$\{.*|[A-Z][A-Z0-9_]*)$")
# Kubernetes `secretName:` names a Secret object (DNS-1123 name); it never holds a value.
KUBERNETES_SECRET_REFERENCE = re.compile(r"^\s*secretName:\s*[a-z0-9]([-a-z0-9]*[a-z0-9])?\s*$")
FORBIDDEN_FILES = re.compile(r"(^|/)\.env$|\.(pem|key|p12|pfx|jks)$")


def candidate_files() -> list[str]:
    listing = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard"],  # noqa: S607 - fixed argv
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    return [line for line in listing.stdout.splitlines() if line]


def cmd_release(args: argparse.Namespace) -> None:
    """Local release candidate / verification (Phase 17, ADR-0023): scripts/release.py."""
    extra = args.extra[1:] if args.extra[:1] == ["--"] else args.extra
    run([sys.executable, str(ROOT / "scripts" / "release.py"), args.release_command, *extra])


def cmd_secret_scan(_: argparse.Namespace) -> None:
    findings: list[str] = []
    for relative in candidate_files():
        if FORBIDDEN_FILES.search(relative):
            findings.append(f"{relative}: forbidden secret-bearing file is not git-ignored")
            continue
        path = ROOT / relative
        if path.suffix in {".pdf", ".jar", ".png"} or not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for number, line in enumerate(text.splitlines(), start=1):
            for name, pattern in SECRET_PATTERNS.items():
                match = pattern.search(line)
                if not match:
                    continue
                if name == "assigned-secret" and (
                    ALLOWED_ASSIGNED_VALUES.match(match.group(1))
                    or KUBERNETES_SECRET_REFERENCE.match(line)
                ):
                    continue
                findings.append(f"{relative}:{number}: possible {name} (value not shown)")
    if findings:
        print("\n".join(findings))
        raise CommandFailed(f"secret scan: {len(findings)} finding(s)")
    print(f"secret scan: PASS ({len(candidate_files())} tracked/untracked-not-ignored files)")


# --------------------------------------------------------------------------- CLI


CONTAIN_COMMANDS = {
    "contain-up": "up",
    "contain-test": "test",
    "contain-a2": "a2",
    "contain-kill": "kill",
    "contain-down": "down",
}

# Local synthetic demo runtime (DEMO-01; scripts/demo.py). Separate from up/status/down and the
# Compose stack, which it never touches.
DEMO_COMMANDS = {
    "demo-up": "up",
    "demo-status": "status",
    "demo-token": "token",
    "demo-agent": "agent",
    "demo-fault": "fault",
    "demo-identify": "identify",
    "demo-down": "down",
}


def main(argv: Sequence[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    if args_list and args_list[0] in DEMO_COMMANDS:
        sys.path.insert(0, str(ROOT / "scripts"))
        import demo

        return demo.main([DEMO_COMMANDS[args_list[0]], *args_list[1:]])
    if args_list and args_list[0] in CONTAIN_COMMANDS:
        # Pass every remaining option (e.g. --skip-build) straight to scripts/containment.py.
        try:
            run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "containment.py"),
                    CONTAIN_COMMANDS[args_list[0]],
                    *args_list[1:],
                ]
            )
        except CommandFailed as failure:
            print(f"FAILED: {failure}", file=sys.stderr)
            return 1
        return 0
    parser = argparse.ArgumentParser(prog="dev.py", description=__doc__.splitlines()[0])
    parser.add_argument(
        "--java",
        choices=("auto", "host", "docker"),
        default="auto",
        help="where Java/Maven runs (default: host JDK 25 if present, else container)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("secrets", help="generate the uncommitted .env with random local secrets")
    p.add_argument("--force", action="store_true")
    p.set_defaults(func=cmd_secrets)
    sub.add_parser(
        "py-setup", help="create .venv and install pinned Python dev tools"
    ).set_defaults(func=cmd_py_setup)
    p = sub.add_parser("mvn", help="run Maven goals (e.g. mvn -- -pl java/fuzegate-broker test)")
    p.add_argument("goals", nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_mvn)
    for name, func, text in (
        ("lint", cmd_lint, "enforcer + Spotless (Java), ruff (Python)"),
        ("format", cmd_format, "apply Java and Python formatting"),
        ("typecheck", cmd_typecheck, "javac -Werror + Error Prone; mypy --strict"),
        ("test-unit", cmd_test_unit, "Java unit tests (no Docker) and pytest"),
        ("test-integration", cmd_test_integration, "full Java verify incl. Testcontainers ITs"),
        ("check", cmd_check, "everything above plus secret scan and compose validation"),
        ("compose-config", cmd_compose_config, "validate the Compose file"),
        (
            "export-contracts",
            cmd_export_contracts,
            "regenerate contract fixtures, schemas, OpenAPI and golden digests",
        ),
        ("migrate", cmd_migrate, "apply migrations to the local Compose database"),
        ("status", cmd_status, "show liveness/readiness/execution of local services"),
        ("secret-scan", cmd_secret_scan, "scan tracked and unignored files for secrets"),
    ):
        sub.add_parser(name, help=text).set_defaults(func=func)
    for name, func, text in (
        ("console-install", cmd_console_install, "install pinned console dependencies (npm ci)"),
        ("console-check", cmd_console_check, "console lint, typecheck, Vitest and build"),
        ("sdk-install", cmd_sdk_install, "install pinned TypeScript SDK dev dependencies"),
        ("sdk-check", cmd_sdk_check, "TypeScript SDK lint, typecheck and Vitest"),
    ):
        sub.add_parser(name, help=text).set_defaults(func=func)
    p = sub.add_parser("console-e2e", help="console Playwright scenarios (Chromium)")
    p.add_argument("extra", nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_console_e2e)
    p = sub.add_parser(
        "evidence-verify", help="customer evidence verifier CLI, offline (Phase 14, ADR-0020)"
    )
    p.add_argument("extra", nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_evidence_verify)
    for name, command, text in (
        ("release-candidate", "candidate", "write and sign a LOCAL release candidate (Phase 17)"),
        ("release-verify", "verify", "verify a local release candidate's signatures and subjects"),
    ):
        p = sub.add_parser(name, help=text)
        p.add_argument("extra", nargs=argparse.REMAINDER)
        p.set_defaults(func=cmd_release, release_command=command)
    p = sub.add_parser("up", help="build and start the local stack, wait for readiness")
    p.add_argument("--timeout", type=int, default=240)
    p.set_defaults(func=cmd_up)
    for name, text in (
        ("contain-up", "ENV-CONTAIN: create the kind + Calico cluster and deploy [--skip-build]"),
        ("contain-test", "ENV-CONTAIN: run in-pod containment probes and oracle checks"),
        ("contain-a2", "ENV-CONTAIN: Checkpoint A2 foundation integration suite"),
        ("contain-kill", "ENV-CONTAIN: Phase 11 independent kill path checks"),
        ("contain-down", "ENV-CONTAIN: delete the cluster and fixture"),
    ):
        sub.add_parser(name, help=text)  # dispatched before parsing (see CONTAIN_COMMANDS)
    for name, text in (
        ("demo-up", "local synthetic demo: start a fresh invocation (loopback console only)"),
        ("demo-status", "local synthetic demo: observed component and fixture state"),
        ("demo-token", "local synthetic demo: mint a human or request-bound operator token file"),
        ("demo-agent", "local synthetic demo: one deterministic SDK agent step"),
        ("demo-fault", "local synthetic demo: arm ONE TEST-ONLY provider fault (host validates)"),
        (
            "demo-identify",
            "local synthetic demo: read-only Flyway versions and file hashes of one invocation",
        ),
        ("demo-down", "local synthetic demo: archive evidence, remove only that invocation"),
    ):
        sub.add_parser(name, help=text)  # dispatched before parsing (see DEMO_COMMANDS)
    p = sub.add_parser("down", help="remove only this project's containers/networks/volumes/images")
    p.add_argument("--all", action="store_true", help=f"also remove the {M2_VOLUME} Maven cache")
    p.set_defaults(func=cmd_down)

    args = parser.parse_args(argv)
    if getattr(args, "goals", None) and args.goals[:1] == ["--"]:
        args.goals = args.goals[1:]
    try:
        args.func(args)
    except CommandFailed as failure:
        print(f"FAILED: {failure}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
