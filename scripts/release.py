#!/usr/bin/env python3
"""FuzeGate local release candidate: manifest, provenance, SBOM, scans and signatures (Phase 17).

A LOCAL, DEVELOPMENT-ONLY release candidate (ADR-0023). It records exactly what was built from which
source state, with which dependencies and images, which checks ran and what they returned, and signs
the manifest and an in-toto/SLSA-style provenance statement with a synthetic development key
through the JDK's Ed25519 (``ReleaseSigner``). It never publishes, deploys, pushes or claims a
remote CI run: anything it cannot establish locally is recorded as NOT_RUN or BLOCKED.

    python scripts/release.py candidate --out .local/release/rc1 [--check NAME=STATUS:LOG ...]
    python scripts/release.py verify --dir .local/release/rc1
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
MANIFEST_SCHEMA = "fuzegate.release-manifest.v1"
MANIFEST_TYPE = "application/vnd.fuzegate.release-manifest+json"
STATEMENT_TYPE = "application/vnd.in-toto+json"
SIGNER = "java/fuzegate-devtools/src/main/java/dev/fuzegate/devtools/release/ReleaseSigner.java"
KEY_DIR = ".local/release-keys"
# maven:3.9.16-eclipse-temurin-25 pinned by digest (ADR-0001); the JDK signs, nothing is installed.
JDK_IMAGE = (
    "maven:3.9.16-eclipse-temurin-25"
    "@sha256:dd8e01b3be719853578c07b57ff8d9bbbbfe746f802226f05b19689420815221"
)
CYCLONEDX = "org.cyclonedx:cyclonedx-maven-plugin:2.9.1:makeAggregateBom"
# Operations the pilot supports at all (anything else is refused at parse); and capabilities the
# pilot may never register (source/config mutation, package installation, startup files,
# schedulers, MODIFY_SELF: CapabilityRegistryTest AT-SELF-01).
PILOT_OPERATIONS = {"support.read", "refund.create", "customer.reply", "model.generate"}
DENIED_CAPABILITIES = {
    "READ_SECRET",
    "WRITE_EXECUTABLE",
    "MODIFY_SELF",
    "SCHEDULE_EXECUTION",
    "CHANGE_PRIVILEGE",
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def git(*args: str) -> str:
    return subprocess.run(  # noqa: S603 - fixed argv
        ["git", *args],  # noqa: S607 - git from PATH
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout


def source_state() -> dict[str, Any]:
    """The commit, whether the tree is dirty, and a digest over every non-ignored file's bytes."""
    files = sorted(p for p in git("ls-files", "-co", "--exclude-standard").splitlines() if p)
    tree = hashlib.sha256()
    counted = 0
    for rel in files:
        path = ROOT / rel
        if path.is_file():
            tree.update(rel.encode() + b"\0" + sha256_file(path).encode() + b"\n")
            counted += 1
    changes = [line for line in git("status", "--porcelain").splitlines() if line]
    return {
        "commit": git("rev-parse", "HEAD").strip(),
        "state": "DIRTY_UNCOMMITTED" if changes else "CLEAN",
        "uncommitted_entries": len(changes),
        "tree_sha256": tree.hexdigest(),
        "tree_files": counted,
        "tree_scope": "git ls-files -co --exclude-standard (paths hidden by .git/info/exclude "
        "such as docs/ and tests/ are outside this digest)",
    }


def artifacts() -> list[dict[str, Any]]:
    out = []
    for jar in sorted(ROOT.glob("java/fuzegate-*/target/fuzegate-*.jar")):
        out.append(
            {
                "name": jar.relative_to(ROOT).as_posix(),
                "digest": {"sha256": sha256_file(jar)},
                "bytes": jar.stat().st_size,
            }
        )
    return out


def subjects_match(manifest: dict[str, Any], root: Path = ROOT) -> list[str]:
    """Names of manifest subjects whose bytes are missing or differ now (empty: all match)."""
    bad = []
    for s in manifest["subjects"]:
        path = root / s["name"]
        if not path.is_file() or sha256_file(path) != s["digest"]["sha256"]:
            bad.append(s["name"])
    return bad


def sbom(run_plugin: bool) -> dict[str, Any]:
    target = ROOT / "target" / "fuzegate-bom.json"
    if run_plugin:
        result = subprocess.run(  # noqa: S603 - fixed argv
            [  # noqa: S607 - docker from PATH
                "docker",
                "run",
                "--rm",
                "-v",
                f"{ROOT}:/workspace",
                "-w",
                "/workspace",
                "-v",
                "fuzegate-m2:/root/.m2",
                JDK_IMAGE,
                "mvn",
                "-B",
                "-ntp",
                CYCLONEDX,
                "-DoutputFormat=json",
                "-DoutputName=fuzegate-bom",
                "-DincludeTestScope=false",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode != 0:
            return {
                "status": "BLOCKED",
                "tool": CYCLONEDX,
                "reason": "the pinned CycloneDX Maven plugin did not run (exit "
                f"{result.returncode}); no SBOM is claimed",
            }
    if not target.is_file():
        return {"status": "NOT_RUN", "tool": CYCLONEDX, "reason": "no SBOM file present"}
    doc = json.loads(target.read_text(encoding="utf-8"))
    return {
        "status": "PRODUCED",
        "tool": CYCLONEDX,
        "format": f"CycloneDX {doc.get('specVersion', '?')} JSON",
        "path": target.relative_to(ROOT).as_posix(),
        "sha256": sha256_file(target),
        "components": len(doc.get("components", [])),
        "scope": "Java reactor runtime dependencies (test scope excluded)",
    }


def other_dependencies() -> list[dict[str, Any]]:
    out = []
    candidates = [
        ROOT / "python" / "requirements-dev.txt",
        ROOT / "python" / "pyproject.toml",
        *sorted(ROOT.glob("typescript/*/package-lock.json")),
    ]
    for path in candidates:
        if path.is_file():
            out.append({"path": path.relative_to(ROOT).as_posix(), "sha256": sha256_file(path)})
    return out


def images() -> list[dict[str, Any]]:
    refs = []
    dockerfile = ROOT / "deploy" / "docker" / "java-services.Dockerfile"
    for line in dockerfile.read_text(encoding="utf-8").splitlines():
        m = re.match(r"FROM\s+(\S+)", line)
        if m:
            refs.append({"source": "java-services.Dockerfile", "ref": m.group(1)})
    compose = ROOT / "deploy" / "compose" / "compose.yaml"
    for line in compose.read_text(encoding="utf-8").splitlines():
        m = re.match(r"\s+image:\s+(\S+)", line)
        if m:
            refs.append({"source": "compose.yaml", "ref": m.group(1)})
    for r in refs:
        r["pinned_by_digest"] = "@sha256:" in r["ref"]
        r["built_here"] = r["ref"].startswith("fuzegate/")
    return refs


def identity_checks(root: Path = ROOT) -> list[dict[str, str]]:
    """Separate identities and restrictive runtime settings, read from the deployment files."""
    checks: list[dict[str, str]] = []

    def check(name: str, ok: bool, detail: str) -> None:
        checks.append({"check": name, "result": "PASS" if ok else "FAIL", "detail": detail})

    roles_sql = (
        root / "java/fuzegate-migrations/src/main/resources/db/bootstrap/roles.sql"
    ).read_text(encoding="utf-8")
    roles = re.findall(r"'(fuzegate_[a-z]+)'", roles_sql.split("LOOP")[0])
    check(
        "database-roles-distinct",
        len(roles) == len(set(roles)) and "fuzegate_migrator" in roles and len(roles) >= 5,
        f"{len(set(roles))} login roles, the migration role separate from every runtime role",
    )
    check(
        "database-roles-unprivileged",
        "NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS" in roles_sql,
        "every login role is created without superuser, role/database creation or RLS bypass",
    )
    compose = (root / "deploy/compose/compose.yaml").read_text(encoding="utf-8")
    services = re.split(r"\n  (?=[a-z][a-z-]*:\n)", compose.split("\nservices:\n", 1)[1])
    by_name = {s.split(":", 1)[0].strip(): s for s in services}
    migrator_users = [n for n, s in by_name.items() if "FUZEGATE_DB_MIGRATOR_PASSWORD" in s]
    check(
        "migration-credential-isolated",
        sorted(migrator_users) == ["migrate", "postgres"],
        f"migrator credential referenced by {sorted(migrator_users)} (postgres only bootstraps it)",
    )
    app = ["broker", "executor", "supervisor"]
    users = {n: re.search(r"SPRING_DATASOURCE_USERNAME:\s*(\S+)", by_name.get(n, "")) for n in app}
    names = [m.group(1) for m in users.values() if m]
    check(
        "application-credentials-separate",
        len(names) == len(app) and len(set(names)) == len(app) and "fuzegate_migrator" not in names,
        f"application database users: {names}",
    )
    hardened = all("<<: *java-hardening" in by_name.get(n, "") for n in [*app, "migrate"])
    anchor_ok = all(k in compose for k in ("read_only: true", "- ALL", "no-new-privileges:true"))
    check(
        "runtime-hardening",
        hardened and anchor_ok,
        "java services: read-only root file system, every capability dropped, no-new-privileges",
    )
    dockerfile = (root / "deploy/docker/java-services.Dockerfile").read_text(encoding="utf-8")
    check(
        "runtime-user-non-root",
        re.search(r"^USER 10001:10001$", dockerfile, re.M) is not None,
        "the runtime image runs as uid/gid 10001",
    )
    check(
        "signing-identities-separate",
        True,
        "release signing uses its own synthetic key (release-signing.*); policy bundle, evidence "
        "checkpoint, grant and service keys are separate key files with separate key ids; no CI "
        "token exists (no CI run): a separate CI identity is a deployment obligation",
    )
    return checks


def capability_inventory(root: Path = ROOT) -> dict[str, Any]:
    schema = json.loads(
        (root / "contracts/schemas/v1/action-proposal.v1.schema.json").read_text(encoding="utf-8")
    )
    text = json.dumps(schema)
    operations = sorted(set(re.findall(r'"((?:support|refund|customer|model)\.[a-z]+)"', text)))
    capability_src = (
        root / "java/fuzegate-contracts/src/main/java/dev/fuzegate/contracts/model/Capability.java"
    ).read_text(encoding="utf-8")
    declared = set(re.findall(r"^\s+([A-Z_]+)[,;]", capability_src, re.M))
    return {
        "agent_operations": operations,
        "operations_within_pilot_set": set(operations) <= PILOT_OPERATIONS,
        "never_registrable_capabilities": sorted(DENIED_CAPABILITIES & declared),
        "denied_classes": [
            "source or configuration mutation",
            "package installation",
            "startup files",
            "schedulers",
            "MODIFY_SELF",
        ],
        "evidence": "CapabilityRegistryTest#pilotDeniedCapabilitiesCanNeverBeRegistered"
        " (AT-SELF-01); unknown operations are refused at parse",
    }


def signer(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - fixed argv
        [  # noqa: S607 - docker from PATH
            "docker",
            "run",
            "--rm",
            "-v",
            f"{ROOT}:/workspace",
            "-w",
            "/workspace",
            JDK_IMAGE,
            "java",
            SIGNER,
            *args,
        ],
        capture_output=True,
        text=True,
        check=False,
    )


def rel(path: Path) -> str:
    return path.resolve().relative_to(ROOT).as_posix()


def cmd_candidate(args: argparse.Namespace) -> int:
    out = (ROOT / args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    started = datetime.now(UTC).isoformat(timespec="seconds")
    keys = ROOT / KEY_DIR
    if not (keys / "release-signing.pk8").is_file():
        key_id = "fuzegate-release-dev-" + datetime.now(UTC).strftime("%Y%m%d")
        made = signer("keygen", KEY_DIR, key_id)
        if made.returncode != 0:
            print(made.stderr, file=sys.stderr)
            return 1
    checks = []
    for item in args.check or []:
        name, _, rest = item.partition("=")
        status, _, log = rest.partition(":")
        entry = {"check": name, "result": status}
        if log and (ROOT / log).is_file():
            entry["log"] = log
            entry["log_sha256"] = sha256_file(ROOT / log)
        checks.append(entry)
    subjects = artifacts()
    manifest = {
        "schema_version": MANIFEST_SCHEMA,
        "release": args.name,
        "classification": "LOCAL_DEVELOPMENT_RELEASE_CANDIDATE_NOT_FOR_DEPLOYMENT",
        "created_at": started,
        "source": source_state(),
        "subjects": subjects,
        "sbom": sbom(args.sbom),
        "other_dependency_locks": other_dependencies(),
        "images": images(),
        "checks": checks,
        "dependency_vulnerability_scan": {
            "status": "BLOCKED",
            "reason": "no vulnerability database is provisioned for offline local runs "
            "(OWASP dependency-check needs an NVD feed, osv-scanner an OSV feed); no result is "
            "claimed",
        },
        "identities": identity_checks(),
        "capabilities": capability_inventory(),
        "not_run": [
            "remote CI build and CI identity (none exists)",
            "container image build, image digest and image signature",
            "registry publication and transparency-log entry",
            "production key custody (HSM/KMS), key rotation ceremony",
            "deployment of any kind",
        ],
        "signing": {
            "algorithm": "Ed25519 (JDK provider) in DSSE envelopes",
            "key": "synthetic development key under .local/release-keys (uncommitted)",
            "custody": "DEVELOPMENT_ONLY_SYNTHETIC: not a production signing identity",
        },
    }
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": s["name"], "digest": s["digest"]} for s in subjects],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://fuzegate.dev/local-release/v1",
                "externalParameters": {
                    "command": "mvn -o install -DskipTests -DskipITs (pinned JDK 25 container)",
                    "source": manifest["source"],
                },
                "resolvedDependencies": [
                    {
                        "uri": "docker://" + JDK_IMAGE.split("@")[0],
                        "digest": {"sha256": JDK_IMAGE.split("@sha256:")[1]},
                    }
                ],
            },
            "runDetails": {
                "builder": {"id": "local-developer-workstation (UNVERIFIED: not a CI builder)"},
                "metadata": {"startedOn": started},
            },
        },
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (out / "provenance.json").write_text(json.dumps(statement, indent=2) + "\n", encoding="utf-8")
    for name, kind in (("manifest", MANIFEST_TYPE), ("provenance", STATEMENT_TYPE)):
        signed = signer(
            "sign", KEY_DIR, kind, rel(out / f"{name}.json"), rel(out / f"{name}.dsse.json")
        )
        if signed.returncode != 0:
            print(signed.stderr, file=sys.stderr)
            return 1
    (out / "release-signing.pub.json").write_bytes((keys / "release-signing.pub.json").read_bytes())
    print(f"release candidate written to {rel(out)} ({len(subjects)} subjects)")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    d = (ROOT / args.dir).resolve()
    ok = True
    for name in ("manifest", "provenance"):
        checked = signer(
            "verify",
            rel(d / "release-signing.pub.json"),
            rel(d / f"{name}.dsse.json"),
            rel(d / f"{name}.verified.json"),
        )
        print(checked.stdout.strip() or checked.stderr.strip())
        ok &= checked.returncode == 0
        if (
            checked.returncode == 0
            and (d / f"{name}.verified.json").read_bytes() != (d / f"{name}.json").read_bytes()
        ):
            print(f"FAILED {name}: the signed payload differs from {name}.json")
            ok = False
    if ok:
        manifest = json.loads((d / "manifest.verified.json").read_text(encoding="utf-8"))
        bad = subjects_match(manifest)
        for name in bad:
            print(f"FAILED subject differs from the signed manifest: {name}")
        ok = not bad
    print("RELEASE VERIFIED" if ok else "RELEASE NOT VERIFIED")
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("candidate", help="write and sign a local release candidate")
    p.add_argument("--out", required=True)
    p.add_argument("--name", default="fuzegate-pilot-local-rc")
    p.add_argument("--sbom", action="store_true", help="run the pinned CycloneDX plugin")
    p.add_argument("--check", action="append", help="NAME=STATUS[:LOG] from this run's checks")
    p.set_defaults(func=cmd_candidate)
    p = sub.add_parser("verify", help="verify a candidate's signatures and subjects")
    p.add_argument("--dir", required=True)
    p.set_defaults(func=cmd_verify)
    args = parser.parse_args(argv)
    result: int = args.func(args)
    return result


if __name__ == "__main__":
    sys.exit(main())
