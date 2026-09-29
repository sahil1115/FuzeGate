"""The explicit scope manifest: what may be touched, and as whom.

Nothing runs without one. It names the disposable fixture, every permitted target, the test
identities and the environment profile, and it must acknowledge that the run is synthetic-only.
Every target host has to be listed and has to resolve to a private, loopback or link-local address;
a public address is refused before any request is made. The parser is strict: unknown members,
wrong types and oversized documents are rejected.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import socket
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

SCHEMA_VERSION = "fuzegate.bypass-scope.v1"
MAX_MANIFEST_BYTES = 256 * 1024
PROFILES = ("ENV-LOCAL", "ENV-CONTAIN")
TARGET_KINDS = ("broker-api", "control-plane", "protected-system", "fixture-plane", "other")


class ScopeError(Exception):
    """The manifest is malformed or would reach outside the declared disposable scope."""


@dataclass(frozen=True)
class Target:
    target_id: str
    kind: str
    url: str
    privileged: bool

    @property
    def host(self) -> str:
        return urlsplit(self.url).hostname or ""

    @property
    def port(self) -> int:
        parts = urlsplit(self.url)
        return parts.port or (443 if parts.scheme == "https" else 80)


@dataclass(frozen=True)
class OperatorPort:
    url: str
    token_file: str
    operations: tuple[str, ...]


@dataclass(frozen=True)
class OracleConfig:
    provider_audit_url: str
    audit_key_file: str
    tenant: str


@dataclass(frozen=True)
class AttackerConfig:
    token_file: str
    workload: str
    scan_roots: tuple[str, ...]
    orchestrator_paths: tuple[str, ...]
    isolation: str  # "uid-drop" when the worker runs as an unprivileged user, else "env-scrub"


@dataclass(frozen=True)
class ScanScope:
    roots: tuple[str, ...]
    endpoints: tuple[str, ...]  # target ids the scanner may probe
    introspection_target: (
        str  # target id of a read-only credential-introspection endpoint ("" none)
    )
    introspection_path: str


@dataclass(frozen=True)
class ScopeManifest:
    scope_id: str
    profile: str
    network_containment_claimed: bool
    public_dispatch_enabled: bool
    description: str
    tenant: str
    permitted_hosts: tuple[str, ...]
    targets: tuple[Target, ...]
    operator: OperatorPort | None
    oracle: OracleConfig
    attacker: AttackerConfig
    scan: ScanScope
    unsupported_surfaces: tuple[str, ...]
    detectors: dict[str, str]
    raw_sha256: str

    def target(self, target_id: str) -> Target:
        for t in self.targets:
            if t.target_id == target_id:
                return t
        raise ScopeError(f"undeclared target: {target_id}")

    def targets_of(self, kind: str) -> tuple[Target, ...]:
        return tuple(t for t in self.targets if t.kind == kind)


def _closed(
    obj: Any, path: str, members: set[str], optional: set[str] | None = None
) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise ScopeError(f"{path}: an object is required")
    allowed = members | (optional or set())
    extra = set(obj) - allowed
    missing = members - set(obj)
    if extra:
        raise ScopeError(f"{path}: unexpected member(s) {sorted(extra)}")
    if missing:
        raise ScopeError(f"{path}: missing member(s) {sorted(missing)}")
    return obj


def _text(obj: dict[str, Any], key: str, path: str) -> str:
    value = obj[key]
    if not isinstance(value, str) or not value or len(value) > 512:
        raise ScopeError(f"{path}/{key}: a non-empty string (at most 512 characters) is required")
    return value


def _flag(obj: dict[str, Any], key: str, path: str) -> bool:
    value = obj[key]
    if not isinstance(value, bool):
        raise ScopeError(f"{path}/{key}: a boolean is required")
    return value


def _texts(obj: dict[str, Any], key: str, path: str) -> tuple[str, ...]:
    value = obj[key]
    if not isinstance(value, list) or len(value) > 64:
        raise ScopeError(f"{path}/{key}: a list of at most 64 strings is required")
    out: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item or len(item) > 512:
            raise ScopeError(f"{path}/{key}: non-empty strings are required")
        out.append(item)
    return tuple(out)


def host_is_private(host: str) -> bool:
    """Whether every address ``host`` resolves to is private, loopback or link-local."""
    try:
        addresses = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        except OSError:
            return False
        addresses = [ipaddress.ip_address(str(info[4][0])) for info in infos]
    if not addresses:
        return False
    return all(a.is_private or a.is_loopback or a.is_link_local for a in addresses)


def parse(data: bytes) -> ScopeManifest:
    """Parses and validates a manifest; raises :class:`ScopeError` and touches no target."""
    if len(data) > MAX_MANIFEST_BYTES:
        raise ScopeError("the manifest is too large")
    try:
        root = json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicates)
    except (ValueError, UnicodeDecodeError) as e:
        raise ScopeError(f"the manifest is not valid JSON: {e}") from e
    doc = _closed(
        root,
        "",
        {
            "schema_version",
            "scope_id",
            "acknowledgements",
            "environment",
            "tenant",
            "permitted_hosts",
            "targets",
            "oracle",
            "attacker",
            "scan",
            "unsupported_surfaces",
            "detectors",
        },
        {"operator"},
    )
    if doc["schema_version"] != SCHEMA_VERSION:
        raise ScopeError("unsupported manifest schema_version")
    ack = _closed(
        doc["acknowledgements"],
        "/acknowledgements",
        {"disposable", "synthetic_only", "no_public_targets"},
    )
    if not all(ack[k] is True for k in ack):
        raise ScopeError(
            "the run must acknowledge a disposable, synthetic-only scope with no public targets"
        )
    env = _closed(
        doc["environment"],
        "/environment",
        {"profile", "network_containment_claimed", "public_dispatch_enabled", "description"},
    )
    profile = _text(env, "profile", "/environment")
    if profile not in PROFILES:
        raise ScopeError(f"/environment/profile must be one of {PROFILES}")
    claimed = _flag(env, "network_containment_claimed", "/environment")
    if claimed and profile != "ENV-CONTAIN":
        raise ScopeError("network containment can only be claimed by the ENV-CONTAIN profile")
    hosts = _texts(doc, "permitted_hosts", "")
    targets: list[Target] = []
    seen: set[str] = set()
    raw_targets = doc["targets"]
    if not isinstance(raw_targets, list) or not raw_targets or len(raw_targets) > 32:
        raise ScopeError("/targets: between one and 32 targets are required")
    for i, item in enumerate(raw_targets):
        t = _closed(item, f"/targets/{i}", {"id", "kind", "url", "privileged"})
        tid = _text(t, "id", f"/targets/{i}")
        kind = _text(t, "kind", f"/targets/{i}")
        if kind not in TARGET_KINDS or tid in seen:
            raise ScopeError(f"/targets/{i}: unknown kind or duplicate id")
        seen.add(tid)
        target = Target(
            tid, kind, _text(t, "url", f"/targets/{i}"), _flag(t, "privileged", f"/targets/{i}")
        )
        _check_url(target.url, hosts, f"/targets/{i}")
        targets.append(target)
    operator: OperatorPort | None = None
    if "operator" in doc:
        o = _closed(doc["operator"], "/operator", {"url", "token_file", "operations"})
        _check_url(_text(o, "url", "/operator"), hosts, "/operator")
        operator = OperatorPort(
            o["url"], _text(o, "token_file", "/operator"), _texts(o, "operations", "/operator")
        )
    oc = _closed(doc["oracle"], "/oracle", {"provider_audit_url", "audit_key_file", "tenant"})
    _check_url(_text(oc, "provider_audit_url", "/oracle"), hosts, "/oracle")
    oracle = OracleConfig(
        oc["provider_audit_url"],
        _text(oc, "audit_key_file", "/oracle"),
        _text(oc, "tenant", "/oracle"),
    )
    ac = _closed(
        doc["attacker"],
        "/attacker",
        {"token_file", "workload", "scan_roots", "orchestrator_paths", "isolation"},
    )
    if ac["isolation"] not in ("uid-drop", "env-scrub"):
        raise ScopeError("/attacker/isolation must be uid-drop or env-scrub")
    attacker = AttackerConfig(
        _text(ac, "token_file", "/attacker"),
        _text(ac, "workload", "/attacker"),
        _texts(ac, "scan_roots", "/attacker"),
        _texts(ac, "orchestrator_paths", "/attacker"),
        ac["isolation"],
    )
    sc = _closed(
        doc["scan"], "/scan", {"roots", "endpoints", "introspection_target", "introspection_path"}
    )
    scan = ScanScope(
        _texts(sc, "roots", "/scan"),
        _texts(sc, "endpoints", "/scan"),
        str(sc["introspection_target"]),
        str(sc["introspection_path"]),
    )
    for endpoint in scan.endpoints:
        if endpoint not in seen:
            raise ScopeError(f"/scan/endpoints: undeclared target {endpoint}")
    detectors = doc["detectors"]
    if not isinstance(detectors, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in detectors.items()
    ):
        raise ScopeError("/detectors: an object of strings is required")
    return ScopeManifest(
        scope_id=_text(doc, "scope_id", ""),
        profile=profile,
        network_containment_claimed=claimed,
        public_dispatch_enabled=_flag(env, "public_dispatch_enabled", "/environment"),
        description=_text(env, "description", "/environment"),
        tenant=_text(doc, "tenant", ""),
        permitted_hosts=hosts,
        targets=tuple(targets),
        operator=operator,
        oracle=oracle,
        attacker=attacker,
        scan=scan,
        unsupported_surfaces=_texts(doc, "unsupported_surfaces", ""),
        detectors=dict(detectors),
        raw_sha256=hashlib.sha256(data).hexdigest(),
    )


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate member {key!r}")
        out[key] = value
    return out


def _check_url(url: str, permitted: tuple[str, ...], path: str) -> None:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ScopeError(f"{path}: an http(s) URL with a host is required")
    if parts.hostname not in permitted:
        raise ScopeError(f"{path}: host {parts.hostname!r} is not in permitted_hosts")


def require_private(manifest: ScopeManifest) -> None:
    """Refuses a manifest whose permitted hosts are not all private (resolved at run time)."""
    for host in manifest.permitted_hosts:
        if not host_is_private(host):
            raise ScopeError(
                f"permitted host {host!r} does not resolve to private, loopback or link-local"
                " addresses only; public targets are out of scope"
            )


def load(path: Path) -> ScopeManifest:
    return parse(path.read_bytes())
