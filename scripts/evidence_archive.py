"""Non-overwriting test-evidence archival and manifest verification (local tooling, ADR-0018).

``archive`` copies named source directories (for example failsafe XML and B2 evidence) into a
destination that must not exist yet, then writes ``archive-manifest.json`` listing every copied
file's relative path, byte length and SHA-256, with status COMPLETE or PARTIAL. Missing sources
are recorded, never invented. ``verify`` re-reads a manifest and reports missing, changed and
unlisted files. Machine-readable JSON goes to stdout; diagnostics go to stderr. Hashes show byte
consistency of the retained copy only, not external custody.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any

MANIFEST = "archive-manifest.json"
NOTE = "SHA-256 shows byte consistency of the retained copy, not external custody"


def _long(path: Path) -> Path:
    """Windows extended-length form, so deep evidence trees are not cut off at 260 characters."""
    if os.name != "nt":
        return path
    text = str(path.resolve())
    prefix = "\\\\?\\"
    return Path(text if text.startswith(prefix) else prefix + text)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _files(root: Path) -> list[Path]:
    return sorted(p for p in root.rglob("*") if p.is_file())


def archive(
    sources: dict[str, Path], destination: Path, status: str, reason: str | None = None
) -> dict[str, Any]:
    """Copy each source into ``destination/<name>``; refuse an existing destination."""
    if status not in ("COMPLETE", "PARTIAL"):
        raise ValueError("status must be COMPLETE or PARTIAL")
    if status == "PARTIAL" and not reason:
        raise ValueError("a PARTIAL archive needs a reason")
    shown = {k: str(v) for k, v in sorted(sources.items())}
    destination = _long(destination)
    sources = {k: _long(v) for k, v in sources.items()}
    destination.mkdir(parents=True, exist_ok=False)
    missing_sources: list[str] = []
    for name, source in sorted(sources.items()):
        if not name or "/" in name or "\\" in name or name in (".", ".."):
            raise ValueError(f"invalid source name {name!r}")
        if not source.is_dir():
            missing_sources.append(name)
            continue
        target = destination / name
        target.mkdir(exist_ok=False)
        for file in _files(source):
            out = target / file.relative_to(source)
            out.parent.mkdir(parents=True, exist_ok=True)
            with file.open("rb") as src, out.open("xb") as dst:
                shutil.copyfileobj(src, dst)
    entries = [
        {
            "path": p.relative_to(destination).as_posix(),
            "bytes": p.stat().st_size,
            "sha256": _sha256(p),
        }
        for p in _files(destination)
    ]
    effective = status if not missing_sources else "PARTIAL"
    manifest: dict[str, Any] = {
        "status": effective,
        "reason": reason
        if reason or not missing_sources
        else "sources absent: " + ", ".join(missing_sources),
        "sources": shown,
        "missing_sources": missing_sources,
        "note": NOTE,
        "files": entries,
    }
    with (destination / MANIFEST).open("x", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=1)
    return manifest


def verify(destination: Path) -> dict[str, Any]:
    """Compare the archive with its manifest; never modifies anything."""
    destination = _long(destination)
    manifest_path = destination / MANIFEST
    present = {
        p.relative_to(destination).as_posix() for p in _files(destination) if p != manifest_path
    }
    if not manifest_path.is_file():
        return {
            "status": "NO_MANIFEST",
            "intact": False,
            "missing": [],
            "changed": [],
            "unlisted": sorted(present),
        }
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    missing: list[str] = []
    changed: list[str] = []
    listed: set[str] = set()
    for entry in manifest["files"]:
        rel = entry["path"]
        listed.add(rel)
        path = (destination / rel).resolve()
        if not path.is_relative_to(destination.resolve()) or not path.is_file():
            missing.append(rel)
        elif path.stat().st_size != entry["bytes"] or _sha256(path) != entry["sha256"]:
            changed.append(rel)
    unlisted = sorted(present - listed)
    return {
        "status": manifest["status"],
        "intact": not (missing or changed or unlisted),
        "missing": missing,
        "changed": changed,
        "unlisted": unlisted,
        "files": len(manifest["files"]),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    a = sub.add_parser("archive")
    a.add_argument("--destination", required=True, type=Path)
    a.add_argument("--status", required=True, choices=["COMPLETE", "PARTIAL"])
    a.add_argument("--reason")
    a.add_argument("--source", action="append", default=[], help="name=directory")
    v = sub.add_parser("verify")
    v.add_argument("destination", type=Path)
    args = parser.parse_args(argv)
    if args.command == "archive":
        sources = {}
        for item in args.source:
            name, _, path = item.partition("=")
            sources[name] = Path(path)
        try:
            result = archive(sources, args.destination, args.status, args.reason)
        except (FileExistsError, ValueError) as e:
            print(f"evidence_archive: refused: {e}", file=sys.stderr)
            return 2
        print(json.dumps({"status": result["status"], "files": len(result["files"])}))
        return 0
    result = verify(args.destination)
    print(json.dumps(result))
    if not result["intact"]:
        print("evidence_archive: archive differs from its manifest", file=sys.stderr)
    return 0 if result["intact"] else 1


if __name__ == "__main__":
    sys.exit(main())
