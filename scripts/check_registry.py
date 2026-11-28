"""Check registry.json (registry_version 2: modules, themes, templates) the way Sonara reads it.

    python scripts/check_registry.py                 # format only (offline)
    python scripts/check_registry.py --fetch         # also download every release manifest and verify it
    python scripts/check_registry.py --public-key <base64>   # also verify registry.json.sig (needs cryptography)

Sonara skips entries that break these rules (and reports them), and refuses release manifests whose checksum,
signature, id or version don't match. This script reports the same problems up front. Standard library only,
except for signature checks.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
ID = re.compile(r"^[a-z0-9][a-z0-9-]*(\.[a-z0-9][a-z0-9-]*)+$")
SEMVER = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:[-+][0-9A-Za-z.-]+)?$")
SHA256 = re.compile(r"^(sha256:)?[0-9a-f]{64}$")
HTTPS = re.compile(r"^https://\S{4,500}$")
REVIEW = {"reviewed", "unreviewed", "flagged"}
TYPES = {"module", "theme", "template"}
TEMPLATE_KINDS = {"layout", "smart_playlist", "widget", "organization", "inbox_rules"}
# Module categories are capability names (docs/module-protocol-v1.json in Open-Sonara/Sonara).
CATEGORIES = {"discovery_provider", "metadata_provider", "external_service", "music_video_provider",
              "recognition_provider", "acquisition_provider", "library_scanner", "filesystem_integration",
              "storage_integration", "notification_integration", "automation_integration", "ui_extension",
              "audio_analysis", "recommendation_engine", "export_provider", "theme"}  # fmt: skip


def check_release(where: str, release: Any) -> list[str]:
    if not isinstance(release, dict):
        return [f"{where}: not an object"]
    problems = []
    if not SEMVER.fullmatch(str(release.get("version", ""))):
        problems.append(f"{where}.version: a version like 1.2.3")
    if not HTTPS.fullmatch(str(release.get("manifest_url", ""))):
        problems.append(f"{where}.manifest_url: an https address")
    if not SHA256.fullmatch(str(release.get("manifest_sha256", "")).lower()):
        problems.append(f"{where}.manifest_sha256: the manifest's SHA-256 checksum")
    for key in ("minimum_sonara_version", "maximum_sonara_version"):
        if release.get(key) is not None and not SEMVER.fullmatch(str(release[key])):
            problems.append(f"{where}.{key}: a version like 1.2.3")
    if str(release.get("sonara_api_version", "1")) != "1":
        problems.append(f"{where}.sonara_api_version: Sonara speaks module protocol 1")
    if release.get("image_digest") is not None and not re.fullmatch(
        r"sha256:[0-9a-f]{64}", str(release["image_digest"])
    ):
        problems.append(f"{where}.image_digest: sha256:<64 hex>")
    for key in ("changelog_url",):
        if release.get(key) is not None and not HTTPS.fullmatch(str(release[key])):
            problems.append(f"{where}.{key}: an https address")
    return problems


def check_entry(where: str, entry: Any) -> list[str]:
    if not isinstance(entry, dict):
        return [f"{where}: not an object"]
    problems = []
    kind = entry.get("type", "module")
    official = "official_signature" in entry
    if kind not in TYPES:
        problems.append(f"{where}.type: module, theme or template")
    if kind == "template" and entry.get("kind") not in TEMPLATE_KINDS:
        problems.append(f"{where}.kind: one of {', '.join(sorted(TEMPLATE_KINDS))}")
    if not ID.fullmatch(str(entry.get("id", ""))) or len(str(entry.get("id"))) > 64:
        problems.append(f"{where}.id: a reverse-DNS style id like community.example.scanner")
    if not str(entry.get("name", "")).strip():
        problems.append(f"{where}.name: required")
    if entry.get("official"):
        problems.append(f"{where}.official: an entry is official only through its official_signature")
    for key in ("repository", "documentation", "homepage"):
        if entry.get(key) is not None and not HTTPS.fullmatch(str(entry[key])):
            problems.append(f"{where}.{key}: an https address")
    if not entry.get("repository") and not official:
        problems.append(f"{where}.repository: community entries need a public source repository")
    if not entry.get("license"):
        problems.append(f"{where}.license: an SPDX license id, such as MIT")
    unknown = [c for c in entry.get("categories") or [] if c not in CATEGORIES] if kind == "module" else []
    if unknown:
        problems.append(f"{where}.categories: unknown {', '.join(map(str, unknown))}")
    review = entry.get("security_review") or {}
    if review.get("status", "unreviewed") not in REVIEW:
        problems.append(f"{where}.security_review.status: reviewed, unreviewed or flagged")
    if review.get("report_url") is not None and not HTTPS.fullmatch(str(review["report_url"])):
        problems.append(f"{where}.security_review.report_url: an https address")
    releases = entry.get("releases")
    if not isinstance(releases, list) or not releases:
        problems.append(f"{where}.releases: at least one release")
    else:
        versions = [r.get("version") for r in releases if isinstance(r, dict)]
        if len(versions) != len(set(versions)):
            problems.append(f"{where}.releases: a version is listed twice")
        for n, release in enumerate(releases):
            problems += check_release(f"{where}.releases[{n}]", release)
    return problems


def check_index(index: Any) -> list[str]:
    if not isinstance(index, dict):
        return ["registry.json must be a JSON object"]
    problems = []
    if index.get("registry_version") != 2:
        problems.append("registry_version must be 2")
    entries = index.get("entries")
    if not isinstance(entries, list):
        return [*problems, "entries must be a list"]
    seen: set[tuple[str, str]] = set()
    for n, entry in enumerate(entries):
        where = f"entries[{n}]"
        problems += check_entry(where, entry)
        key = (str(entry.get("type", "module")), str(entry.get("id"))) if isinstance(entry, dict) else ("", "")
        if key in seen:
            problems.append(f"{where}: {key[1]} is listed twice")
        seen.add(key)
    return problems


def fetch_releases(index: dict[str, Any]) -> list[str]:
    """Download each release manifest; check its checksum and that it is the entry and version listed."""
    problems = []
    for entry in index.get("entries") or []:
        for release in entry.get("releases") or []:
            where = f"{entry.get('id')} {release.get('version')}"
            try:
                with urllib.request.urlopen(release["manifest_url"], timeout=20) as response:
                    raw = response.read(64_001)
            except Exception as exc:
                problems.append(f"{where}: couldn't download the manifest ({exc.__class__.__name__})")
                continue
            if len(raw) > 64_000:
                problems.append(f"{where}: the manifest is larger than 64 KB")
                continue
            if hashlib.sha256(raw).hexdigest() != str(release["manifest_sha256"]).lower().removeprefix("sha256:"):
                problems.append(f"{where}: the manifest's checksum doesn't match manifest_sha256")
                continue
            try:
                manifest = json.loads(raw)
            except ValueError:
                problems.append(f"{where}: the manifest isn't JSON")
                continue
            if manifest.get("id") != entry.get("id") or manifest.get("version") != release.get("version"):
                problems.append(f"{where}: the manifest is {manifest.get('id')} {manifest.get('version')}")
    return problems


def verify_signature(data: bytes, public_key: str) -> list[str]:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        return ["signature checks need the cryptography package (pip install cryptography)"]
    sig_path = ROOT / "registry.json.sig"
    if not sig_path.exists():
        return ["registry.json.sig is missing"]
    key = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key.removeprefix("ed25519:")))
    try:
        key.verify(base64.b64decode(sig_path.read_text(encoding="ascii").strip()), data)
    except (InvalidSignature, ValueError):
        return ["registry.json.sig doesn't match registry.json and this key"]
    return []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check registry.json the way Sonara reads it.")
    parser.add_argument("--fetch", action="store_true", help="download and verify every release manifest")
    parser.add_argument("--public-key", help="verify registry.json.sig with this Ed25519 public key (base64)")
    parser.add_argument("--path", type=Path, default=ROOT / "registry.json")
    args = parser.parse_args(argv)
    raw = args.path.read_bytes()
    try:
        index = json.loads(raw)
    except ValueError as exc:
        print(f"registry.json isn't valid JSON: {exc}", file=sys.stderr)
        return 1
    problems = check_index(index)
    if args.fetch and not problems:
        problems += fetch_releases(index)
    if args.public_key:
        problems += verify_signature(raw, args.public_key)
    for problem in problems:
        print(problem, file=sys.stderr)
    print(f"{len(index.get('entries') or [])} entries, {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
