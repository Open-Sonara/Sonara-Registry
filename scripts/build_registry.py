"""Build the Sonara registry (registry.json, registry_version 2): modules, themes and templates in one index.

    python scripts/build_registry.py                            # rebuild registry.json and community.json
    python scripts/build_registry.py --release-template NAME    # freeze templates/NAME/template.json as a release
    python scripts/build_registry.py --key PATH                 # also sign official templates and the index
    python scripts/build_registry.py --check                    # fail when out of date or badly signed

Where entries come from:

* ``official/{modules,themes,templates}/<id>.json`` — official entries, each with an ``official_signature`` made with
  the official key over the entry's canonical JSON. Sonara-Modules and Sonara-Themes export theirs here
  (``--export``); the official templates are built from ``templates/`` in this repository.
* ``entries/<id>.json`` — community submissions, one file per entry (``type``: module, theme or template). They are
  never official.

The index is signed into ``registry.json.sig`` (the same official key, ``registry.pub``). ``community.json`` repeats
the community modules in the older registry_version 1 format for servers that still read it. Signing needs the
``cryptography`` package; everything else uses the standard library.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
REPO = "https://github.com/Open-Sonara/Sonara-Registry"
RAW = "https://raw.githubusercontent.com/Open-Sonara/Sonara-Registry/main"
TYPES = {"modules": "module", "themes": "theme", "templates": "template"}
TEMPLATE_KINDS = {"layout", "smart_playlist", "widget", "organization", "inbox_rules"}


def canonical(entry: dict[str, Any]) -> bytes:
    """What an ``official_signature`` covers (the same as Sonara's): the entry without ``official`` and the
    signature, keys sorted, no spaces, UTF-8."""
    body = {k: v for k, v in entry.items() if k not in ("official", "official_signature")}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def dump(data: Any) -> bytes:
    return (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def version_key(version: str) -> tuple[int, ...]:
    return tuple(int(p) for p in version.split("-")[0].split("+")[0].split("."))


def load_private_key(path: Path | None) -> Any:
    if path is None:
        return None
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = serialization.load_pem_private_key(path.expanduser().read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit("not an Ed25519 private key")
    return key


def load_public_key() -> Any:
    pub = ROOT / "registry.pub"
    if not pub.exists():
        return None
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    return Ed25519PublicKey.from_public_bytes(base64.b64decode(pub.read_text(encoding="ascii").strip()))


def verify(key: Any, data: bytes, signature: str) -> bool:
    from cryptography.exceptions import InvalidSignature

    try:
        key.verify(base64.b64decode(signature), data)
    except (InvalidSignature, ValueError):
        return False
    return True


# --- official templates ------------------------------------------------------------------------------------------


def release_template(name: str) -> Path:
    folder = ROOT / "templates" / name
    data = json.loads((folder / "template.json").read_text(encoding="utf-8"))
    if data.get("kind") not in TEMPLATE_KINDS:
        raise SystemExit(f"templates/{name}: kind must be one of {', '.join(sorted(TEMPLATE_KINDS))}")
    target = folder / "releases" / data["version"] / "template.json"
    if target.exists():
        raise SystemExit(f"{target.relative_to(ROOT)} exists; bump the version in template.json first")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(dump(data))
    return target


def template_entries(key: Any) -> None:
    """official/templates/<id>.json for every released template (signatures kept while nothing changed)."""
    for folder in sorted(p.parent for p in (ROOT / "templates").glob("*/template.json")):
        releases = []
        for path in sorted(
            folder.glob("releases/*/template.json"), key=lambda p: version_key(p.parent.name), reverse=True
        ):
            raw = path.read_bytes()
            data = json.loads(raw)
            item = {"version": data["version"], "manifest_url": f"{RAW}/{path.relative_to(ROOT).as_posix()}",
                    "manifest_sha256": hashlib.sha256(raw).hexdigest(), "sonara_api_version": "1",
                    "minimum_sonara_version": data.get("minimum_sonara_version", "1.0.0")}  # fmt: skip
            target = ROOT / "official" / "templates" / f"{data['id']}.json"
            old = json.loads(target.read_text(encoding="utf-8")) if target.exists() else {}
            kept = {
                (r["manifest_url"], r["manifest_sha256"]): r.get("manifest_signature") for r in old.get("releases", [])
            }
            signature = kept.get((item["manifest_url"], item["manifest_sha256"]))
            if signature is None and key is not None:
                signature = base64.b64encode(key.sign(raw)).decode()
            if signature:
                item["manifest_signature"] = signature
            releases.append(item)
        if not releases:
            continue
        latest = json.loads(
            (folder / "releases" / releases[0]["version"] / "template.json").read_text(encoding="utf-8")
        )
        entry = {"type": "template", "kind": latest["kind"], "id": latest["id"], "name": latest["name"],
                 "description": latest.get("description", ""), "author": latest.get("author", ""),
                 "license": latest.get("license", ""), "repository": REPO,
                 "documentation": f"{REPO}/tree/main/templates/{folder.name}",
                 "security_review": {"status": "reviewed", "reviewer": "Sonara maintainers"}, "releases": releases}  # fmt: skip
        target = ROOT / "official" / "templates" / f"{latest['id']}.json"
        old = json.loads(target.read_text(encoding="utf-8")) if target.exists() else {}
        if old and canonical(old) == canonical(entry) and old.get("official_signature"):
            entry["official_signature"] = old["official_signature"]
        elif key is not None:
            entry["official_signature"] = base64.b64encode(key.sign(canonical(entry))).decode()
        else:
            print(f"{target.relative_to(ROOT)} isn't signed yet: run again with --key", file=sys.stderr)
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists() or target.read_bytes() != dump(entry):
            target.write_bytes(dump(entry))


# --- the index ---------------------------------------------------------------------------------------------------


def build() -> tuple[bytes, bytes, list[str]]:
    """(registry.json, community.json, problems)."""
    problems: list[str] = []
    pub = load_public_key()
    official, community = [], []
    seen: set[tuple[str, str]] = set()
    for folder, kind in TYPES.items():
        for path in sorted((ROOT / "official" / folder).glob("*.json")):
            entry = json.loads(path.read_text(encoding="utf-8"))
            if entry.get("type") != kind:
                problems.append(f"{path.relative_to(ROOT)}: type must be {kind}")
            signature = entry.get("official_signature")
            if pub is not None and not (isinstance(signature, str) and verify(pub, canonical(entry), signature)):
                problems.append(f"{path.relative_to(ROOT)}: the official signature doesn't match registry.pub")
            if (kind, entry.get("id")) in seen:
                problems.append(f"{path.relative_to(ROOT)}: {entry.get('id')} is listed twice")
            seen.add((kind, entry.get("id")))
            official.append(entry)
    for path in sorted((ROOT / "entries").glob("*.json")):
        entry = json.loads(path.read_text(encoding="utf-8"))
        if "official_signature" in entry or entry.get("official"):
            problems.append(f"{path.relative_to(ROOT)}: community entries are never official")
        kind = entry.get("type", "module")
        if (kind, entry.get("id")) in seen:
            problems.append(f"{path.relative_to(ROOT)}: {entry.get('id')} is already listed")
        seen.add((kind, entry.get("id")))
        community.append({"type": kind, **{k: v for k, v in entry.items() if k != "type"}})
    index = {"registry_version": 2, "name": "Sonara registry", "entries": official + community}
    legacy = {"registry_version": 1, "name": "Sonara community modules",
              "modules": [{k: v for k, v in e.items() if k != "type"} for e in community if e["type"] == "module"]}  # fmt: skip
    return dump(index), dump(legacy), problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the Sonara registry.")
    parser.add_argument("--release-template", metavar="NAME", help="freeze templates/NAME/template.json as a release")
    parser.add_argument("--key", type=Path, help="Ed25519 private key (PEM): sign official templates and the index")
    parser.add_argument("--check", action="store_true", help="fail when registry.json is out of date or badly signed")
    args = parser.parse_args(argv)
    if args.release_template:
        print(f"wrote {release_template(args.release_template).relative_to(ROOT)}")
    key = load_private_key(args.key)
    if not args.check:
        template_entries(key)
    built, legacy, problems = build()
    for problem in problems:
        print(problem, file=sys.stderr)
    if problems:
        return 1
    target, sig, old = ROOT / "registry.json", ROOT / "registry.json.sig", ROOT / "community.json"
    if args.check:
        if not target.exists() or target.read_bytes() != built or not old.exists() or old.read_bytes() != legacy:
            print("registry.json is out of date: run python scripts/build_registry.py --key …", file=sys.stderr)
            return 1
        pub = load_public_key()
        if pub is not None and (not sig.exists() or not verify(pub, built, sig.read_text(encoding="ascii").strip())):
            print("registry.json.sig doesn't match registry.json and registry.pub", file=sys.stderr)
            return 1
        print("registry.json is current and signed")
        return 0
    for path, data in ((target, built), (old, legacy)):
        if not path.exists() or path.read_bytes() != data:
            path.write_bytes(data)
            print(f"wrote {path.name}")
    if key is not None:
        sig.write_text(base64.b64encode(key.sign(built)).decode() + chr(10), encoding="ascii")
        print("wrote registry.json.sig")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
