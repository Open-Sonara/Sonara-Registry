"""Build the Sonara registry (registry.json, registry_version 2): modules, themes and templates in one index.

    python scripts/build_registry.py                            # rebuild registry.json and community.json
    python scripts/build_registry.py --release-template NAME    # freeze templates/NAME/template.json as a release
    python scripts/build_registry.py --key PATH                 # also sign official templates and the index
    python scripts/build_registry.py --check                    # fail when out of date or badly signed
    python scripts/build_registry.py --workflows ../Sonara-Templates   # copy in the official workflows, profiles, plans,
                                                                       # cover designs, dashboards, reports, cards and
                                                                       # the Visualizer's presets, collections,
                                                                       # timelines and overlays

Where entries come from:

* ``official/{modules,themes,templates}/<id>.json`` — official entries, each with an ``official_signature`` made with
  the official key over the entry's canonical JSON. Sonara-Modules and Sonara-Themes export theirs here
  (``--export``); the official templates are built from ``templates/`` in this repository.
* Official **workflow templates** (Sonara Flow) are maintained in Open-Sonara/Sonara-Templates. ``--workflows`` copies
  the ones its ``templates.json`` lists from a local checkout into ``templates/flow-<name>/``: each workflow file
  becomes the ``content`` of a ``kind: workflow`` template, and a release is frozen for every new ``version`` (a
  changed file whose version wasn't bumped stops the build). From there they are released and signed like the other
  official templates, so Sonara downloads them from this repository with their checksums and signatures. The official
  **monitoring profiles** (Sonara Collections and Sonara Watch) listed under ``profiles`` in the same file come in the
  same way, into ``templates/profile-<name>/`` as ``kind: collection_profile`` templates, and the Sonara Migration
  plan presets listed under ``plans`` into ``templates/plan-<name>/`` as ``kind: migration_plan`` templates. The
  Sonara Blend cover designs listed under ``covers`` are whole ``kind: blend_artwork`` templates already (their
  ``content`` is the design): they come into ``templates/cover-<name>/`` as they are. So do Sonara Insights'
  dashboards, reports and card designs, listed under ``dashboards``, ``reports`` and ``cards`` (``kind:
  insights_dashboard``, ``insights_report`` and ``insights_card``), into ``templates/dashboard-<name>/``,
  ``templates/report-<name>/`` and ``templates/card-<name>/``. Sonara Visualizer's presets, collections, timelines and
  overlays, listed under ``visuals``, ``visual_collections``, ``timelines`` and ``overlays`` (``kind:
  visualizer_preset``, ``visualizer_collection``, ``visualizer_timeline`` and ``visualizer_overlay``), come in as they
  are too, into ``templates/visual-<name>/``, ``templates/visuals-<name>/``, ``templates/timeline-<name>/`` and
  ``templates/overlay-<name>/``; the entry of a preset or a collection says how much it flashes and moves, its category,
  what draws it and how many presets take turns (``visualizer``), worked out from the file.
* ``entries/<id>.json`` — community submissions, one file per entry (``type``: module, theme or template). They are
  never official.

The index is signed into ``registry.json.sig`` (the same official key, ``registry.pub``). ``community.json`` repeats
the community modules in the older registry_version 1 format for servers that still read it (Sonara's default
community directory), signed into ``community.json.sig`` with the same key. Signing needs the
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
TEMPLATE_KINDS = {"layout", "smart_playlist", "widget", "organization", "inbox_rules", "workflow",
                  "collection_profile", "collection",  # collection kinds: Sonara Collections (Phase 35)
                  "quality_profile",  # Sonara Quality (Phase 36)
                  "migration_plan",  # Sonara Migration (Phase 38)
                  "backup_policy",  # Sonara Vault (Phase 40)
                  "blend_artwork",  # Sonara Blend (Phase 42)
                  "insights_dashboard", "insights_report", "insights_card",  # Sonara Insights (Phase 43)
                  "visualizer_preset", "visualizer_collection", "visualizer_timeline",  # Sonara Visualizer (Phase 44)
                  "visualizer_overlay"}
WORKFLOWS_REPO = "https://github.com/Open-Sonara/Sonara-Templates"
WORKFLOW_LICENSE = "AGPL-3.0-or-later"
# Sonara-Templates' templates.json lists: the kind they become, the folder prefix here, their folder and file suffix
# there.
OFFICIAL_LISTS = {
    "templates": ("workflow", "flow-", "workflows", ".sonara-flow.json"),
    "profiles": ("collection_profile", "profile-", "profiles", ".sonara-collection-profile.json"),
    "plans": ("migration_plan", "plan-", "plans", ".sonara-migration-plan.json"),  # Sonara Migration (Phase 38)
    "covers": ("blend_artwork", "cover-", "covers", ".json"),  # Sonara Blend (Phase 42): whole templates
    "dashboards": ("insights_dashboard", "dashboard-", "dashboards", ".json"),  # Sonara Insights (Phase 43), also whole
    "reports": ("insights_report", "report-", "reports", ".json"),
    "cards": ("insights_card", "card-", "cards", ".json"),
    "visuals": ("visualizer_preset", "visual-", "visuals", ".json"),  # Sonara Visualizer (Phase 44), whole as well
    "visual_collections": ("visualizer_collection", "visuals-", "visual-collections", ".json"),
    "timelines": ("visualizer_timeline", "timeline-", "timelines", ".json"),
    "overlays": ("visualizer_overlay", "overlay-", "overlays", ".json"),
}
# kinds whose files in Sonara-Templates are whole templates already
WHOLE_KINDS = {"blend_artwork", "insights_dashboard", "insights_report", "insights_card", "visualizer_preset",
               "visualizer_collection", "visualizer_timeline", "visualizer_overlay"}  # fmt: skip
# what using each kind needs in Sonara (workflow templates list their own ``requires``)
KIND_PERMISSIONS = {"collection_profile": ["collections.use"], "migration_plan": ["migration.use"],
                    "backup_policy": ["vault.manage"], "blend_artwork": ["blend.use"],
                    "insights_dashboard": ["insights.use"], "insights_report": ["insights.use"],
                    "insights_card": ["insights.use"], "visualizer_preset": ["visualizer.use"],
                    "visualizer_collection": ["visualizer.use"], "visualizer_timeline": ["visualizer.use"],
                    "visualizer_overlay": ["visualizer.use"]}  # fmt: skip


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


def import_workflows(source: Path) -> list[str]:
    """Copy the official workflow templates (``templates``), monitoring profiles (``profiles``), migration plan
    presets (``plans``), Blend cover designs (``covers``), Insights dashboards, reports and card designs
    (``dashboards``, ``reports``, ``cards``) and the Visualizer's presets, collections, timelines and overlays
    (``visuals``, ``visual_collections``, ``timelines``, ``overlays``) of a Sonara-Templates checkout into
    templates/flow-<name>/, templates/profile-<name>/ and so on (:data:`OFFICIAL_LISTS`), freezing a release for each
    new version. Returns the releases written."""
    from check_registry import (
        check_cover,
        check_insights_template,
        check_migration_plan,
        check_profile,
        check_visualizer_template,
        check_workflow,
    )

    checks = {"workflow": check_workflow, "collection_profile": check_profile, "migration_plan": check_migration_plan}

    listing = json.loads((source / "templates.json").read_text(encoding="utf-8"))
    written: list[str] = []
    seen: set[str] = set()
    for key, (kind, prefix, _, suffix) in OFFICIAL_LISTS.items():
        for item in listing.get(key) or []:
            file = str(item["file"])
            content = json.loads((source / file).read_text(encoding="utf-8"))
            if kind in WHOLE_KINDS:  # the file is the whole template, listed with its own id and tags
                if kind == "blend_artwork":
                    problems = check_cover(file, content, str(item.get("id", "")))
                elif kind.startswith("visualizer_"):
                    problems = check_visualizer_template(file, content, str(item.get("id", "")), kind)
                else:
                    problems = check_insights_template(file, content, str(item.get("id", "")), kind)
                if isinstance(content, dict) and content.get("tags", []) != list(item.get("tags") or []):
                    problems.append(f"{file}: its tags and the ones templates.json lists differ")
            else:
                problems = checks[kind](file, content)
            if not str(item.get("id", "")).startswith("io.github.open-sonara."):
                problems.append(f"{file}: official template ids start with io.github.open-sonara.")
            if item["id"] in seen:
                problems.append(f"{file}: {item['id']} is listed twice")
            if not file.endswith(suffix):
                problems.append(f"{file}: {key} files end with {suffix}")
            if len(str(content.get("name", ""))) > 100 or len(str(content.get("description") or "")) > 1000:
                problems.append(f"{file}: a template's name is at most 100 characters, its description 1000")
            if problems:
                raise SystemExit("\n".join(problems))
            seen.add(item["id"])
            name = Path(file).name.removesuffix(suffix)
            data = {"id": item["id"], "type": "template", "kind": kind, "name": content["name"],
                    "version": content.get("version") or "1.0.0", "author": content.get("author") or "",
                    "license": WORKFLOW_LICENSE, "description": content.get("description") or "",
                    "minimum_sonara_version": content.get("min_sonara") or "1.0.0",
                    "tags": list(item.get("tags") or []), "content": content}  # fmt: skip
            if kind in WHOLE_KINDS:  # already the template (its check: the license and tags are these)
                data = dict(content)
            folder = ROOT / "templates" / f"{prefix}{name}"
            folder.mkdir(parents=True, exist_ok=True)
            if not (folder / "template.json").exists() or (folder / "template.json").read_bytes() != dump(data):
                (folder / "template.json").write_bytes(dump(data))
            release = folder / "releases" / data["version"] / "template.json"
            if release.exists():
                if json.loads(release.read_text(encoding="utf-8")) != data:
                    raise SystemExit(f"{file} changed but its version is still {data['version']}: bump \"version\" "
                                     "in the file")  # fmt: skip
                continue
            release.parent.mkdir(parents=True, exist_ok=True)
            release.write_bytes(dump(data))
            written.append(release.relative_to(ROOT).as_posix())
    return written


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
        upstream = next(
            (v for v in OFFICIAL_LISTS.values() if v[0] == latest["kind"] and folder.name.startswith(v[1])), None
        )
        if upstream:  # maintained in Sonara-Templates; what it needs is shown before use
            _, prefix, there, suffix = upstream
            entry["repository"] = WORKFLOWS_REPO
            entry["documentation"] = f"{WORKFLOWS_REPO}/blob/main/{there}/{folder.name.removeprefix(prefix)}{suffix}"
            entry["categories"] = list(latest.get("tags") or [])
            if latest["kind"] == "workflow":
                requires = latest["content"].get("requires") or {}
                entry["requires"] = {"permissions": list(requires.get("permissions") or []),
                                     "modules": list(requires.get("modules") or [])}  # fmt: skip
            else:  # a monitoring profile is created with Sonara Collections, a plan preset with Sonara Migration,
                # a cover design kept with Sonara Blend, a dashboard, report or card design made with Sonara Insights,
                # a preset, collection, timeline or overlay used with Sonara Visualizer
                entry["requires"] = {"permissions": list(KIND_PERMISSIONS.get(latest["kind"], [])), "modules": []}
            if latest["kind"] in ("visualizer_preset", "visualizer_collection"):  # for lists, before anybody downloads
                from check_registry import visualizer_facts

                facts = visualizer_facts(latest["kind"], latest["content"])
                if facts is not None:
                    entry["visualizer"] = facts
        target = ROOT / "official" / "templates" / f"{latest['id']}.json"
        old = json.loads(target.read_text(encoding="utf-8")) if target.exists() else {}
        if old and canonical(old) == canonical(entry) and old.get("official_signature"):
            entry["official_signature"] = old["official_signature"]
        elif key is not None:
            entry["official_signature"] = base64.b64encode(key.sign(canonical(entry))).decode()
        else:  # an official entry is never written unsigned: the index keeps the last signed one
            print(f"{target.relative_to(ROOT)} isn't signed yet (left as it was): run again with --key",
                  file=sys.stderr)  # fmt: skip
            continue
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
    parser.add_argument("--workflows", type=Path, metavar="PATH",
                        help="a Sonara-Templates checkout: copy in every official template it lists")  # fmt: skip
    args = parser.parse_args(argv)
    if args.workflows:
        for path in import_workflows(args.workflows):
            print(f"wrote {path}")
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
    old_sig = ROOT / "community.json.sig"
    if args.check:
        if not target.exists() or target.read_bytes() != built or not old.exists() or old.read_bytes() != legacy:
            print("registry.json is out of date: run python scripts/build_registry.py --key …", file=sys.stderr)
            return 1
        pub = load_public_key()
        if pub is not None and (not sig.exists() or not verify(pub, built, sig.read_text(encoding="ascii").strip())):
            print("registry.json.sig doesn't match registry.json and registry.pub", file=sys.stderr)
            return 1
        if pub is not None and (
            not old_sig.exists() or not verify(pub, legacy, old_sig.read_text(encoding="ascii").strip())
        ):
            print("community.json.sig doesn't match community.json and registry.pub", file=sys.stderr)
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
        old_sig.write_text(base64.b64encode(key.sign(legacy)).decode() + chr(10), encoding="ascii")
        print("wrote community.json.sig")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
