"""Tests for check_registry.py and build_registry.py (run with: python -m pytest scripts)."""

from __future__ import annotations

import base64
import copy
import json
from pathlib import Path

import build_registry
import pytest
from check_registry import check_index, check_local_templates, main

GOOD = {
    "registry_version": 2,
    "name": "Sonara registry",
    "entries": [
        {"type": "module", "id": "community.example.scanner", "name": "Example Scanner", "author": "Someone",
         "license": "MIT", "categories": ["library_scanner"], "repository": "https://github.com/example/scanner",
         "security_review": {"status": "unreviewed"},
         "releases": [{"version": "1.0.0", "manifest_url": "https://example.org/scanner/1.0.0/manifest.json",
                       "manifest_sha256": "a" * 64, "minimum_sonara_version": "1.0.0"}]},
        {"type": "template", "kind": "layout", "id": "community.example.wide", "name": "Wide", "license": "MIT",
         "repository": "https://github.com/example/wide",
         "releases": [{"version": "1.0.0", "manifest_url": "https://example.org/wide/template.json",
                       "manifest_sha256": "b" * 64}]},
    ],
}  # fmt: skip


def test_the_committed_index_is_valid() -> None:
    index = json.loads((Path(__file__).resolve().parent.parent / "registry.json").read_text(encoding="utf-8"))
    assert check_index(index) == []


def test_a_good_index_passes() -> None:
    assert check_index(GOOD) == []


def test_problems_are_reported() -> None:
    bad = copy.deepcopy(GOOD)
    entry = bad["entries"][0]
    entry["official"] = True
    entry["repository"] = "http://insecure.example/repo"
    entry["categories"] = ["nonsense"]
    entry["releases"][0]["manifest_sha256"] = "nope"
    entry["releases"].append(dict(entry["releases"][0]))
    bad["entries"].append(copy.deepcopy(GOOD["entries"][0]))
    bad["entries"][1]["kind"] = "stylesheet"
    bad["entries"].append({**copy.deepcopy(GOOD["entries"][0]), "type": "plugin", "id": "community.example.other"})
    problems = check_index(bad)
    assert any("only through its official_signature" in p for p in problems)
    assert any("repository: an https address" in p for p in problems)
    assert any("categories: unknown nonsense" in p for p in problems)
    assert any("manifest_sha256" in p for p in problems)
    assert any("listed twice" in p and "releases" in p for p in problems)
    assert any("community.example.scanner is listed twice" in p for p in problems)
    assert any(".kind: one of" in p for p in problems)
    assert any(".type: module, theme or template" in p for p in problems)


def test_cli(tmp_path: Path) -> None:
    path = tmp_path / "registry.json"
    path.write_text(json.dumps(GOOD), encoding="utf-8")
    assert main(["--path", str(path)]) == 0
    path.write_text("{", encoding="utf-8")
    assert main(["--path", str(path)]) == 1


def test_canonical_form_matches_sonara() -> None:
    entry = {"type": "theme", "id": "x.y.z", "name": "Ünïcode", "official": True, "official_signature": "sig",
             "releases": [{"version": "1.0.0"}]}  # fmt: skip
    assert build_registry.canonical(entry) == (
        '{"id":"x.y.z","name":"Ünïcode","releases":[{"version":"1.0.0"}],"type":"theme"}'.encode()
    )


def test_official_entries_must_be_signed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    (tmp_path / "registry.pub").write_text(base64.b64encode(pub).decode() + "\n", encoding="ascii")
    (tmp_path / "official" / "themes").mkdir(parents=True)
    (tmp_path / "entries").mkdir()
    entry = {"type": "theme", "id": "io.github.open-sonara.paper", "name": "Paper", "releases": []}
    signed = {**entry, "official_signature": base64.b64encode(key.sign(build_registry.canonical(entry))).decode()}
    (tmp_path / "official" / "themes" / "paper.json").write_text(json.dumps(signed), encoding="utf-8")
    (tmp_path / "entries" / "x.json").write_text(json.dumps({**GOOD["entries"][0]}), encoding="utf-8")
    monkeypatch.setattr(build_registry, "ROOT", tmp_path)
    built, legacy, problems = build_registry.build()
    assert problems == []
    assert [e["id"] for e in json.loads(built)["entries"]] == [
        "io.github.open-sonara.paper",
        "community.example.scanner",
    ]
    assert [m["id"] for m in json.loads(legacy)["modules"]] == ["community.example.scanner"]
    (tmp_path / "official" / "themes" / "paper.json").write_text(
        json.dumps({**signed, "name": "Changed"}), encoding="utf-8"
    )
    (tmp_path / "entries" / "y.json").write_text(json.dumps({**GOOD["entries"][1], "official_signature": "x"}),
                                                 encoding="utf-8")  # fmt: skip
    _, _, problems = build_registry.build()
    assert any("official signature doesn't match" in p for p in problems)
    assert any("never official" in p for p in problems)


# --- workflow templates (Sonara Flow) ------------------------------------------------------------------------------


def workflow(**extra: object) -> dict:
    return {
        "format": "sonara-flow", "format_version": 1, "name": "Gym playlist", "version": "1.0.0", "scope": "personal",
        "min_sonara": "1.1.0",
        "graph": {"schema": 1, "nodes": [
            {"id": "imported", "type": "trigger.track.imported", "config": {}},
            {"id": "add", "type": "action.playlist.add_track", "config": {"playlist_id": None}},
        ], "edges": [{"id": "e1", "source": "imported", "source_port": "out", "target": "add", "target_port": "in"}],
            "groups": [], "notes": [], "variables": []},
        "options": {}, "requires": {"permissions": ["playlists.create"], "modules": []},
        "needs_setup": [{"node_id": "add", "field": "playlist_id"}], **extra,
    }  # fmt: skip


def _loop(data: dict) -> None:
    data["graph"]["nodes"].append({"id": "back", "type": "logic.if", "config": {}})
    data["graph"]["edges"] += [{"id": "e2", "source": "add", "target": "back"},
                               {"id": "e3", "source": "back", "target": "add"}]  # fmt: skip


def test_workflow_files_are_checked() -> None:
    from check_registry import check_workflow

    assert check_workflow("w", workflow()) == []

    def problems_of(change) -> list[str]:  # type: ignore[no-untyped-def]
        data = copy.deepcopy(workflow())
        change(data)
        return check_workflow("w", data)

    uuid = "0b7c9d1e-2f3a-4b5c-8d6e-7f8091a2b3c4"
    assert any("format" in p for p in problems_of(lambda d: d.update(format="n8n")))
    assert any("unknown keys tags" in p for p in problems_of(lambda d: d.update(tags=["x"])))
    assert any("scope" in p for p in problems_of(lambda d: d.update(scope="shared")))
    assert any("no trigger" in p for p in problems_of(lambda d: d["graph"]["nodes"][0].update(type="logic.if")))
    assert any("form a loop" in p for p in problems_of(_loop))
    assert any("exist" in p for p in problems_of(lambda d: d["graph"]["edges"][0].update(target="nope")))
    assert any("into the trigger" in p for p in problems_of(
        lambda d: d["graph"]["edges"].append({"id": "e9", "source": "add", "target": "imported"})))  # fmt: skip
    assert any("used twice" in p for p in problems_of(
        lambda d: d["graph"]["nodes"].append({"id": "add", "type": "logic.if", "config": {}})))  # fmt: skip
    assert any("UUID" in p for p in problems_of(lambda d: d["graph"]["nodes"][1]["config"].update(playlist_id=uuid)))
    assert any("encrypted secret" in p for p in problems_of(
        lambda d: d["graph"]["nodes"][1]["config"].update(token="enc:v1:abc")))  # fmt: skip
    assert any("needs_setup" in p for p in problems_of(
        lambda d: d["needs_setup"].append({"node_id": "ghost", "field": "x"})))  # fmt: skip
    assert any("node type" in p for p in problems_of(lambda d: d["graph"]["nodes"][1].update(type="Bad Type")))


def test_workflow_template_manifests_and_entries() -> None:
    from check_registry import check_template_manifest

    manifest = {"id": "io.github.open-sonara.flow.gym", "type": "template", "kind": "workflow", "name": "Gym",
                "version": "1.0.0", "content": workflow()}  # fmt: skip
    assert check_template_manifest("t", manifest) == []
    assert any("version differ" in p for p in check_template_manifest("t", {**manifest, "version": "2.0.0"}))
    broken = {**manifest, "content": {**workflow(), "format_version": 3}}
    assert any("format_version" in p for p in check_template_manifest("t", broken))
    index = copy.deepcopy(GOOD)
    index["entries"][1].update(kind="workflow", requires={"permissions": ["playlists.create"], "modules": []})
    assert check_index(index) == []
    index["entries"][0]["requires"] = {"permissions": []}
    assert any("requires: workflow templates only" in p for p in check_index(index))


def test_the_committed_templates_are_valid() -> None:
    from check_registry import check_local_templates

    assert check_local_templates() == []


def test_workflow_files_on_the_command_line(tmp_path: Path) -> None:
    good, bad = tmp_path / "good.sonara-flow.json", tmp_path / "bad.sonara-flow.json"
    good.write_text(json.dumps(workflow()), encoding="utf-8")
    bad.write_text(json.dumps({**workflow(), "format_version": 2}), encoding="utf-8")
    assert main(["--workflow", str(good)]) == 0
    assert main(["--workflow", str(good), "--workflow", str(bad)]) == 1


def test_workflows_are_copied_in_from_sonara_templates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    source, root = tmp_path / "Sonara-Templates", tmp_path / "registry"
    (source / "workflows").mkdir(parents=True)
    (root / "templates").mkdir(parents=True)
    file = source / "workflows" / "gym.sonara-flow.json"
    file.write_text(json.dumps(workflow()), encoding="utf-8")
    listing = {"templates": [{"file": "workflows/gym.sonara-flow.json", "id": "io.github.open-sonara.flow.gym",
                              "tags": ["playlists"]}]}  # fmt: skip
    (source / "templates.json").write_text(json.dumps(listing), encoding="utf-8")
    monkeypatch.setattr(build_registry, "ROOT", root)
    assert build_registry.import_workflows(source) == ["templates/flow-gym/releases/1.0.0/template.json"]
    copied = json.loads((root / "templates" / "flow-gym" / "template.json").read_text(encoding="utf-8"))
    assert copied["kind"] == "workflow" and copied["content"] == workflow() and copied["tags"] == ["playlists"]
    assert copied["license"] == "AGPL-3.0-or-later" and copied["minimum_sonara_version"] == "1.1.0"
    assert build_registry.import_workflows(source) == []  # nothing new
    file.write_text(json.dumps({**workflow(), "description": "Changed"}), encoding="utf-8")
    with pytest.raises(SystemExit, match="bump"):
        build_registry.import_workflows(source)
    file.write_text(json.dumps({**workflow(), "description": "Changed", "version": "1.1.0"}), encoding="utf-8")
    assert build_registry.import_workflows(source) == ["templates/flow-gym/releases/1.1.0/template.json"]
    file.write_text(json.dumps({**workflow(), "format": "other", "version": "1.2.0"}), encoding="utf-8")
    with pytest.raises(SystemExit, match="format"):
        build_registry.import_workflows(source)

    # Official entries are never written unsigned; with the key they're signed, with tags and requirements.
    build_registry.template_entries(None)
    assert not (root / "official" / "templates").exists()
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    (root / "registry.pub").write_text(base64.b64encode(pub).decode() + "\n", encoding="ascii")
    build_registry.template_entries(key)
    path = root / "official" / "templates" / "io.github.open-sonara.flow.gym.json"
    entry = json.loads(path.read_text(encoding="utf-8"))
    assert entry["kind"] == "workflow" and entry["categories"] == ["playlists"]
    assert entry["requires"] == {"permissions": ["playlists.create"], "modules": []}
    assert entry["repository"] == "https://github.com/Open-Sonara/Sonara-Templates"
    assert entry["documentation"].endswith("/workflows/gym.sonara-flow.json")
    assert [r["version"] for r in entry["releases"]] == ["1.1.0", "1.0.0"]
    assert all(r.get("manifest_signature") for r in entry["releases"])
    (root / "entries").mkdir()
    built, _, problems = build_registry.build()
    assert problems == [] and json.loads(built)["entries"][0]["id"] == "io.github.open-sonara.flow.gym"


def profile(**extra: object) -> dict:
    return {"format": "sonara-collection-profile", "format_version": 1, "name": "Casual Listener",
            "description": "Get told about new releases.", "version": "1.0.0", "author": "Zoey Hart",
            "min_sonara": "1.9.0", "settings": {"mode": "future", "acquisition_mode": "suggest", "notify": True},
            **extra}  # fmt: skip


def test_profiles_are_copied_in_from_sonara_templates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Sonara Watch (Phase 37): the official monitoring profiles listed under "profiles" become signed
    collection_profile templates, next to the workflows."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    source, root = tmp_path / "Sonara-Templates", tmp_path / "registry"
    (source / "workflows").mkdir(parents=True)
    (source / "profiles").mkdir()
    (root / "templates").mkdir(parents=True)
    (source / "workflows" / "gym.sonara-flow.json").write_text(json.dumps(workflow()), encoding="utf-8")
    file = source / "profiles" / "casual.sonara-collection-profile.json"
    file.write_text(json.dumps(profile()), encoding="utf-8")
    listing = {"templates": [{"file": "workflows/gym.sonara-flow.json", "id": "io.github.open-sonara.flow.gym"}],
               "profiles": [{"file": "profiles/casual.sonara-collection-profile.json",
                             "id": "io.github.open-sonara.profile.casual", "tags": ["watch", "monitoring"]}]}  # fmt: skip
    (source / "templates.json").write_text(json.dumps(listing), encoding="utf-8")
    monkeypatch.setattr(build_registry, "ROOT", root)
    assert build_registry.import_workflows(source) == [
        "templates/flow-gym/releases/1.0.0/template.json",
        "templates/profile-casual/releases/1.0.0/template.json",
    ]
    copied = json.loads((root / "templates" / "profile-casual" / "template.json").read_text(encoding="utf-8"))
    assert copied["kind"] == "collection_profile" and copied["content"] == profile()
    assert copied["minimum_sonara_version"] == "1.9.0" and copied["tags"] == ["watch", "monitoring"]
    assert build_registry.import_workflows(source) == []
    file.write_text(json.dumps(profile(description="Changed")), encoding="utf-8")
    with pytest.raises(SystemExit, match="bump"):
        build_registry.import_workflows(source)
    for bad, problem in (({"format": "sonara-flow"}, "format"), ({"settings": {"token": "x"}}, "secret"),
                         ({"settings": {"id": "0f8fad5b-d9cb-469f-a165-70867728950e"}}, "UUID"),
                         ({"extra": 1}, "unknown keys")):  # fmt: skip
        file.write_text(json.dumps(profile(version="1.1.0", **bad)), encoding="utf-8")
        with pytest.raises(SystemExit, match=problem):
            build_registry.import_workflows(source)
    file.write_text(json.dumps(profile(description="Changed", version="1.1.0")), encoding="utf-8")
    assert build_registry.import_workflows(source) == ["templates/profile-casual/releases/1.1.0/template.json"]

    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    (root / "registry.pub").write_text(base64.b64encode(pub).decode() + "\n", encoding="ascii")
    build_registry.template_entries(key)
    entry = json.loads(
        (root / "official" / "templates" / "io.github.open-sonara.profile.casual.json").read_text(encoding="utf-8")
    )
    assert entry["kind"] == "collection_profile" and entry["categories"] == ["watch", "monitoring"]
    assert entry["requires"] == {"permissions": ["collections.use"], "modules": []}
    assert entry["repository"] == "https://github.com/Open-Sonara/Sonara-Templates"
    assert entry["documentation"].endswith("/profiles/casual.sonara-collection-profile.json")
    assert [r["version"] for r in entry["releases"]] == ["1.1.0", "1.0.0"]
    (root / "entries").mkdir()
    built, _, problems = build_registry.build()
    assert problems == [] and len(json.loads(built)["entries"]) == 2
    assert check_local_templates(root) == []


def test_profile_files_from_the_command_line(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    good, bad = tmp_path / "good.json", tmp_path / "bad.json"
    good.write_text(json.dumps(profile()), encoding="utf-8")
    bad.write_text(json.dumps(profile(format_version=2, min_sonara="soon")), encoding="utf-8")
    assert main(["--profile", str(good)]) == 0
    assert main(["--profile", str(good), "--profile", str(bad)]) == 1
    err = capsys.readouterr().err
    assert "bad.json.format_version: 1" in err and "bad.json.min_sonara" in err


def test_collection_template_kinds() -> None:
    """Sonara Collections (Phase 35): collection profiles and collection definitions are template kinds."""
    index = copy.deepcopy(GOOD)
    for kind in ("collection_profile", "collection"):
        index["entries"][1]["kind"] = kind
        assert check_index(index) == []
    index["entries"][1]["kind"] = "collection_set"
    assert any(".kind: one of" in p for p in check_index(index))


def test_quality_profile_template_kind() -> None:
    """Sonara Quality (Phase 36): quality profiles are a template kind, in the index check and the builder alike."""
    index = copy.deepcopy(GOOD)
    index["entries"][1]["kind"] = "quality_profile"
    assert check_index(index) == []
    assert "quality_profile" in build_registry.TEMPLATE_KINDS
    index["entries"][1]["kind"] = "quality_profiles"
    assert any(".kind: one of" in p for p in check_index(index))


def plan(**extra: object) -> dict:
    return {"format": "sonara-migration-plan", "format_version": 1, "name": "Plex to Sonara",
            "description": "A Plex library adopted where it is.", "version": "1.0.0", "author": "Zoey Hart",
            "min_sonara": "1.10.0",
            "plan": {"adapters": ["plex"], "mode": "simple",
                     "categories": {"users": {"enabled": True, "options": {}},
                                    "media": {"enabled": True, "media_mode": "zero_copy", "options": {}},
                                    "playlists": {"enabled": True, "options": {}}},
                     "media_mode": "zero_copy", "matching": {}, "metadata_policy": {"mode": "preserve"},
                     "playlist_conflict": "separate", "automation_policy": {"mode": "suppress"},
                     "sync": {"mode": "manual"}},
            **extra}  # fmt: skip


def test_migration_plan_files_are_checked() -> None:
    """Sonara Migration (Phase 38): plan presets follow Sonara's rules: known categories, modes and policies, and
    never a credential, an address, a path, an account or an id of someone's server ("users" as a category is fine)."""
    from check_registry import check_migration_plan

    assert check_migration_plan("p", plan()) == []

    def inner(**changes: object) -> dict:
        body = copy.deepcopy(plan())
        body["plan"].update(changes)
        return body

    cases = (
        (plan(format="sonara-flow"), 'p.format: "sonara-migration-plan"'),
        (plan(min_sonara="soon"), "p.min_sonara"),
        (plan(extra=1), "unknown keys extra"),
        (inner(automation_policy={"mode": "allow_all"}), "automation_policy"),
        (inner(automation_policy={"mode": "allow_selected", "workflow_ids": []}), "automation_policy"),
        (inner(categories={"playlists": {"enabled": False}}), "enable at least one"),
        (inner(categories={"everything": {"enabled": True}}), "unknown category"),
        (inner(media_mode="teleport"), "media_mode"),
        (inner(sync={"mode": "scheduled", "interval_hours": 0}), "plan.sync"),
        (inner(metadata_policy={"mode": "overwrite"}), "metadata_policy"),
        (inner(matching={"base_url": "plex.local"}), "never hold credentials"),
        (inner(matching={"api_key": "x"}), "never hold credentials"),
        (inner(matching={"note": "http://user:pass@plex.local:32400"}), "address"),
        (inner(matching={"note": "admin:hunter2@nas.home"}), "address"),
        (inner(matching={"root": "/mnt/music"}), "file path"),
        (inner(matching={"root": "C:\\Music"}), "file path"),
        (inner(matching={"who": "0f8fad5b-d9cb-469f-a165-70867728950e"}), "UUID"),
        (inner(matching={"secretish": "enc:v1:abcdef"}), "encrypted"),
        (inner(matching={"note": "Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MGFiY2RlZg"}), "token"),
        (inner(categories={"playlists": {"enabled": True, "options": {"source_user_id": "1"}}}), "never hold"),
    )
    for body, problem in cases:
        found = check_migration_plan("p", body)
        assert any(problem in p for p in found), (problem, found)


def backup_policy(**extra: object) -> dict:
    """A portable backup policy as Sonara's Vault exports it (Essential Protection)."""
    return {"format": "sonara.backup_policy", "version": 1, "name": "Essential Protection",
            "description": "The database and settings every night.",
            "policy": {"backup_type": "metadata", "categories": ["database", "configuration"],
                       "schedule": {"mode": "daily", "time": "03:00", "jitter_s": 600, "catch_up": True},
                       "full_every": {}, "encryption_required": False, "compression": "auto",
                       "retention": {"daily": 7, "weekly": 4, "monthly": 6, "min_verified": 1},
                       "verification": {"every_days": 7, "sample_percent": 100},
                       "restore_test": {"every_days": 30, "scope": "metadata"}, "limits": {}, "priority": "essential",
                       "failure": {"retries": 3, "notify_after": 1, "block_protected_operations": False},
                       "notify": {"min_severity": "warning"}, "rpo_minutes": 2880, "rto_minutes": None,
                       "protection_target": "none"},
            "destinations": [{"offsite": True, "encrypted": True, "independent": True, "immutable": False,
                              "label": "An encrypted off-site destination"}],
            **extra}  # fmt: skip


def test_backup_policy_files_are_checked() -> None:
    """Sonara Vault (Phase 40): portable backup policies hold the policy's own rules and what its destinations should
    be, never one server's destinations, libraries, keys or time zone, nor secrets, addresses, paths or ids."""
    import build_registry
    from check_registry import TEMPLATE_KINDS, check_backup_policy, check_template_manifest

    assert check_backup_policy("b", backup_policy()) == []
    assert "backup_policy" in TEMPLATE_KINDS and build_registry.KIND_PERMISSIONS["backup_policy"] == ["vault.manage"]
    manifest = {"id": "io.example.policy.nightly", "kind": "backup_policy", "version": "1.0.0",
                "content": backup_policy()}  # fmt: skip
    assert check_template_manifest("t", manifest) == []  # the content's version is the format's

    def inner(**changes: object) -> dict:
        body = copy.deepcopy(backup_policy())
        body["policy"].update(changes)
        return body

    cases = (
        (backup_policy(format="sonara-flow"), 'b.format: "sonara.backup_policy"'),
        (backup_policy(version=2), "b.version"),
        (backup_policy(extra=1), "unknown keys extra"),
        (backup_policy(name=""), "b.name"),
        (inner(destination_ids=["0f8fad5b-d9cb-469f-a165-70867728950e"]), "destination_ids: one server's"),
        (inner(library_root_ids=[]), "library_root_ids"),
        (inner(key_id="vk_0123456789"), "key_id"),
        (inner(schedule={"mode": "daily", "time": "03:00", "timezone": "Europe/Paris"}), "schedule.timezone"),
        (inner(teleport=True), "unknown keys teleport"),
        (inner(categories=[]), "policy.categories"),
        (inner(limits={"note": "s3://bucket/prefix"}), "address"),
        (inner(limits={"where": "/mnt/backups"}), "file path"),
        (inner(failure={"api_key": "x"}), "never hold credentials"),
        (backup_policy(destinations=[{"id": "0f8fad5b-d9cb-469f-a165-70867728950e"}]), "never a destination"),
        (backup_policy(destinations=[{"offsite": "yes"}]), "true or false"),
        (backup_policy(destinations=[{}] * 21), "up to 20"),
    )
    for body, problem in cases:
        found = check_backup_policy("b", body)
        assert any(problem in p for p in found), (problem, found)


def test_migration_plans_are_copied_in_from_sonara_templates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The official plan presets listed under "plans" become migration_plan templates (using one needs
    migration.use), next to the workflows and profiles; a bad preset stops the build."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    source, root = tmp_path / "Sonara-Templates", tmp_path / "registry"
    (source / "plans").mkdir(parents=True)
    (root / "templates").mkdir(parents=True)
    file = source / "plans" / "plex.sonara-migration-plan.json"
    file.write_text(json.dumps(plan()), encoding="utf-8")
    listing = {"templates": [], "plans": [{"file": "plans/plex.sonara-migration-plan.json",
                                           "id": "io.github.open-sonara.plan.plex", "tags": ["migration", "plex"]}]}  # fmt: skip
    (source / "templates.json").write_text(json.dumps(listing), encoding="utf-8")
    monkeypatch.setattr(build_registry, "ROOT", root)
    assert build_registry.import_workflows(source) == ["templates/plan-plex/releases/1.0.0/template.json"]
    copied = json.loads((root / "templates" / "plan-plex" / "template.json").read_text(encoding="utf-8"))
    assert copied["kind"] == "migration_plan" and copied["content"] == plan()
    assert copied["minimum_sonara_version"] == "1.10.0"
    bad = plan(version="1.1.0")
    bad["plan"]["matching"] = {"password": "hunter2"}
    file.write_text(json.dumps(bad), encoding="utf-8")
    with pytest.raises(SystemExit, match="never hold credentials"):
        build_registry.import_workflows(source)
    file.write_text(json.dumps(plan(version="1.1.0", description="Changed")), encoding="utf-8")
    assert build_registry.import_workflows(source) == ["templates/plan-plex/releases/1.1.0/template.json"]

    key = Ed25519PrivateKey.generate()  # a throwaway key: the official one signs only at the integrator's build
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    (root / "registry.pub").write_text(base64.b64encode(pub).decode() + "\n", encoding="ascii")
    build_registry.template_entries(key)
    entry = json.loads(
        (root / "official" / "templates" / "io.github.open-sonara.plan.plex.json").read_text(encoding="utf-8")
    )
    assert entry["kind"] == "migration_plan" and entry["categories"] == ["migration", "plex"]
    assert entry["requires"] == {"permissions": ["migration.use"], "modules": []}
    assert entry["documentation"].endswith("/plans/plex.sonara-migration-plan.json")
    (root / "entries").mkdir()
    built, _, problems = build_registry.build()
    assert problems == [] and len(json.loads(built)["entries"]) == 1
    assert check_local_templates(root) == []


def test_migration_plan_template_kind_and_command_line(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    index = copy.deepcopy(GOOD)
    index["entries"][1]["kind"] = "migration_plan"
    assert check_index(index) == [] and "migration_plan" in build_registry.TEMPLATE_KINDS
    good, bad = tmp_path / "good.json", tmp_path / "bad.json"
    good.write_text(json.dumps(plan()), encoding="utf-8")
    bad.write_text(json.dumps(plan(format_version=2)), encoding="utf-8")
    assert main(["--plan", str(good)]) == 0
    assert main(["--plan", str(good), "--plan", str(bad)]) == 1
    assert "bad.json.format_version: 1" in capsys.readouterr().err
