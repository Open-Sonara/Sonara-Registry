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


def design(**extra: object) -> dict:
    """A Blend cover design file (the content of a blend_artwork template), like Sonara-Templates' Round table."""
    return {"format": "sonara.blend_artwork", "version": 1, "name": "Round table",
            "description": "A circle with everyone's initials.",
            "design": {"layout": {"kind": "circles", "tiles": 12, "gap": 24, "margin": 70, "radius": 0},
                       "sources": ["initials", "artists", "covers"],
                       "gradient": {"source": "participants", "colors": [], "angle": 160, "shade": 30},
                       "text": {"show": True, "position": "top", "align": "center", "size": "small",
                                "color": "#ffffff"}},
            **extra}  # fmt: skip


def cover(**extra: object) -> dict:
    """An official cover design as Sonara-Templates keeps it: the whole template."""
    return {"id": "io.github.open-sonara.cover.round-table", "type": "template", "kind": "blend_artwork",
            "name": "Round table", "version": "1.0.0", "author": "Zoey Hart", "license": "AGPL-3.0-or-later",
            "description": "A circle with everyone's initials.", "sonara_api_version": "1",
            "minimum_sonara_version": "1.14.0", "tags": ["blend", "participants"], "content": design(), **extra}  # fmt: skip


def test_blend_cover_designs_are_checked() -> None:
    """Sonara Blend (Phase 42): a cover design holds only the layouts, pictures, colors and text Sonara's cover.py
    knows, read strictly, so no code, pictures or addresses, and nothing Sonara would refuse."""
    from check_registry import TEMPLATE_KINDS, check_cover, check_design, check_template_manifest

    assert check_design("d", design()) == []
    assert check_design("d", design(design={})) == []  # every part has a default: a grid of covers
    assert check_design("d", design(design={"layout": {"kind": "plain"}, "sources": []})) == []
    assert "blend_artwork" in TEMPLATE_KINDS and build_registry.KIND_PERMISSIONS["blend_artwork"] == ["blend.use"]
    manifest = {"id": "io.example.cover.shelf", "kind": "blend_artwork", "version": "1.0.0", "content": design()}
    assert check_template_manifest("t", manifest) == []  # the content's version is the format's
    assert any("t.content.design.layout.tiles" in p for p in check_template_manifest(
        "t", {**manifest, "content": design(design={"layout": {"tiles": 40}})}))  # fmt: skip

    def inner(part: str, **changes: object) -> dict:
        body = copy.deepcopy(design())
        body["design"][part].update(changes)
        return body

    cases = (
        ("x", "a Blend cover file"),
        (design(format="sonara-flow"), 'd.format: "sonara.blend_artwork"'),
        (design(version=2), "d.version: 1"),
        (design(version=True), "d.version: 1"),
        (design(script="alert(1)"), "d.script: unknown field"),
        (design(name=" \u200b\t"), "d.name: 1 to 100"),
        (design(name="x" * 101), "d.name: 1 to 100"),
        (design(description="x" * 1001), "d.description"),
        (design(design=[]), "d.design: an object"),
        (design(design={"image": "https://example.com/a.png"}), "d.design.image: unknown field"),
        (inner("layout", kind="hexagons"), "d.design.layout.kind: one of grid, row, circles, plain"),
        (inner("layout", tiles=17), "d.design.layout.tiles: a whole number from 1 to 16"),
        (inner("layout", tiles="4"), "d.design.layout.tiles"),
        (inner("layout", gap=4.0), "d.design.layout.gap"),
        (inner("layout", background="url(x)"), "d.design.layout.background: unknown field"),
        (inner("gradient", colors=["red"]), "d.design.gradient.colors: at most 4 colors"),
        (inner("gradient", colors=["#000000"] * 5), "d.design.gradient.colors: at most 4 colors"),
        (inner("gradient", source="fixed"), "colors belong to the source fixed"),
        (inner("gradient", colors=["#1d4ed8"]), "colors belong to the source fixed"),
        (inner("gradient", angle=360), "d.design.gradient.angle"),
        (inner("text", show="yes"), "d.design.text.show: true or false"),
        (inner("text", color="white"), "d.design.text.color: a color like"),
        (inner("text", size="huge"), "d.design.text.size"),
        (inner("text", position="middle"), "top or bottom with the layout circles"),
        (design(design={"sources": ["covers", "covers"]}), "d.design.sources: each one once"),
        (design(design={"sources": ["photos"]}), "d.design.sources: at most 3 of covers, artists, initials"),
        (design(design={"sources": []}), "none for the layout plain"),
        (design(design={"layout": {"kind": "plain"}}), "none for the layout plain"),  # covers by default
        (design(description="x" * 17000), "at most 16 KB"),
    )
    for body, problem in cases:
        found = check_design("d", body)
        assert any(problem in p for p in found), (problem, found)
    assert check_design("d", inner("text", position="middle", show=False)) == []

    assert check_cover("c", cover()) == []
    assert check_cover("c", cover(), "io.github.open-sonara.cover.round-table") == []
    cases = (
        (cover(), "lists it as io.github.open-sonara.cover.other", "io.github.open-sonara.cover.other"),
        (cover(kind="layout"), 'c.kind: "blend_artwork"', None),
        (cover(license="MIT"), "c.license: AGPL-3.0-or-later", None),
        (cover(minimum_sonara_version="1.13.0"), "1.14.0 or later", None),
        (cover(maximum_sonara_version="2"), "c.maximum_sonara_version: a version like", None),
        (cover(description=""), "c.description", None),
        (cover(tags=["x" * 41]), "c.tags", None),
        (cover(signature="x"), "c.signature: unknown field", None),
        (cover(content=design(name="Square table")), "c.content.name: the same as the template's name", None),
        (cover(content=design(design={"layout": {"radius": 101}})), "c.content.design.layout.radius", None),
    )
    for body, problem, listed in cases:
        found = check_cover("c", body, listed)
        assert any(problem in p for p in found), (problem, found)


def test_blend_covers_are_copied_in_from_sonara_templates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The official cover designs listed under "covers" are whole blend_artwork templates (using one needs
    blend.use), copied as they are; a bad design, or an id or tags other than the listing's, stops the build."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    source, root = tmp_path / "Sonara-Templates", tmp_path / "registry"
    (source / "covers").mkdir(parents=True)
    (root / "templates").mkdir(parents=True)
    file = source / "covers" / "round-table.json"
    file.write_text(json.dumps(cover()), encoding="utf-8")
    item = {"id": "io.github.open-sonara.cover.round-table", "file": "covers/round-table.json",
            "tags": ["blend", "participants"]}  # fmt: skip
    (source / "templates.json").write_text(json.dumps({"templates": [], "covers": [item]}), encoding="utf-8")
    monkeypatch.setattr(build_registry, "ROOT", root)
    assert build_registry.import_workflows(source) == ["templates/cover-round-table/releases/1.0.0/template.json"]
    copied = json.loads((root / "templates" / "cover-round-table" / "template.json").read_text(encoding="utf-8"))
    assert copied == cover()
    assert build_registry.import_workflows(source) == []  # nothing new
    for bad, problem in (
        (cover(version="1.1.0", content=design(design={"layout": {"kind": "hexagons"}})), "layout.kind: one of"),
        (cover(version="1.1.0", id="io.github.open-sonara.cover.other"), "templates.json lists it as"),
        (cover(version="1.1.0", tags=["blend"]), "its tags and the ones templates.json lists differ"),
    ):
        file.write_text(json.dumps(bad), encoding="utf-8")
        with pytest.raises(SystemExit, match=problem):
            build_registry.import_workflows(source)
    file.write_text(json.dumps(cover(description="Changed", content=design(description="Changed"))), encoding="utf-8")
    with pytest.raises(SystemExit, match="bump"):
        build_registry.import_workflows(source)
    file.write_text(json.dumps(cover(version="1.1.0")), encoding="utf-8")
    assert build_registry.import_workflows(source) == ["templates/cover-round-table/releases/1.1.0/template.json"]

    key = Ed25519PrivateKey.generate()  # a throwaway key: the official one signs only at the integrator's build
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    (root / "registry.pub").write_text(base64.b64encode(pub).decode() + "\n", encoding="ascii")
    build_registry.template_entries(key)
    entry = json.loads(
        (root / "official" / "templates" / "io.github.open-sonara.cover.round-table.json").read_text(encoding="utf-8")
    )
    assert entry["kind"] == "blend_artwork" and entry["categories"] == ["blend", "participants"]
    assert entry["requires"] == {"permissions": ["blend.use"], "modules": []}
    assert entry["documentation"].endswith("/covers/round-table.json")
    assert [r["version"] for r in entry["releases"]] == ["1.1.0", "1.0.0"]
    assert entry["releases"][0]["minimum_sonara_version"] == "1.14.0"
    (root / "entries").mkdir()
    built, _, problems = build_registry.build()
    assert problems == [] and len(json.loads(built)["entries"]) == 1
    assert check_local_templates(root) == []


def test_blend_artwork_template_kind_and_command_line(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    index = copy.deepcopy(GOOD)
    index["entries"][1]["kind"] = "blend_artwork"
    assert check_index(index) == [] and "blend_artwork" in build_registry.TEMPLATE_KINDS
    good, bad = tmp_path / "good.json", tmp_path / "bad.json"
    good.write_text(json.dumps(design()), encoding="utf-8")
    bad.write_text(json.dumps(design(version=2)), encoding="utf-8")
    assert main(["--design", str(good)]) == 0
    assert main(["--design", str(good), "--design", str(bad)]) == 1
    assert "bad.json.version: 1" in capsys.readouterr().err


def dashboard(**extra: object) -> dict:
    """A dashboard as Sonara Insights exports it (the content of an insights_dashboard template)."""
    return {"format": "sonara-insights", "format_version": 1, "kind": "dashboard", "name": "Listening habits",
            "description": "How you listen.", "icon": "chart-line",
            "config": {"period": {"preset": "last_90"}, "compare": "previous", "sections": [
                {"title": "How it ends", "widgets": [
                    {"id": "rates", "type": "line", "title": "Week by week", "size": {"w": 4, "h": 1},
                     "query": {"dataset": "listening", "metrics": ["completion_rate", "skip_rate"],
                               "dimensions": ["week"]}},
                    {"id": "endings", "type": "donut", "size": {"w": 2, "h": 2}, "query": {
                        "dataset": "listening", "metrics": ["starts"], "dimensions": ["outcome"], "limit": 5,
                        "other": True, "sort": [{"by": "starts", "direction": "desc"}],
                        "filters": {"all": [{"field": "network", "op": "eq", "value": "remote"},
                                            {"not": {"field": "year", "op": "between", "value": [1990, 1999]}}]}}},
                    {"id": "top", "type": "bar", "preset": "top_artists", "compare": "none",
                     "filters": {"field": "artist", "op": "in", "value": ["@1"]}},
                    {"id": "words", "type": "text", "options": {"text": "Plays count from half a minute."}}]}]},
            "entities": {"@1": {"kind": "artist", "name": "Alpha", "by": None, "mbid": None}},
            "min_sonara": "1.15.0", **extra}  # fmt: skip


def report(**extra: object) -> dict:
    """A report as Sonara Insights exports it, with a suggested schedule."""
    return {"format": "sonara-insights", "format_version": 1, "kind": "report", "name": "My month in music",
            "description": "The month that just ended.",
            "config": {"period": {"preset": "last_month"}, "widgets": [
                {"id": "tracks", "type": "table", "title": "Tracks of the month", "size": {"w": 4, "h": 2},
                 "query": {"dataset": "listening", "metrics": ["plays"], "dimensions": ["track"], "limit": 20}}]},
            "schedule": {"mode": "monthly", "time": "06:00", "day_of_month": 1}, "min_sonara": "1.15.0",
            **extra}  # fmt: skip


def card(**extra: object) -> dict:
    """A statistics card design (the content of an insights_card template)."""
    return {"format": "sonara.insights_card", "version": 1, "name": "Liner notes", "description": "Cream on green.",
            "design": {"format": "square", "layout": "poster", "align": "left", "artwork": "tile",
                       "colors": {"background": ["#12392c", "#0c2a21"], "angle": 180, "text": "#f7efd9",
                                  "accent": "#e8b13f"},
                       "show_period": True, "show_name": False, "show_mark": True}, **extra}  # fmt: skip


def insights_template(content: dict, kind: str, name: str, **extra: object) -> dict:
    """An official Insights template as Sonara-Templates keeps it: the whole template."""
    return {"id": f"io.github.open-sonara.{kind.removeprefix('insights_')}.{name}", "type": "template", "kind": kind,
            "name": content["name"], "version": "1.0.0", "author": "Zoey Hart", "license": "AGPL-3.0-or-later",
            "description": content["description"], "sonara_api_version": "1", "minimum_sonara_version": "1.15.0",
            "tags": ["insights"], "content": content, **extra}  # fmt: skip


def test_insights_dashboards_and_reports_are_checked() -> None:
    """Sonara Insights (Phase 43): a dashboard or a report is a definition Sonara could read, without an id or a time
    zone of one server."""
    from check_registry import TEMPLATE_KINDS, check_insights, check_template_manifest

    assert check_insights("i", dashboard(), "dashboard") == [] and check_insights("i", report(), "report") == []
    assert check_insights("i", dashboard(config={}), "dashboard") == []  # an empty page to start from
    for kind in ("insights_dashboard", "insights_report", "insights_card"):
        assert kind in TEMPLATE_KINDS and kind in build_registry.TEMPLATE_KINDS
        assert build_registry.KIND_PERMISSIONS[kind] == ["insights.use"]
    for kind, content in (("insights_dashboard", dashboard()), ("insights_report", report()), ("insights_card", card())):
        manifest = {"id": "io.example.insights.mine", "kind": kind, "version": "1.0.0", "content": content}
        assert check_template_manifest("t", manifest) == []
        assert check_template_manifest("t", {**manifest, "content": {**content, "extra": 1}}) == [
            "t.content.extra: unknown field"
        ]
    wrong = {"id": "io.example.insights.mine", "kind": "insights_report", "version": "1.0.0", "content": dashboard()}
    assert check_template_manifest("t", wrong) == ['t.content.kind: "report"']

    def widget(n: int = 0, **changes: object) -> dict:
        body = copy.deepcopy(dashboard())
        body["config"]["sections"][0]["widgets"][n].update(changes)
        return body

    def query(**changes: object) -> dict:
        body = copy.deepcopy(dashboard())
        body["config"]["sections"][0]["widgets"][0]["query"].update(changes)
        return body

    def config(**changes: object) -> dict:
        return dashboard(config={**copy.deepcopy(dashboard()["config"]), **changes})

    def filtered(value: object) -> dict:
        return config(filters=value)

    deep: dict = {"field": "genre", "op": "empty"}
    for _ in range(6):
        deep = {"not": deep}
    here = "i.config.sections[0].widgets[0]"
    cases = (
        ("x", "a dashboard file"),
        (dashboard(format="sonara-flow"), 'i.format: "sonara-insights"'),
        (dashboard(format_version=2), "i.format_version: 1"),
        (dashboard(format_version=True), "i.format_version: 1"),
        (dashboard(name="x" * 121), "i.name: 1 to 120"),
        (dashboard(min_sonara="soon"), "i.min_sonara: a version like"),
        (dashboard(schedule={"mode": "daily"}), "only reports have one"),
        (dashboard(entities=[]), "i.entities: an object of at most 500"),
        (dashboard(entities={"@1": {"kind": "artist", "name": "Alpha", "id": 7}}), "i.entities.@1.id: unknown field"),
        (dashboard(entities={}), "@1 isn't one of the file's entities"),
        (config(period={"preset": "last_decade"}), "i.config.period.preset: one of today"),
        (config(period={"preset": "year", "spec": "year:2015"}), "one of preset, from and to, or spec"),
        (config(period={"from": "2026-03-02", "to": "2026-03-01"}), "days like 2026-03-02"),
        (config(compare="none"), "i.config.compare: previous, year_before or a period"),
        (config(columns=3), "i.config.columns: 4"),
        (config(widgets=[]), "i.config.widgets: unknown field"),
        (config(sections=[{"title": "", "widgets": []}] * 21), "i.config.sections: at most 20"),
        (config(sections=[{"widgets": [{"id": f"w{n}", "type": "bar", "preset": "top_artists"} for n in range(41)]}]),
         "at most 40 widgets"),
        (widget(id="endings"), "the id of another widget here"),
        (widget(id="a b"), f"{here}.id"),
        (widget(type="pie"), f"{here}.type: one of stat, line"),
        (widget(size={"w": 5, "h": 1}), f"{here}.size.w: a whole number from 1 to 4"),
        (widget(size={"w": "4"}), f"{here}.size.w"),
        (widget(html="<b>"), f"{here}.html: unknown field"),
        (widget(preset="top_artists"), "either a question (query) or a ready-made one (preset)"),
        (widget(options={"text": "x"}), "a text widget has a text, and only that kind"),
        (widget(options={"module": {"module_id": "io.example.x", "key": "a"}}), "a module's widget says which module"),
        (widget(options={"metric": "plays"}), f"{here}.options.metric: one of the numbers"),
        (widget(type="donut", query={"dataset": "listening", "metrics": ["plays"]}), "donut takes 1 groupings, not 0"),
        (widget(type="scatter", query={"dataset": "x", "metrics": ["a"], "dimensions": ["b"]}), "takes 2 to 6 numbers"),
        (widget(3, filters={"field": "genre", "op": "empty"}), "asks nothing"),
        (query(period={"preset": "year"}), "belongs to the widget or to the whole page"),
        (query(sql="select 1"), f"{here}.query.sql: unknown field"),
        (query(dataset="Listening; drop"), f"{here}.query.dataset"),
        (query(metrics=[]), f"{here}.query.metrics: 1 to 6 keys"),
        (query(metrics=["plays", "plays"]), "each one once"),
        (query(dimensions=["a", "b", "c", "d"]), f"{here}.query.dimensions: 0 to 3 keys"),
        (query(limit=501), f"{here}.query.limit: a whole number from 1 to 500"),
        (query(sort=[{"by": "plays"}]), f"{here}.query.sort: by one of its numbers or groupings"),
        (query(sort=[{"by": "skip_rate", "direction": "up"}]), f"{here}.query.sort: at most 3"),
        (filtered({"all": [], "any": []}), "exactly one of all, any and not"),
        (filtered({"field": "genre", "op": "like", "value": "x"}), "i.config.filters.op: one of eq"),
        (filtered({"field": "genre", "op": "in", "value": "x"}), "a list of 1 to 200 values"),
        (filtered({"field": "genre", "op": "eq", "value": ["x"]}), "i.config.filters.value: one value"),
        (filtered({"field": "genre", "op": "empty", "value": 1}), "takes no value"),
        (filtered(deep), "at most 5 levels deep"),
        (filtered({"all": [{"field": "genre", "op": "empty"}] * 61}), "at most 60 conditions"),
        (filtered({"field": "device", "op": "eq", "value": "0f8fad5b-d9cb-469f-a165-70867728950e"}), "a UUID"),
        (widget(3, options={"text": "x" * 4001}), "at most 4000 characters"),
    )
    for body, problem in cases:
        found = check_insights("i", body, "dashboard")
        assert any(problem in p for p in found), (problem, found)

    daily = {"mode": "daily", "time": "06:00"}
    cases = (
        (report(config={"widgets": []}), "1 to 40 widgets"),
        (report(config={"sections": []}), "i.config.sections: unknown field"),
        (report(schedule={"mode": "hourly"}), "i.schedule: an object whose mode is one of daily"),
        (report(schedule={**daily, "timezone": "Europe/Paris"}), "i.schedule.timezone: the time zone is the one of"),
        (report(schedule={**daily, "time": "25:00"}), "i.schedule.time: a time like 08:00"),
        (report(schedule={**daily, "days": ["mon"]}), "i.schedule.days: not part of a daily schedule"),
        (report(schedule={"mode": "weekly", "days": ["someday"]}), "i.schedule.days: at least one of mon"),
        (report(schedule={"mode": "monthly", "day_of_month": 32}), "i.schedule.day_of_month"),
        (report(schedule={"mode": "yearly", "month": 2, "day_of_month": 30}), "month 2 has no day 30"),
        (report(schedule={"mode": "cron", "cron": "0 8 * *"}), "i.schedule.cron"),
    )
    for body, problem in cases:
        found = check_insights("i", body, "report")
        assert any(problem in p for p in found), (problem, found)
    for schedule in (None, daily, {"mode": "weekly", "days": ["fri"]}, {"mode": "cron", "cron": "0 8 * * 1"},
                     {"mode": "yearly", "month": 2, "day_of_month": 29}):  # fmt: skip
        assert check_insights("i", report(schedule=schedule), "report") == []


def test_insights_cards_are_checked() -> None:
    """A card design holds what Sonara's render/cards.py knows and nothing else, and its colors can be read, also where
    two backgrounds run into each other."""
    from check_registry import check_card

    assert check_card("c", card()) == []
    assert check_card("c", card(design={})) == []  # every part has a default

    def design(**changes: object) -> dict:
        return card(design={**card()["design"], **changes})

    def colors(**changes: object) -> dict:
        return design(colors={**card()["design"]["colors"], **changes})

    cases = (
        ("x", "a statistics card file"),
        (card(format="sonara.blend_artwork"), 'c.format: "sonara.insights_card"'),
        (card(version=2), "c.version: 1"),
        (card(version=True), "c.version: 1"),
        (card(svg="<svg/>"), "c.svg: unknown field"),
        (card(name=" \u200b"), "c.name: 1 to 100"),
        (card(description="x" * 17000), "at most 16 KB"),
        (card(design=None), "c.design: an object"),
        (design(image="https://example.com/a.png"), "c.design.image: unknown field"),
        (design(format="banner"), "c.design.format: one of story, square, wide"),
        (design(layout=None), "c.design.layout: one of stack, poster"),
        (design(show_name="yes"), "c.design.show_name: true or false"),
        (design(colors=[]), "c.design.colors: an object"),
        (colors(angle=360), "c.design.colors.angle: a whole number from 0 to 359"),
        (colors(background=[]), "c.design.colors.background: 1 to 3 colors"),
        (colors(background=["#12392c"] * 4), "c.design.colors.background: 1 to 3 colors"),
        (colors(text="cream"), "c.design.colors.text: a color like"),
        (colors(border="#ffffff"), "c.design.colors.border: unknown field"),
        (colors(text="#3a6a58"), "c.design.colors.text: too close to the background"),
        (colors(accent="#1d4a3b"), "needs 3:1"),
        # black can be read on the red and on the green, but not on the brown between them
        (colors(background=["#ff0000", "#00a000"], text="#000000"), "c.design.colors.text: too close"),
    )
    for body, problem in cases:
        found = check_card("c", body)
        assert any(problem in p for p in found), (problem, found)
    for alone in ("#ff0000", "#00a000"):
        assert check_card("c", colors(background=[alone], text="#000000", accent="#000000")) == []


def test_official_insights_templates_are_checked() -> None:
    """The official ones are whole templates for Sonara 1.15.0 or later that name nothing of one server."""
    from check_registry import check_insights_template

    page = insights_template(dashboard(), "insights_dashboard", "habits")
    assert check_insights_template("t", page, "io.github.open-sonara.dashboard.habits", "insights_dashboard") == []
    assert check_insights_template("t", insights_template(report(), "insights_report", "month")) == []
    assert check_insights_template("t", insights_template(card(), "insights_card", "liner-notes")) == []
    nameless = dashboard(entities={"@1": {"kind": "device", "name": None}})
    linked = copy.deepcopy(dashboard())
    linked["config"]["sections"][0]["widgets"][3]["options"]["text"] = "See https://music.example.org"
    cases = (
        ({**page, "kind": "blend_artwork"}, "t.kind: insights_dashboard", "insights_dashboard"),
        ({**page, "kind": ["insights_card"]}, "t.kind: insights_dashboard, insights_report, insights_card", None),
        ({**page, "minimum_sonara_version": "1.14.0"}, "1.15.0 or later (Sonara Insights came with 1.15.0)", None),
        ({k: v for k, v in page.items() if k != "minimum_sonara_version"}, "1.15.0 or later", None),
        ({**page, "license": "MIT"}, "t.license: AGPL-3.0-or-later", None),
        ({**page, "name": "Other"}, "t.content.name: the same as the template's name", None),
        ({**page, "content": dashboard(min_sonara="1.16.0")}, "t.content.min_sonara: the same as", None),
        ({**page, "content": nameless}, "t.content.entities.@1: a name", None),
        ({**page, "content": linked}, "t.content: holds an address", None),
        ({**page, "content": None}, "t.content: a dashboard file", None),
    )
    for body, problem, kind in cases:
        found = check_insights_template("t", body, None, kind)
        assert any(problem in p for p in found), (problem, found)


def test_insights_templates_are_copied_in_from_sonara_templates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The official dashboards, reports and card designs are whole templates (using one needs insights.use), copied as
    they are into folders of their own; a file in the wrong list stops the build."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    source, root = tmp_path / "Sonara-Templates", tmp_path / "registry"
    (root / "templates").mkdir(parents=True)
    (root / "entries").mkdir()
    listing: dict[str, list] = {"templates": []}
    made = {}
    for key, kind, content in (("dashboards", "insights_dashboard", dashboard()), ("reports", "insights_report", report()),
                               ("cards", "insights_card", card())):  # fmt: skip
        (source / key).mkdir(parents=True)
        made[key] = insights_template(content, kind, "mine")
        (source / key / "mine.json").write_text(json.dumps(made[key]), encoding="utf-8")
        listing[key] = [{"id": made[key]["id"], "file": f"{key}/mine.json", "tags": ["insights"]}]
    (source / "templates.json").write_text(json.dumps(listing), encoding="utf-8")
    monkeypatch.setattr(build_registry, "ROOT", root)
    assert build_registry.import_workflows(source) == [
        f"templates/{one}-mine/releases/1.0.0/template.json" for one in ("dashboard", "report", "card")
    ]
    assert json.loads((root / "templates/report-mine/template.json").read_text(encoding="utf-8")) == made["reports"]
    assert build_registry.import_workflows(source) == []  # nothing new
    (source / "cards" / "mine.json").write_text(json.dumps({**made["reports"], "id": made["cards"]["id"]}), encoding="utf-8")
    with pytest.raises(SystemExit, match=r"cards/mine.json.kind: insights_card"):
        build_registry.import_workflows(source)

    key = Ed25519PrivateKey.generate()  # a throwaway key: the official one signs only at the integrator's build
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    (root / "registry.pub").write_text(base64.b64encode(pub).decode() + "\n", encoding="ascii")
    build_registry.template_entries(key)
    built, _, problems = build_registry.build()
    entries = {e["kind"]: e for e in json.loads(built)["entries"]}
    assert problems == [] and set(entries) == {"insights_dashboard", "insights_report", "insights_card"}
    for kind, folder in (("insights_dashboard", "dashboards"), ("insights_report", "reports"), ("insights_card", "cards")):
        assert entries[kind]["requires"] == {"permissions": ["insights.use"], "modules": []}
        assert entries[kind]["documentation"].endswith(f"/{folder}/mine.json")
        assert entries[kind]["categories"] == ["insights"]
        assert entries[kind]["releases"][0]["minimum_sonara_version"] == "1.15.0"
    assert check_index(json.loads(built)) == [] and check_local_templates(root) == []


def test_insights_files_on_the_command_line(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    good = []
    for name, body in (("dashboard", dashboard()), ("report", report()), ("card", card())):
        good += ["--insights", str(tmp_path / f"{name}.json")]
        (tmp_path / f"{name}.json").write_text(json.dumps(body), encoding="utf-8")
    assert main(good) == 0 and "3 Insights files, 0 Visualizer files, 0 problems" in capsys.readouterr().out
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(report(config={"widgets": []})), encoding="utf-8")
    assert main([*good, "--insights", str(bad)]) == 1
    assert "bad.json.config: 1 to 40 widgets" in capsys.readouterr().err


# --- Sonara Visualizer (Phase 44) ------------------------------------------------------------------------------------


def preset(**extra: object) -> dict:
    """A small preset file of the Visualizer made of layers Sonara has."""
    return {"format": "sonara.visualizer.preset", "version": 1,
            "meta": {"name": "Embers", "description": "Sparks rising over a dark glow.", "author": "Zoey Hart",
                     "version": "1.0.0", "license": "AGPL-3.0-or-later", "category": "particles", "tags": ["calm"]},
            "accessibility": {"flashing": "none", "motion": "low"},
            "scene": {"layers": [{"id": "glow", "type": "gradient", "params": {"shape": "radial", "brightness": 0.5}},
                                 {"id": "sparks", "type": "particles", "params": {"count": 400, "shape": "spark"}}],
                      "mappings": [{"id": "lift", "source": "energy", "target": "layers.sparks.params.speed",
                                    "mode": "add", "min": 0, "max": 0.2, "attack": 400, "release": 1200}]},
            "controls": [{"id": "sparks", "label": "Sparks", "type": "number",
                          "targets": [{"path": "layers.sparks.params.count", "min": 100, "max": 2000}]}],
            **extra}  # fmt: skip


def collection(**extra: object) -> dict:
    return {"format": "sonara.visualizer.collection", "version": 1, "name": "Evenings", "description": "Calm ones.",
            "items": [{"preset": "builtin:aurora", "weight": 1}, {"preset": "embers", "weight": 2}],
            "order": "weighted", "switch": {"on": "time", "seconds": 300},
            "transition": {"type": "crossfade", "duration": 2}, "device_types": ["tv"], "presets": {"embers": preset()},
            **extra}  # fmt: skip


def timeline(**extra: object) -> dict:
    return {"format": "sonara.visualizer.timeline", "version": 1,
            "meta": {"name": "The drop", "description": "Brighter at the drop.", "author": "Zoey Hart", "license": "AGPL-3.0-or-later"},
            "recording": {"title": "A song", "artist": "Somebody", "duration": 200.5},
            "markers": [{"id": "drop", "time": 61.5, "kind": "drop", "label": "Drop", "basis": "person"}],
            "tracks": [{"id": "looks", "target": "preset", "keys": [{"time": 0, "value": "builtin:aurora"},
                                                                    {"time": 61.5, "value": "builtin:pulse"}]}],
            **extra}  # fmt: skip


def overlay(**options: object) -> dict:
    return {"options": {"preset": "builtin:minimal", "elements": [{"id": "visual", "kind": "visual"},
                                                                 {"id": "track", "kind": "track", "x": 4, "y": 80,
                                                                  "width": 60, "height": 14}], **options}}  # fmt: skip


VISUAL_PREFIXES = {"visualizer_preset": "visual", "visualizer_collection": "visuals", "visualizer_timeline": "timeline",
                   "visualizer_overlay": "overlay"}  # fmt: skip


def visual_template(content: dict, kind: str, name: str, **extra: object) -> dict:
    """An official Visualizer template as Sonara-Templates keeps it: the whole template."""
    about = content.get("meta") if kind in ("visualizer_preset", "visualizer_timeline") else content
    return {"id": f"io.github.open-sonara.{VISUAL_PREFIXES[kind]}.{name}", "type": "template", "kind": kind,
            "name": (about or {}).get("name") or "Lower third", "version": "1.0.0", "author": "Zoey Hart",
            "license": "AGPL-3.0-or-later", "description": (about or {}).get("description") or "For streaming software.",
            "sonara_api_version": "1", "minimum_sonara_version": "1.16.0", "tags": ["visualizer"], "content": content,
            **extra}  # fmt: skip


def _picture(data: bytes) -> str:
    return base64.b64encode(data).decode()


def test_visualizer_rules_are_the_same_as_sonara_templates() -> None:
    """The Visualizer's rules are one block, the same in Sonara-Templates' check (when it is checked out next to this
    repository), and the catalog they read is the same copy of Sonara's."""
    here = Path(__file__).resolve().parent
    there = next((p / "scripts" for p in (here.parents[1] / "Sonara-Templates", here.parents[1] / "sonara-templates")
                  if (p / "scripts" / "check_templates.py").exists()), None)  # fmt: skip
    if there is None:
        pytest.skip("Sonara-Templates isn't checked out next to this repository")

    def block(text: str, end: str) -> str:
        start = text.index("# Sonara Visualizer (Sonara 1.16.0, Phase 44)")
        return text[start : text.index(end, start)]

    ours = block((here / "check_registry.py").read_text(encoding="utf-8"), "def check_template_manifest(")
    theirs = block((there / "check_templates.py").read_text(encoding="utf-8"), "# the lists of templates.json")
    assert ours == theirs
    catalog = json.loads((here / "visualizer_catalog.json").read_text(encoding="utf-8"))
    assert catalog == json.loads((there / "visualizer_catalog.json").read_text(encoding="utf-8"))


def test_visualizer_presets_are_checked() -> None:
    """Presets with Sonara's rules, read strictly: what Sonara would leave out or change is a problem, and a preset
    says at least as much flashing and motion as Sonara works out."""
    from check_registry import check_visualizer, read_visualizer_preset, viz_floor, viz_requirements

    assert check_visualizer("p", preset(), "preset") == []
    problems, document = read_visualizer_preset("p", preset())
    assert problems == [] and document is not None
    assert document["controls"][0]["default"] == 0.157895  # (400 - 100) / (2000 - 100), as Sonara works it out
    assert viz_floor(document) == ("none", "low")
    assert viz_requirements(document)["backends"] == ["webgl2", "canvas2d"]
    flashing = copy.deepcopy(preset())
    flashing["scene"]["mappings"].append({"id": "hit", "source": "beat", "target": "layers.glow.params.brightness",
                                          "min": 0, "max": 1})  # fmt: skip
    drawn = copy.deepcopy(preset())
    drawn["scene"]["layers"][1]["params"]["image"] = "asset:spark"
    drawn["scene"]["layers"][1]["params"]["shape"] = "image"
    pictured = {**drawn, "assets": [{"id": "spark", "name": "Spark", "mime": "image/png", "data": _picture(b"GIF89a")}]}
    named = copy.deepcopy(preset())
    named["meta"]["name"] = "<b>Embers</b>"
    cases = (
        ({**preset(), "version": 2}, "p.version: was made with a newer version"),
        ({**preset(), "scene": {**preset()["scene"], "glitter": True}}, "p.scene.glitter: unknown field"),
        (
            {**preset(), "scene": {"layers": [{"id": "x", "type": "laser"}]}},
            "p.scene.layers.0.type: Sonara has no layer",
        ),
        (flashing, "p.accessibility.flashing: It flashes more than it says: at least 'strong'"),
        (named, "p.meta.name: has to be plain text"),
        (
            {**preset(), "controls": [{**preset()["controls"][0], "default": 0.9}]},
            "p.controls.0.default: is worked out",
        ),
        (drawn, "p.scene.layers.1.params.image: there is no picture 'spark' in this file"),
        (pictured, "p.assets.0.data: isn't a picture of the kind image/png"),
        (
            {**preset(), "meta": {**preset()["meta"], "category": "lasers"}},
            "p.meta.category: 'lasers' isn't a category",
        ),
    )
    for body, problem in cases:
        found = check_visualizer("p", body, "preset")
        assert any(problem in p for p in found), (problem, found)
    unused = {**preset(), "assets": [{"id": "spark", "name": "Spark", "mime": "image/png",
                                      "data": _picture(b"\x89PNG\r\n\x1a\n")}]}  # fmt: skip
    assert check_visualizer("p", unused, "preset") == ["p.assets.spark: isn't used by any layer"]


def test_visualizer_collections_timelines_and_overlays_are_checked() -> None:
    from check_registry import check_visualizer, check_visualizer_file, visualizer_facts

    assert check_visualizer("c", collection(), "collection") == []
    assert check_visualizer("t", timeline(), "timeline") == []
    assert check_visualizer("o", overlay(), "overlay") == []
    assert [check_visualizer_file("f", f) for f in (preset(), collection(), timeline(), overlay())] == [[], [], [], []]
    facts = visualizer_facts("visualizer_collection", collection())
    assert facts is not None and (facts["flashing"], facts["motion"], facts["presets"]) == ("none", "low", 2)
    assert visualizer_facts("visualizer_preset", preset()) == {
        "category": "particles", "flashing": "none", "motion": "low", "backends": ["webgl2", "canvas2d"]}  # fmt: skip
    assert visualizer_facts("visualizer_overlay", overlay()) is None
    spare = collection(presets={"embers": preset(), "spare": preset()})
    broken = collection(presets={"embers": {**preset(), "scene": {"layers": [{"id": "x", "type": "laser"}]}}})
    uuid = "2f1c7c3e-55b8-4a52-9d64-1f1e8c1a0b2c"
    cases = (
        (collection(items=[{"preset": "builtin:nothing"}]), "collection", "Sonara has no built-in preset 'nothing'"),
        (collection(items=[{"preset": "builtin:aurora"}, {"preset": "builtin:aurora"}]), "collection", "is there twice"),
        (spare, "collection", "c.presets.spare: isn't one of the items"),
        (broken, "collection", "c.presets.embers.scene.layers.0.type: Sonara has no layer"),
        (collection(transition={"type": "wipe"}), "collection", "c.transition.type: one of"),
        (collection(switch={"on": "time", "seconds": 5}), "collection", "c.switch.seconds: a whole number from 10"),
        (collection(device_types=["car"]), "collection", "c.device_types: each once"),
        (timeline(recording={}), "timeline", "t.recording: has to say which recording"),
        (timeline(lyrics=["la"]), "timeline", "t.lyrics: unknown field"),
        (timeline(tracks=[{"id": "x", "target": "layers.x.foo", "keys": []}]), "timeline", "nothing can be moved"),
        (timeline(tracks=[{"id": "x", "target": "preset", "keys": [{"time": 0, "value": f"preset:{uuid}"}]}]),
         "timeline", "a preset that comes with Sonara"),
        (timeline(markers=[{"id": "m", "time": 9, "end": 3}]), "timeline", "t.markers.0.end: is before its beginning"),
        (overlay(player=uuid), "overlay", "o.options.player: a template can't name a device"),
        (overlay(preset=f"preset:{uuid}"), "overlay", "o.options.preset: a preset that comes with Sonara"),
        (overlay(elements=[{"id": "a", "kind": "visual"}, {"id": "a", "kind": "track"}]), "overlay", "an id of its own"),
        (overlay(width=100), "overlay", "o.options.width: a whole number from 160 to 3840"),
        (overlay(token="abc"), "overlay", "o.options.token: unknown field"),
        (overlay(preset=None, controls={"speed": 1}), "overlay", "o.options.controls: choose a preset first"),
    )  # fmt: skip
    for body, kind, problem in cases:
        found = check_visualizer(kind[0], body, kind)
        assert any(problem in p for p in found), (problem, found)


def test_official_visualizer_templates_are_checked() -> None:
    """The official ones are whole templates for Sonara 1.16.0 or later: original presets under the official license
    that say how much they flash and move, at most 400 KB, naming nothing of one server."""
    from check_registry import check_visualizer_template

    page = visual_template(preset(), "visualizer_preset", "embers")
    assert check_visualizer_template("t", page, "io.github.open-sonara.visual.embers", "visualizer_preset") == []
    for content, kind in ((collection(), "visualizer_collection"), (timeline(), "visualizer_timeline"),
                          (overlay(), "visualizer_overlay")):  # fmt: skip
        assert check_visualizer_template("t", visual_template(content, kind, "mine")) == []
    borrowed = copy.deepcopy(preset())
    borrowed["meta"]["based_on"] = {"name": "Aurora", "author": "Sonara"}
    linked = copy.deepcopy(preset())
    linked["meta"]["homepage"] = "https://example.org"
    silent = {k: v for k, v in preset().items() if k != "accessibility"}
    big = copy.deepcopy(preset())
    big["scene"]["layers"][1]["params"].update({"shape": "image", "image": "asset:p"})
    big["assets"] = [
        {"id": "p", "name": "P", "mime": "image/png", "data": _picture(b"\x89PNG\r\n\x1a\n" + bytes(420_000))}
    ]
    cases = (
        ({**page, "minimum_sonara_version": "1.15.0"}, "1.16.0 or later (Sonara Visualizer came with 1.16.0)"),
        ({**page, "license": "MIT"}, "t.license: AGPL-3.0-or-later"),
        ({**page, "content": {**preset(), "meta": {**preset()["meta"], "license": "MIT"}}}, "t.content.meta.license"),
        ({**page, "name": "Other"}, "t.content.meta.name: the same as the template's name"),
        ({**page, "content": borrowed}, "official presets are originals"),
        ({**page, "content": linked}, "t.content: holds an address"),
        ({**page, "content": silent}, "t.content.accessibility: say how much it flashes and moves"),
        ({**page, "content": big}, "t: at most 400 KB with its pictures"),
        ({**page, "kind": "visualizer_overlay"}, "t.kind: visualizer_preset"),
    )
    for body, problem in cases:
        found = check_visualizer_template("t", body, None, "visualizer_preset" if "kind:" in problem else None)
        assert any(problem in p for p in found), (problem, found)


def test_visualizer_template_manifests_and_entries() -> None:
    from check_registry import check_entry, check_template_manifest

    manifest = {"id": "community.example.embers", "type": "template", "kind": "visualizer_preset", "version": "1.0.0",
                "name": "Embers", "content": preset()}  # fmt: skip
    assert check_template_manifest("m", manifest) == []
    found = check_template_manifest("m", {**manifest, "content": {**preset(), "scene": {"layers": "no"}}})
    assert found == ["m.content.scene.layers: has to be a list"]
    shown = {**GOOD["entries"][1], "kind": "visualizer_collection",
             "visualizer": {"category": "ambient", "flashing": "none", "motion": "low", "backends": ["webgl2"],
                            "presets": 6}}  # fmt: skip
    assert check_entry("e", shown) == []
    assert check_entry("e", {**shown, "kind": "layout"}) == [
        "e.visualizer: only entries of presets and collections of the Visualizer have it"]  # fmt: skip
    wrong = {**shown, "visualizer": {"flashing": "lots", "presets": -1, "colour": "red"}}
    assert check_entry("e", wrong) == ["e.visualizer.colour: unknown field", "e.visualizer.flashing: one of none, mild, strong",
                                       "e.visualizer.presets: how many presets take turns, 0 to 1000"]  # fmt: skip


def test_visualizer_templates_are_copied_in_from_sonara_templates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The official presets, collections, timelines and overlays are whole templates (using one needs visualizer.use),
    copied as they are into folders of their own; the entry of a preset or a collection says how much it flashes and
    moves, worked out from the file."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    source, root = tmp_path / "Sonara-Templates", tmp_path / "registry"
    (root / "templates").mkdir(parents=True)
    (root / "entries").mkdir()
    listing: dict[str, list] = {"templates": []}
    made = {}
    lists = (("visuals", "visuals", "visualizer_preset", preset()),
             ("visual_collections", "visual-collections", "visualizer_collection", collection()),
             ("timelines", "timelines", "visualizer_timeline", timeline()),
             ("overlays", "overlays", "visualizer_overlay", overlay()))  # fmt: skip
    for key, folder, kind, content in lists:
        (source / folder).mkdir(parents=True)
        made[key] = visual_template(content, kind, "mine")
        (source / folder / "mine.json").write_text(json.dumps(made[key]), encoding="utf-8")
        listing[key] = [{"id": made[key]["id"], "file": f"{folder}/mine.json", "tags": ["visualizer"]}]
    (source / "templates.json").write_text(json.dumps(listing), encoding="utf-8")
    monkeypatch.setattr(build_registry, "ROOT", root)
    assert build_registry.import_workflows(source) == [
        f"templates/{one}-mine/releases/1.0.0/template.json" for one in ("visual", "visuals", "timeline", "overlay")
    ]
    assert json.loads((root / "templates/visuals-mine/template.json").read_text(encoding="utf-8")) == made[
        "visual_collections"]  # fmt: skip
    assert build_registry.import_workflows(source) == []  # nothing new
    changed = copy.deepcopy(made["visuals"])
    changed["content"]["accessibility"]["motion"] = "still"
    (source / "visuals" / "mine.json").write_text(json.dumps(changed), encoding="utf-8")
    with pytest.raises(SystemExit, match=r"visuals/mine.json.content.accessibility.motion: It moves more"):
        build_registry.import_workflows(source)
    (source / "visuals" / "mine.json").write_text(json.dumps(made["visuals"]), encoding="utf-8")

    key = Ed25519PrivateKey.generate()  # a throwaway key: the official one signs only at the integrator's build
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    (root / "registry.pub").write_text(base64.b64encode(pub).decode() + "\n", encoding="ascii")
    build_registry.template_entries(key)
    built, _, problems = build_registry.build()
    entries = {e["kind"]: e for e in json.loads(built)["entries"]}
    assert problems == [] and set(entries) == set(VISUAL_PREFIXES)
    for _, folder, kind, _ in lists:
        assert entries[kind]["requires"] == {"permissions": ["visualizer.use"], "modules": []}
        assert entries[kind]["documentation"].endswith(f"/{folder}/mine.json")
        assert entries[kind]["releases"][0]["minimum_sonara_version"] == "1.16.0"
    assert entries["visualizer_preset"]["visualizer"] == {"category": "particles", "flashing": "none", "motion": "low",
                                                          "backends": ["webgl2", "canvas2d"]}  # fmt: skip
    assert entries["visualizer_collection"]["visualizer"]["presets"] == 2
    assert "visualizer" not in entries["visualizer_timeline"] and "visualizer" not in entries["visualizer_overlay"]
    assert check_index(json.loads(built)) == [] and check_local_templates(root) == []


def test_visualizer_files_on_the_command_line(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    good = []
    for name, body in (("preset", preset()), ("collection", collection()), ("timeline", timeline()),
                       ("overlay", overlay())):  # fmt: skip
        good += ["--visualizer", str(tmp_path / f"{name}.json")]
        (tmp_path / f"{name}.json").write_text(json.dumps(body), encoding="utf-8")
    assert main(good) == 0 and "4 Visualizer files, 0 problems" in capsys.readouterr().out
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(overlay(fps=120)), encoding="utf-8")
    assert main([*good, "--visualizer", str(bad)]) == 1
    assert "bad.json.options.fps: a whole number from 10 to 60" in capsys.readouterr().err
