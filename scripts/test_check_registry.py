"""Tests for check_registry.py and build_registry.py (run with: python -m pytest scripts)."""

from __future__ import annotations

import base64
import copy
import json
from pathlib import Path

import build_registry
import pytest
from check_registry import check_index, main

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
