"""Tests for check_registry.py (run with: python -m pytest scripts)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

from check_registry import check_index, main

GOOD = {
    "registry_version": 1,
    "name": "Sonara community modules",
    "modules": [{
        "id": "community.example.scanner", "name": "Example Scanner", "author": "Someone", "license": "MIT",
        "categories": ["library_scanner"], "repository": "https://github.com/example/scanner",
        "security_review": {"status": "unreviewed"},
        "releases": [{"version": "1.0.0", "manifest_url": "https://example.org/scanner/1.0.0/manifest.json",
                      "manifest_sha256": "a" * 64, "minimum_sonara_version": "1.0.0"}],
    }],
}  # fmt: skip


def test_the_committed_index_is_valid() -> None:
    index = json.loads((Path(__file__).resolve().parent.parent / "registry.json").read_text(encoding="utf-8"))
    assert check_index(index) == []


def test_a_good_entry_passes() -> None:
    assert check_index(GOOD) == []


def test_problems_are_reported() -> None:
    bad = copy.deepcopy(GOOD)
    entry = bad["modules"][0]
    entry["official"] = True
    entry["repository"] = "http://insecure.example/repo"
    entry["categories"] = ["nonsense"]
    entry["releases"][0]["manifest_sha256"] = "nope"
    entry["releases"].append(dict(entry["releases"][0]))
    bad["modules"].append(copy.deepcopy(GOOD["modules"][0]))
    problems = check_index(bad)
    assert any("official" in p for p in problems)
    assert any("repository: an https address" in p for p in problems)
    assert any("categories: unknown nonsense" in p for p in problems)
    assert any("manifest_sha256" in p for p in problems)
    assert any("listed twice" in p and "releases" in p for p in problems)
    assert any("community.example.scanner is listed twice" in p for p in problems)


def test_cli(tmp_path: Path) -> None:
    path = tmp_path / "registry.json"
    path.write_text(json.dumps(GOOD), encoding="utf-8")
    assert main(["--path", str(path)]) == 0
    path.write_text("{", encoding="utf-8")
    assert main(["--path", str(path)]) == 1
