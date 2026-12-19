"""Check registry.json (registry_version 2: modules, themes, templates) the way Sonara reads it.

    python scripts/check_registry.py                 # format only (offline), plus the templates in templates/
    python scripts/check_registry.py --fetch         # also download every release manifest and verify it
    python scripts/check_registry.py --public-key <base64>   # also verify registry.json.sig (needs cryptography)
    python scripts/check_registry.py --workflow FILE  # check Sonara Flow workflow files (.sonara-flow.json)
    python scripts/check_registry.py --profile FILE   # check monitoring profile files (.sonara-collection-profile.json)
    python scripts/check_registry.py --plan FILE      # check migration plan presets (.sonara-migration-plan.json)
    python scripts/check_registry.py --policy FILE    # check portable backup policies (Sonara Vault)
    python scripts/check_registry.py --design FILE    # check Blend cover design files (Sonara Blend)
    python scripts/check_registry.py --insights FILE  # check dashboards, reports and card designs (Sonara Insights)

Sonara skips entries that break these rules (and reports them), and refuses release manifests whose checksum,
signature, id or version don't match. This script reports the same problems up front. Workflow templates
(``kind: workflow``, whose ``content`` is a Sonara Flow workflow file) are checked for their format and graph shape
(:func:`check_workflow`): Sonara checks the node types and their settings against its own catalogue when someone
uses one (``uv run python -m sonara.services.flow.portable FILE`` in Sonara does the same from the command line).
Monitoring profile templates (``kind: collection_profile`` whose ``content`` is a portable profile file) are checked
for their format and for ids of someone's server or secrets (:func:`check_profile`); Sonara checks the settings
themselves when someone uses one. Migration plan templates (``kind: migration_plan``, Sonara Migration's plan presets)
are checked with Sonara's own rules (:func:`check_migration_plan`): known categories, modes and policies, and never a
credential, an address, a path, an account or an id of someone's server. Backup policy templates (``kind:
backup_policy``, Sonara Vault's portable policies) are checked with Sonara's rules too (:func:`check_backup_policy`):
the policy's own rules only, never a destination, a library, a key, a time zone or anything that could carry a secret.
Cover design templates (``kind: blend_artwork``, Sonara Blend's covers) are checked with the rules of Sonara's
services/blend/cover.py (:func:`check_design`): the layouts, pictures, colors and text it knows and nothing else, so
no code, pictures or addresses; the official ones from Sonara-Templates are whole templates (:func:`check_cover`).
Sonara Insights' templates are checked with the rules of Sonara's services/insights: dashboards and reports (``kind:
insights_dashboard`` and ``insights_report``, :func:`check_insights`) never hold an id or a time zone of one server, and
card designs (``kind: insights_card``, :func:`check_card`) hold a layout and colors everybody can read and nothing else.
The official ones are whole templates too (:func:`check_insights_template`). Which data a widget may ask for only Sonara
knows.
Standard library only, except for signature checks.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys
import unicodedata
import urllib.request
from itertools import pairwise
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
ID = re.compile(r"^[a-z0-9][a-z0-9-]*(\.[a-z0-9][a-z0-9-]*)+$")
SEMVER = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:[-+][0-9A-Za-z.-]+)?$")
SHA256 = re.compile(r"^(sha256:)?[0-9a-f]{64}$")
HTTPS = re.compile(r"^https://\S{4,500}$")
REVIEW = {"reviewed", "unreviewed", "flagged"}
TYPES = {"module", "theme", "template"}
TEMPLATE_KINDS = {"layout", "smart_playlist", "widget", "organization", "inbox_rules", "workflow",
                  "collection_profile", "collection",  # collection kinds: Sonara Collections (Phase 35)
                  "quality_profile",  # Sonara Quality (Phase 36)
                  "migration_plan",  # Sonara Migration (Phase 38)
                  "backup_policy",  # Sonara Vault (Phase 40)
                  "blend_artwork",  # Sonara Blend (Phase 42)
                  "insights_dashboard", "insights_report", "insights_card"}  # Sonara Insights (Phase 43)
# Sonara Flow workflow files (format_version 1; the limits are Sonara's graph limits)
WORKFLOW_KEYS = {"format", "format_version", "name", "description", "version", "author", "min_sonara", "scope",
                 "graph", "options", "requires", "needs_setup"}  # fmt: skip
PROFILE_KEYS = {"format", "format_version", "name", "description", "version", "author", "min_sonara", "settings"}
NODE_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
NODE_TYPE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z0-9][a-z0-9_-]*)+$")
UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
MAX_NODES, MAX_EDGES, MAX_GRAPH_BYTES, MAX_WORKFLOW_BYTES = 300, 600, 1024 * 1024, 2 * 1024 * 1024
# Module categories are capability names (docs/module-protocol-v1.json in Open-Sonara/Sonara).
CATEGORIES = {"discovery_provider", "metadata_provider", "external_service", "music_video_provider",
              "recognition_provider", "acquisition_provider", "library_scanner", "filesystem_integration",
              "storage_integration", "notification_integration", "automation_integration", "ui_extension",
              "audio_analysis", "recommendation_engine", "export_provider", "theme"}  # fmt: skip


def _strings(value: Any, depth: int = 0) -> list[str]:
    if depth > 30:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [s for item in value for s in _strings(item, depth + 1)]
    if isinstance(value, dict):
        return [s for item in value.values() for s in _strings(item, depth + 1)]
    return []


def _cycle(nodes: set[str], edges: list[tuple[str, str]]) -> bool:
    following: dict[str, list[str]] = {n: [] for n in nodes}
    for source, target in edges:
        following[source].append(target)
    state: dict[str, int] = {}
    for start in nodes:
        if state.get(start):
            continue
        stack = [(start, iter(following[start]))]
        state[start] = 1
        while stack:
            current, children = stack[-1]
            child = next(children, None)
            if child is None:
                state[current] = 2
                stack.pop()
            elif state.get(child) == 1:
                return True
            elif not state.get(child):
                state[child] = 1
                stack.append((child, iter(following[child])))
    return False


def check_workflow(where: str, flow: Any) -> list[str]:
    """A Sonara Flow workflow file: its format, and its graph's shape (ids, connections, a trigger, no loops,
    limits, no secrets or ids of someone's server)."""
    if not isinstance(flow, dict):
        return [f"{where}: a workflow file (a JSON object)"]
    problems = []
    if flow.get("format") != "sonara-flow":
        problems.append(f'{where}.format: "sonara-flow"')
    if flow.get("format_version") != 1:
        problems.append(f"{where}.format_version: 1")
    unknown = sorted(set(flow) - WORKFLOW_KEYS)
    if unknown:
        problems.append(f"{where}: unknown keys {', '.join(unknown)}")
    if not isinstance(flow.get("name"), str) or not flow["name"].strip() or len(flow["name"]) > 200:
        problems.append(f"{where}.name: 1 to 200 characters")
    if flow.get("scope", "personal") not in ("personal", "system"):
        problems.append(f"{where}.scope: personal or system")
    for key in ("version", "min_sonara"):
        if flow.get(key) is not None and not SEMVER.fullmatch(str(flow[key])):
            problems.append(f"{where}.{key}: a version like 1.2.3")
    if not isinstance(flow.get("options", {}), dict):
        problems.append(f"{where}.options: an object")
    requires = flow.get("requires", {})
    if (
        not isinstance(requires, dict)
        or not isinstance(requires.get("permissions", []), list)
        or not all(isinstance(m, dict) and ID.fullmatch(str(m.get("id", ""))) for m in requires.get("modules", []))
    ):
        problems.append(f"{where}.requires: {{permissions: [...], modules: [{{id, version}}]}}")
    try:
        if len(json.dumps(flow, separators=(",", ":")).encode("utf-8")) > MAX_WORKFLOW_BYTES:
            problems.append(f"{where}: larger than 2 MB")
    except (TypeError, ValueError):
        problems.append(f"{where}: values that aren't JSON")
    graph = flow.get("graph")
    if not isinstance(graph, dict):
        return [*problems, f"{where}.graph: an object"]
    if graph.get("schema") != 1:
        problems.append(f"{where}.graph.schema: 1")
    if len(json.dumps(graph, separators=(",", ":")).encode("utf-8")) > MAX_GRAPH_BYTES:
        problems.append(f"{where}.graph: larger than 1 MB")
    nodes, edges = graph.get("nodes"), graph.get("edges")
    if not isinstance(nodes, list) or not isinstance(edges, list):
        return [*problems, f"{where}.graph: nodes and edges lists"]
    for key in ("groups", "notes", "variables"):
        if not isinstance(graph.get(key, []), list):
            problems.append(f"{where}.graph.{key}: a list")
    if len(nodes) > MAX_NODES or len(edges) > MAX_EDGES:
        problems.append(f"{where}.graph: at most {MAX_NODES} nodes and {MAX_EDGES} connections")
    types: dict[str, str] = {}
    for n, node in enumerate(nodes):
        here = f"{where}.graph.nodes[{n}]"
        if not isinstance(node, dict):
            problems.append(f"{here}: an object")
            continue
        node_id, node_type = node.get("id"), node.get("type")
        if not isinstance(node_id, str) or not NODE_ID.fullmatch(node_id):
            problems.append(f"{here}.id: 1-64 letters, digits, - or _")
            continue
        if node_id in types:
            problems.append(f"{here}.id: {node_id} is used twice")
        if not isinstance(node_type, str) or not NODE_TYPE.fullmatch(node_type):
            problems.append(f"{here}.type: a node type like action.playlist.add_track")
        if not isinstance(node.get("config", {}), dict):
            problems.append(f"{here}.config: an object")
        types[node_id] = str(node_type)
    if not any(t.startswith("trigger.") for t in types.values()):
        problems.append(f"{where}.graph: no trigger (every workflow starts with one)")
    links: list[tuple[str, str]] = []
    edge_ids: set[str] = set()
    for n, edge in enumerate(edges):
        here = f"{where}.graph.edges[{n}]"
        if not isinstance(edge, dict) or not NODE_ID.fullmatch(str(edge.get("id", ""))):
            problems.append(f"{here}: an object with an id")
            continue
        if edge["id"] in edge_ids:
            problems.append(f"{here}.id: {edge['id']} is used twice")
        edge_ids.add(edge["id"])
        source, target = edge.get("source"), edge.get("target")
        if source not in types or target not in types:
            problems.append(f"{here}: connects a node that doesn't exist")
            continue
        if source == target:
            problems.append(f"{here}: connects {source} to itself")
            continue
        if types[target].startswith("trigger."):
            problems.append(f"{here}: nothing can connect into the trigger {target}")
        links.append((source, target))
    if _cycle(set(types), links):
        problems.append(f"{where}.graph: the connections form a loop (use For Each or Wait Until to repeat)")
    for n, node in enumerate(nodes):
        if not isinstance(node, dict):
            continue
        texts = _strings(node.get("config", {}))
        if any(t.startswith("enc:v1:") for t in texts):
            problems.append(f"{where}.graph.nodes[{n}]: holds an encrypted secret (export removes them)")
        if any(UUID.fullmatch(t.strip()) for t in texts):
            problems.append(f"{where}.graph.nodes[{n}]: holds an id of someone's server (a UUID)")
    for item in flow.get("needs_setup", []) or []:
        if not isinstance(item, dict) or (item.get("node_id") is not None and item.get("node_id") not in types):
            problems.append(f"{where}.needs_setup: {item!r} names a node that doesn't exist")
    return problems


def _keys(value: Any, depth: int = 0) -> list[str]:
    if depth > 30:
        return []
    if isinstance(value, dict):
        return [*map(str, value), *(k for item in value.values() for k in _keys(item, depth + 1))]
    if isinstance(value, list):
        return [k for item in value for k in _keys(item, depth + 1)]
    return []


def check_profile(where: str, profile: Any) -> list[str]:
    """A portable monitoring profile file (Sonara Collections and Sonara Watch): its format, and settings without ids
    of someone's server or secrets. Sonara checks the settings themselves when the profile is used."""
    if not isinstance(profile, dict):
        return [f"{where}: a profile file (a JSON object)"]
    problems = []
    if profile.get("format") != "sonara-collection-profile":
        problems.append(f'{where}.format: "sonara-collection-profile"')
    if profile.get("format_version") != 1:
        problems.append(f"{where}.format_version: 1")
    unknown = sorted(set(profile) - PROFILE_KEYS)
    if unknown:
        problems.append(f"{where}: unknown keys {', '.join(unknown)}")
    name = profile.get("name")
    if not isinstance(name, str) or not 0 < len(name.strip()) <= 100:
        problems.append(f"{where}.name: 1 to 100 characters")
    if not profile.get("description") or len(str(profile.get("description"))) > 1000:
        problems.append(f"{where}.description: what it does, at most 1000 characters")
    for key in ("version", "min_sonara"):
        if not SEMVER.fullmatch(str(profile.get(key, ""))):
            problems.append(f"{where}.{key}: a version like 1.0.0")
    settings = profile.get("settings")
    if not isinstance(settings, dict) or not settings:
        problems.append(f"{where}.settings: an object")
    else:
        texts = _strings(settings)
        if any(UUID.fullmatch(t.strip()) for t in texts):
            problems.append(f"{where}.settings: holds an id of someone's server (a UUID)")
        if any(t.startswith("enc:v1:") for t in texts) or {"password", "secret", "token"} & set(_keys(settings)):
            problems.append(f"{where}.settings: holds a secret")
    return problems


# Sonara Migration plan presets (format "sonara-migration-plan", format_version 1; the template kind
# ``migration_plan``). The same rules as Sonara's services/migrate/templates.py validate_plan_template and
# Sonara-Templates' scripts/check_templates.py check_plan: keep the three in step.
PLAN_FILE_KEYS = {"format", "format_version", "name", "description", "version", "author", "min_sonara", "plan"}
PLAN_KEYS = {"adapters", "mode", "categories", "media_mode", "matching", "metadata_policy", "playlist_conflict",
             "automation_policy", "sync"}  # fmt: skip
PLAN_CATEGORIES = ("users", "media", "storage", "library", "metadata", "artwork", "tags", "playlists",
                   "smart_playlists", "favorites", "ratings", "follows", "play_counts", "history", "wishlist",
                   "collections", "monitoring", "quality_profiles", "automation", "lyrics", "music_videos",
                   "preferences", "settings")  # fmt: skip
PLAN_CATEGORY_KEYS = {"enabled", "media_mode", "conflict", "options"}
MEDIA_MODES = ("zero_copy", "read_only", "copy", "move", "metadata_only", "reference_only", "cloud")
PLAYLIST_CONFLICTS = ("separate", "merge", "append", "replace", "skip", "ask")
METADATA_POLICIES = ("preserve", "prefer_source", "prefer_verified", "fill_missing", "merge_compatible",
                     "prefer_providers", "ask")  # fmt: skip
ADAPTER = re.compile(r"^(?:[a-z][a-z0-9_]{1,40}|module:[a-z0-9][a-z0-9.-]{1,80}:[a-z0-9_-]{1,64})$")
# keys that hold secrets or one server's things (compared lower case; also as a "_suffix")
PLAN_FORBIDDEN_KEYS = ("password", "passwd", "secret", "token", "access_token", "refresh_token", "api_key", "apikey",
                       "credential", "credentials", "cookie", "session", "authorization", "auth", "private_key",
                       "access_key", "secret_key", "salt", "url", "base_url", "uri", "host", "hostname", "path",
                       "paths", "user_id", "user_ids", "owner_id", "source_id", "source_user_id", "users",
                       "user_mappings", "path_mappings", "library_root_id", "workflow_ids", "email", "username")  # fmt: skip
_URL = re.compile(r"[a-z][a-z0-9+.-]*://", re.IGNORECASE)
_USERINFO = re.compile(r"^[^\s/@:]+(?::[^\s/@]*)?@[^\s/@]+\.[^\s/@]+", re.IGNORECASE)
_WWW = re.compile(r"(?:^|\s)www\.[a-z0-9-]+\.", re.IGNORECASE)
_ABSOLUTE = re.compile(r"^(?:/|~[/\\]|[a-z]:[\\/]|\\\\)", re.IGNORECASE)
_ANY_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE)
_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
_TOKENISH = re.compile(r"^[A-Za-z0-9_\-+/=.]{32,}$")


def _plan_scan(value: Any, where: str, problems: list[str], depth: int = 0) -> None:
    """Refuse anything that could carry a secret, an address, a path or an id."""
    if depth > 12:
        problems.append(f"{where}: nested too deeply")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            lowered = str(key).lower()
            if any(lowered == bad or lowered.endswith(f"_{bad}") for bad in PLAN_FORBIDDEN_KEYS):
                problems.append(f"{where}.{key}: plan templates never hold credentials, addresses, paths or accounts")
                continue
            _plan_scan(item, f"{where}.{key}", problems, depth + 1)
        return
    if isinstance(value, list):
        for index, item in enumerate(value[:500]):
            _plan_scan(item, f"{where}.{index}", problems, depth + 1)
        return
    if not isinstance(value, str):
        return
    text = value.strip()
    if text.startswith("enc:"):
        problems.append(f"{where}: holds an encrypted secret")
    elif _URL.search(text) or _WWW.search(text) or _USERINFO.search(text):
        problems.append(f"{where}: holds an address (plan templates never name a server)")
    elif _ABSOLUTE.search(text):
        problems.append(f"{where}: holds a file path (paths are chosen when the plan is used)")
    elif _ANY_UUID.search(text):
        problems.append(f"{where}: holds an id of someone's server (a UUID)")
    elif _JWT.search(text) or (_TOKENISH.fullmatch(text) and not text.replace("_", "").isalpha()):
        problems.append(f"{where}: looks like a token or key")


def check_migration_plan(where: str, data: Any) -> list[str]:
    """A Sonara Migration plan preset: its format, the plan's categories, modes and policies, and nothing that could
    carry a credential, an address, a path or an id of someone's server. Sonara checks it again (and the
    categories against the source and the person) when someone uses it."""
    if not isinstance(data, dict):
        return [f"{where}: a plan file (a JSON object)"]
    problems: list[str] = []
    if data.get("format") != "sonara-migration-plan":
        problems.append(f'{where}.format: "sonara-migration-plan"')
    if data.get("format_version") != 1:
        problems.append(f"{where}.format_version: 1")
    unknown = sorted(set(data) - PLAN_FILE_KEYS)
    if unknown:
        problems.append(f"{where}: unknown keys {', '.join(unknown)}")
    name = data.get("name")
    if not isinstance(name, str) or not 0 < len(name.strip()) <= 100:
        problems.append(f"{where}.name: 1 to 100 characters")
    if not data.get("description") or len(str(data.get("description"))) > 1000:
        problems.append(f"{where}.description: what it does, at most 1000 characters")
    for key in ("version", "min_sonara"):
        if not SEMVER.fullmatch(str(data.get(key, ""))):
            problems.append(f"{where}.{key}: a version like 1.10.0")
    try:
        if len(json.dumps(data, separators=(",", ":")).encode("utf-8")) > 64 * 1024:
            problems.append(f"{where}: larger than 64 KB")
    except (TypeError, ValueError):
        problems.append(f"{where}: values that aren't JSON")
    _plan_scan({k: v for k, v in data.items() if k != "plan"}, where, problems)
    plan = data.get("plan")
    if not isinstance(plan, dict):
        return [*problems, f"{where}.plan: an object with the plan's settings"]
    # category names are checked against the list below ("users" is the accounts category, not an account)
    _plan_scan({k: v for k, v in plan.items() if k != "categories"}, f"{where}.plan", problems)
    if isinstance(plan.get("categories"), dict):
        for category, item in plan["categories"].items():
            _plan_scan(item, f"{where}.plan.categories.{category}", problems)
    unknown = sorted(set(plan) - PLAN_KEYS)
    if unknown:
        problems.append(f"{where}.plan: unknown keys {', '.join(unknown)}")
    adapters = plan.get("adapters", [])
    if not isinstance(adapters, list) or len(adapters) > 20 or not all(
            isinstance(a, str) and ADAPTER.fullmatch(a) for a in adapters):  # fmt: skip
        problems.append(f"{where}.plan.adapters: a list of source types (plex, subsonic, lidarr …)")
    if plan.get("mode", "simple") not in ("simple", "advanced"):
        problems.append(f"{where}.plan.mode: simple or advanced")
    if plan.get("media_mode") is not None and plan["media_mode"] not in MEDIA_MODES:
        problems.append(f"{where}.plan.media_mode: one of {', '.join(MEDIA_MODES)}")
    if plan.get("playlist_conflict", "separate") not in PLAYLIST_CONFLICTS:
        problems.append(f"{where}.plan.playlist_conflict: one of {', '.join(PLAYLIST_CONFLICTS)}")
    if not isinstance(plan.get("matching", {}), dict):
        problems.append(f"{where}.plan.matching: an object")
    categories = plan.get("categories")
    enabled = False
    if not isinstance(categories, dict):
        problems.append(f"{where}.plan.categories: an object of categories")
        categories = {}
    for category, item in categories.items():
        here = f"{where}.plan.categories.{category}"
        if category not in PLAN_CATEGORIES:
            problems.append(f"{here}: unknown category")
            continue
        if isinstance(item, bool):
            item = {"enabled": item}
        if not isinstance(item, dict):
            problems.append(f"{here}: an object ({{enabled, options}})")
            continue
        unknown = sorted(set(item) - PLAN_CATEGORY_KEYS)
        if unknown:
            problems.append(f"{here}: unknown keys {', '.join(unknown)}")
        enabled = enabled or bool(item.get("enabled", True))
        if not isinstance(item.get("options", {}), dict):
            problems.append(f"{here}.options: an object")
        if item.get("media_mode") is not None and item["media_mode"] not in MEDIA_MODES:
            problems.append(f"{here}.media_mode: one of {', '.join(MEDIA_MODES)}")
        if item.get("conflict") is not None and item["conflict"] not in PLAYLIST_CONFLICTS:
            problems.append(f"{here}.conflict: one of {', '.join(PLAYLIST_CONFLICTS)}")
    if not enabled:
        problems.append(f"{where}.plan.categories: enable at least one kind of data")
    policy = plan.get("automation_policy", {})
    if not isinstance(policy, dict) or set(policy) - {"mode"} or policy.get("mode", "suppress") not in (
            "suppress", "defer"):  # fmt: skip
        problems.append(f"{where}.plan.automation_policy: suppress or defer (automations on imported data are only "
                        "allowed when a migration is approved)")  # fmt: skip
    metadata = plan.get("metadata_policy", {})
    if not isinstance(metadata, dict) or metadata.get("mode", "preserve") not in METADATA_POLICIES or any(
            v not in METADATA_POLICIES for v in dict(metadata.get("fields") or {}).values()):  # fmt: skip
        problems.append(f"{where}.plan.metadata_policy: modes from {', '.join(METADATA_POLICIES)}")
    sync = plan.get("sync", {})
    if not isinstance(sync, dict) or sync.get("mode", "manual") not in ("manual", "scheduled") or (
            sync.get("mode") == "scheduled" and not (isinstance(sync.get("interval_hours", 24), int)
                                                      and 1 <= sync.get("interval_hours", 24) <= 720)):  # fmt: skip
        problems.append(f"{where}.plan.sync: {{mode: manual}} or {{mode: scheduled, interval_hours: 1 to 720}}")
    return problems


# Sonara Vault portable backup policies (format "sonara.backup_policy", version 1; the template kind ``backup_policy``).
# The same rules as Sonara's services/vault/policies_templates.py: keep the two in step.
POLICY_FILE_KEYS = {"format", "version", "name", "description", "policy", "destinations"}
POLICY_KEYS = {"backup_type", "categories", "schedule", "full_every", "encryption_required", "compression", "retention",
               "verification", "restore_test", "limits", "priority", "failure", "notify", "rpo_minutes", "rto_minutes",
               "protection_target"}  # fmt: skip
# one server's things: chosen when someone imports the policy
POLICY_SERVER_KEYS = ("destination_ids", "library_root_ids", "key_id", "enabled", "needs_review", "state")
POLICY_REQUIREMENT_KEYS = {"offsite", "encrypted", "independent", "immutable", "label"}


def check_backup_policy(where: str, data: Any) -> list[str]:
    """A Sonara Vault portable backup policy: its format, the policy's own rules (Sonara validates their values when
    someone imports it, switched off for review) and what its destinations should be, never one server's
    destinations, libraries, keys or time zone, nor anything that could carry a secret, an address, a path or an id."""
    if not isinstance(data, dict):
        return [f"{where}: a backup policy file (a JSON object)"]
    problems: list[str] = []
    if data.get("format") != "sonara.backup_policy":
        problems.append(f'{where}.format: "sonara.backup_policy"')
    if data.get("version") != 1 or isinstance(data.get("version"), bool):
        problems.append(f"{where}.version: 1 (the format version)")
    unknown = sorted(set(data) - POLICY_FILE_KEYS)
    if unknown:
        problems.append(f"{where}: unknown keys {', '.join(unknown)}")
    name = data.get("name")
    if not isinstance(name, str) or not 0 < len(name.strip()) <= 100:
        problems.append(f"{where}.name: 1 to 100 characters")
    description = data.get("description")
    if description is not None and (not isinstance(description, str) or len(description) > 2000):
        problems.append(f"{where}.description: text of at most 2000 characters")
    try:
        if len(json.dumps(data, separators=(",", ":"), ensure_ascii=False).encode("utf-8")) > 64 * 1024:
            problems.append(f"{where}: larger than 64 KB")
    except (TypeError, ValueError):
        problems.append(f"{where}: values that aren't JSON")
    _plan_scan({"name": name, "description": description}, where, problems)
    policy = data.get("policy")
    if not isinstance(policy, dict):
        return [*problems, f"{where}.policy: an object with the policy's rules"]
    for key in POLICY_SERVER_KEYS:
        if key in policy:
            problems.append(f"{where}.policy.{key}: one server's setting, chosen when the policy is imported")
    unknown = sorted(set(policy) - POLICY_KEYS - set(POLICY_SERVER_KEYS))
    if unknown:
        problems.append(f"{where}.policy: unknown keys {', '.join(unknown)}")
    if isinstance(policy.get("schedule"), dict) and "timezone" in policy["schedule"]:
        problems.append(f"{where}.policy.schedule.timezone: the time zone is the importing server's")
    if not isinstance(policy.get("categories"), list) or not policy.get("categories"):
        problems.append(f"{where}.policy.categories: the kinds of data it backs up")
    _plan_scan(policy, f"{where}.policy", problems)
    destinations = data.get("destinations", [])
    if not isinstance(destinations, list) or len(destinations) > 20:
        problems.append(f"{where}.destinations: a list of up to 20 destination requirements")
        destinations = []
    for index, item in enumerate(destinations):
        here = f"{where}.destinations.{index}"
        if not isinstance(item, dict):
            problems.append(f"{here}: an object ({{offsite, encrypted, independent, immutable, label}})")
            continue
        unknown = sorted(set(item) - POLICY_REQUIREMENT_KEYS)
        if unknown:
            problems.append(f"{here}: unknown keys {', '.join(unknown)} (a requirement, never a destination)")
        if any(not isinstance(item.get(k, False), bool) for k in POLICY_REQUIREMENT_KEYS - {"label"}):
            problems.append(f"{here}: offsite, encrypted, independent and immutable are true or false")
        label = item.get("label")
        if label is not None and (not isinstance(label, str) or len(label) > 200):
            problems.append(f"{here}.label: text of at most 200 characters")
        _plan_scan({"label": label}, here, problems)
    return problems


# Sonara Blend cover designs (Sonara 1.14.0, Phase 42; the template kind ``blend_artwork``). A file in covers/ is the
# whole template (Sonara's services/templates.py TemplateManifest); its content is a design file (cover.py parse and
# Design, read strictly: a number in quotes or 4.0 for 4 is refused). Keep in step with Sonara and with
# Sonara-Templates' check_templates.py.
TEMPLATE_KEYS = {"id", "type", "kind", "name", "version", "author", "license", "description", "sonara_api_version",
                 "minimum_sonara_version", "maximum_sonara_version", "tags", "content"}  # fmt: skip
OFFICIAL_LICENSE, COVER_MIN_SONARA = "AGPL-3.0-or-later", (1, 14, 0)  # Blend's covers came with Sonara 1.14.0
DESIGN_FORMAT, DESIGN_VERSION, DESIGN_MAX_BYTES = "sonara.blend_artwork", 1, 16 * 1024
DESIGN_FILE_KEYS = {"format", "version", "name", "description", "design"}
COLOR = re.compile(r"^#[0-9a-fA-F]{6}$")
# each part of a design: its fields, with the choices (a tuple), the whole numbers (a range) or the kind of value it
# takes, and its default
DESIGN_PARTS: dict[str, dict[str, tuple[Any, Any]]] = {
    "layout": {"kind": (("grid", "row", "circles", "plain"), "grid"), "tiles": (range(1, 17), 4),
               "gap": (range(0, 61), 0), "margin": (range(0, 201), 0), "radius": (range(0, 101), 0)},
    "gradient": {"source": (("covers", "genre", "participants", "fixed"), "covers"), "colors": (list, []),
                 "angle": (range(0, 360), 135), "shade": (range(0, 101), 60)},
    "text": {"show": (bool, True), "position": (("top", "middle", "bottom"), "bottom"),
             "align": (("left", "center", "right"), "left"), "size": (("small", "medium", "large"), "medium"),
             "color": (COLOR, "#ffffff")},
}  # fmt: skip
DESIGN_SOURCES, MAX_DESIGN_SOURCES, MAX_DESIGN_COLORS = ("covers", "artists", "initials"), 3, 4


def _line(value: str) -> str:
    """Text on one line, as Sonara keeps a design's name (control characters and other spaces as spaces)."""
    return " ".join("".join(" " if unicodedata.category(c)[0] in "CZ" else c for c in value).split())


def _design_part(where: str, name: str, value: Any) -> tuple[dict[str, Any], list[str]]:
    """One part of a design (layout, gradient or text) with its defaults filled in, and what's wrong with it."""
    fields = DESIGN_PARTS[name]
    if not isinstance(value, dict):
        return {k: default for k, (_, default) in fields.items()}, [f"{where}.{name}: an object"]
    problems = [f"{where}.{name}.{k}: unknown field" for k in value if k not in fields]
    out: dict[str, Any] = {}
    for key, (rule, default) in fields.items():
        item, at = value.get(key, default), f"{where}.{name}.{key}"
        out[key] = item
        if isinstance(rule, tuple):
            if not isinstance(item, str) or item not in rule:
                problems.append(f"{at}: one of {', '.join(rule)}")
        elif isinstance(rule, range):
            if type(item) is not int or item not in rule:
                problems.append(f"{at}: a whole number from {rule.start} to {rule.stop - 1}")
        elif rule is bool:
            if not isinstance(item, bool):
                problems.append(f"{at}: true or false")
        elif rule is COLOR:
            if not isinstance(item, str) or not COLOR.fullmatch(item):
                problems.append(f"{at}: a color like #1d4ed8")
        elif not isinstance(item, list) or len(item) > MAX_DESIGN_COLORS or not all(
                isinstance(c, str) and COLOR.fullmatch(c) for c in item):  # fmt: skip
            problems.append(f"{at}: at most {MAX_DESIGN_COLORS} colors like #1d4ed8")
    return out, problems


def check_design(where: str, content: Any) -> list[str]:
    """A Blend cover design file (the content of a ``blend_artwork`` template): the rules of Sonara's cover.parse and
    its Design, so a design that passes here is one Sonara reads."""
    if not isinstance(content, dict):
        return [f"{where}: a Blend cover file (a JSON object)"]
    try:
        size = len(json.dumps(content, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
    except (TypeError, ValueError, RecursionError):
        return [f"{where}: values that aren't JSON"]
    if size > DESIGN_MAX_BYTES:
        return [f"{where}: a cover design is at most {DESIGN_MAX_BYTES // 1024} KB"]
    if content.get("format") != DESIGN_FORMAT:
        return [f'{where}.format: "{DESIGN_FORMAT}"']
    version = content.get("version")
    if isinstance(version, bool) or not isinstance(version, int) or not 1 <= version <= DESIGN_VERSION:
        return [f"{where}.version: {DESIGN_VERSION} (the format's version)"]
    problems = [f"{where}.{k}: unknown field" for k in sorted(set(content) - DESIGN_FILE_KEYS)]
    name = content.get("name")
    if not isinstance(name, str) or not 0 < len(_line(name)) <= 100:
        problems.append(f"{where}.name: 1 to 100 characters")
    description = content.get("description", "")
    if not isinstance(description, str) or len(description) > 1000:
        problems.append(f"{where}.description: text of at most 1000 characters")
    design = content.get("design")
    if not isinstance(design, dict):
        return [*problems, f"{where}.design: an object (layout, sources, gradient, text)"]
    here = f"{where}.design"
    problems += [f"{here}.{k}: unknown field" for k in design if k not in (*DESIGN_PARTS, "sources")]
    parts: dict[str, dict[str, Any]] = {}
    for part in DESIGN_PARTS:
        parts[part], wrong = _design_part(here, part, design.get(part, {}))
        problems += wrong
    sources = design.get("sources", ["covers"])
    if not isinstance(sources, list) or len(sources) > MAX_DESIGN_SOURCES or not all(
            isinstance(s, str) and s in DESIGN_SOURCES for s in sources):  # fmt: skip
        problems.append(f"{here}.sources: at most {MAX_DESIGN_SOURCES} of {', '.join(DESIGN_SOURCES)}")
        sources = None
    if problems:
        return problems
    layout, gradient, text = parts["layout"], parts["gradient"], parts["text"]
    if (gradient["source"] == "fixed") != bool(gradient["colors"]):
        problems.append(f"{here}.gradient: colors belong to the source fixed, which needs at least one")
    if sources is not None:
        if len(set(sources)) != len(sources):
            problems.append(f"{here}.sources: each one once")
        if (layout["kind"] == "plain") == bool(sources):
            problems.append(f"{here}.sources: at least one, and none for the layout plain")
    if layout["kind"] == "circles" and text["show"] and text["position"] == "middle":
        problems.append(f"{here}.text.position: top or bottom with the layout circles")
    return problems


def _official_template(where: str, data: Any, kind: str, template_id: str | None, since: tuple[int, int, int],
                       came: str) -> list[str]:  # fmt: skip
    """An official file that is a whole template: as Sonara's services/templates.py reads it (fields, lengths, versions),
    for the version its kind came with (``since``, ``came`` in words) or later, with a content of the same name and
    description. ``template_id``: the id templates.json lists it under. What the content holds is checked by its kind."""
    if not isinstance(data, dict):
        return [f"{where}: a template (a JSON object)"]
    problems = [f"{where}.{k}: unknown field" for k in sorted(set(data) - TEMPLATE_KEYS)]
    text = {k: v.strip() if isinstance(v, str) else v for k, v in data.items()}  # Sonara trims texts
    if not isinstance(text.get("id"), str) or not ID.fullmatch(text["id"]) or len(text["id"]) > 64:
        problems.append(f"{where}.id: a reverse-DNS style id of at most 64 characters")
    elif template_id is not None and text["id"] != template_id:
        problems.append(f"{where}.id: {text['id']}, but templates.json lists it as {template_id}")
    if text.get("type", "template") != "template":
        problems.append(f'{where}.type: "template"')
    if text.get("kind") != kind:
        problems.append(f'{where}.kind: "{kind}"')
    if not isinstance(text.get("name"), str) or not 0 < len(text["name"]) <= 100:
        problems.append(f"{where}.name: 1 to 100 characters")
    if not isinstance(text.get("description"), str) or not 0 < len(text["description"]) <= 1000:
        problems.append(f"{where}.description: what it looks like, at most 1000 characters")
    for key, most in (("author", 200), ("license", 64)):
        if not isinstance(text.get(key, ""), str) or len(text.get(key, "")) > most:
            problems.append(f"{where}.{key}: at most {most} characters")
    if text.get("license") != OFFICIAL_LICENSE:
        problems.append(f"{where}.license: {OFFICIAL_LICENSE}, like the other official templates")
    if text.get("sonara_api_version", "1") != "1":
        problems.append(f'{where}.sonara_api_version: "1"')
    for key in ("version", "minimum_sonara_version", "maximum_sonara_version"):
        value = text.get(key, "1.0.0" if key == "minimum_sonara_version" else None)
        if (value is not None or key == "version") and (
            not isinstance(value, str) or len(value) > 32 or not SEMVER.fullmatch(value)
        ):
            problems.append(f"{where}.{key}: a version like 1.14.0")
    found = SEMVER.fullmatch(str(text.get("minimum_sonara_version", "")))
    if not found or tuple(int(found.group(n)) for n in (1, 2, 3)) < since:
        problems.append(f"{where}.minimum_sonara_version: {'.'.join(map(str, since))} or later ({came})")
    tags = data.get("tags", [])
    if not isinstance(tags, list) or len(tags) > 10 or any(
            not isinstance(t, str) or not t.strip() or len(t.strip()) > 40 for t in tags):  # fmt: skip
        problems.append(f"{where}.tags: at most 10 tags of 1 to 40 characters")
    content = data.get("content")
    if isinstance(content, dict):
        for key in ("name", "description"):
            if isinstance(content.get(key), str) and isinstance(text.get(key), str) and content[key] != data[key]:
                problems.append(f"{where}.content.{key}: the same as the template's {key}")
    return problems


def check_cover(where: str, data: Any, template_id: str | None = None) -> list[str]:
    """An official cover design: the whole ``blend_artwork`` template for Sonara 1.14.0 or later, with the design file as
    its content (:func:`check_design`)."""
    problems = _official_template(where, data, "blend_artwork", template_id, COVER_MIN_SONARA,
                                  "Sonara Blend's covers came with 1.14.0")  # fmt: skip
    return problems + (check_design(f"{where}.content", data.get("content")) if isinstance(data, dict) else [])


# Sonara Insights (Sonara 1.15.0, Phase 43): dashboards, reports and statistics cards (the template kinds
# ``insights_dashboard``, ``insights_report`` and ``insights_card``). Files in dashboards/, reports/ and cards/ are whole
# templates, like the covers. Their content is the file Sonara exports: a dashboard or a report (services/insights/
# portable.py, with the definition of dashboards.py, reports.py, widgets.py and query/schema.py) or a card design
# (services/insights/render/cards.py). Read strictly: a number in quotes is refused. Whether the data a question names
# exists, and can be drawn that way, only Sonara knows. Keep in step with Sonara and Sonara-Templates' check_templates.py.
INSIGHTS_KINDS = {"insights_dashboard": "dashboard", "insights_report": "report", "insights_card": "card"}
INSIGHTS_MIN_SONARA = (1, 15, 0)
INSIGHTS_FORMAT, INSIGHTS_FORMAT_VERSION, INSIGHTS_MAX_BYTES = "sonara-insights", 1, 512 * 1024
INSIGHTS_FILE_KEYS = {"format", "format_version", "kind", "name", "description", "icon", "config", "entities",
                      "schedule", "min_sonara"}  # fmt: skip
INSIGHTS_CONFIG_BYTES, INSIGHTS_MAX_WIDGETS, INSIGHTS_MAX_SECTIONS, INSIGHTS_MAX_ENTITIES = 256 * 1024, 40, 20, 500
INSIGHTS_ENTITIES = ("artist", "album", "genre", "track", "work")  # what is found by its name on another server
INSIGHTS_PERIODS = ("today", "yesterday", "last_7", "last_30", "last_90", "last_365", "week", "month", "quarter",
                    "year", "last_week", "last_month", "last_quarter", "last_year", "lifetime")  # fmt: skip
INSIGHTS_OPS = ("eq", "ne", "in", "not_in", "gt", "gte", "lt", "lte", "between", "contains", "not_contains", "empty",
                "not_empty")  # fmt: skip
INSIGHTS_KEY = re.compile(r"^([a-z][a-z0-9_.]{0,63}|module:[a-z0-9._-]{3,64}:[a-z][a-z0-9_]{1,31})$")
INSIGHTS_DATE = re.compile(r"^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$")
WIDGET_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,39}$")
WIDGET_KEYS = {"id", "type", "title", "preset", "query", "options", "size", "filters", "period", "compare"}
QUERY_KEYS = {"dataset", "metrics", "dimensions", "filters", "sort", "limit", "offset", "other"}
# how many groupings and numbers each kind of widget takes, fewest and most (None: it asks nothing)
WIDGET_TYPES: dict[str, tuple[tuple[int, int], tuple[int, int]] | None] = {
    "stat": ((0, 1), (1, 6)), "line": ((1, 2), (1, 6)), "area": ((1, 2), (1, 6)), "bar": ((1, 2), (1, 6)),
    "stacked": ((2, 2), (1, 6)), "donut": ((1, 1), (1, 6)), "scatter": ((1, 2), (2, 6)), "histogram": ((1, 1), (1, 1)),
    "heatmap": ((2, 2), (1, 1)), "treemap": ((1, 2), (1, 6)), "radar": ((0, 2), (1, 6)), "sankey": ((2, 3), (1, 6)),
    "table": ((0, 3), (1, 6)), "timeline": ((1, 2), (1, 6)), "calendar": ((1, 1), (1, 1)), "progress": ((0, 1), (1, 6)),
    "text": None, "module": None,
}  # fmt: skip
# the parts of a schedule: the time of day, the weekdays and the cron expression have checks of their own
REPORT_MODES = {"daily": ("time",), "weekly": ("time", "days"), "monthly": ("time", "day_of_month"),
                "quarterly": ("time", "day_of_month", "month_of_quarter"), "yearly": ("time", "day_of_month", "month"),
                "cron": ("cron",)}  # fmt: skip
REPORT_NUMBERS = {"day_of_month": range(1, 32), "month_of_quarter": range(1, 4), "month": range(1, 13)}
WEEKDAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
CARD_FORMAT, CARD_VERSION, CARD_MAX_BYTES = "sonara.insights_card", 1, 16 * 1024
CARD_FILE_KEYS = {"format", "version", "name", "description", "design"}
CARD_CHOICES = {"format": ("story", "square", "wide"), "layout": ("stack", "poster"), "align": ("left", "center"),
                "artwork": ("none", "tile", "backdrop")}  # fmt: skip
CARD_SWITCHES = ("show_period", "show_name", "show_mark")
CARD_COLORS: dict[str, Any] = {"background": ["#12151a"], "angle": 160, "text": "#f2f5f8", "accent": "#ed7637"}


def _unknown(where: str, value: dict[str, Any], known: Any) -> list[str]:
    return [f"{where}.{k}: unknown field" for k in value if k not in known]


def _words(where: str, value: Any, most: int, least: int = 0) -> list[str]:
    if isinstance(value, str) and least <= len(value) <= most:
        return []
    return [f"{where}: {f'{least} to {most}' if least else f'text of at most {most}'} characters"]


def _whole(where: str, value: Any, low: int, high: int) -> list[str]:
    return [] if type(value) is int and low <= value <= high else [f"{where}: a whole number from {low} to {high}"]


def _insights_period(where: str, value: Any, words: tuple[str, ...] = ()) -> list[str]:
    """A period, or one of ``words`` (what it is compared with)."""
    if value is None or (isinstance(value, str) and value in words):
        return []
    either = f"{', '.join(words)} or " if words else ""
    if not isinstance(value, dict):
        return [f"{where}: {either}a period ({{preset}}, {{from, to}} or {{spec}})"]
    problems = _unknown(where, value, ("preset", "from", "to", "spec"))
    given = {k: v for k, v in value.items() if v is not None}
    dates = [k for k in ("from", "to") if k in given]
    if ("preset" in given) + bool(dates) + ("spec" in given) != 1:
        return [*problems, f"{where}: one of preset, from and to, or spec"]
    if "preset" in given and given["preset"] not in INSIGHTS_PERIODS:
        problems.append(f"{where}.preset: one of {', '.join(INSIGHTS_PERIODS)}")
    if "spec" in given:
        problems += _words(f"{where}.spec", given["spec"], 100, 1)
    if dates and not (len(dates) == 2 and all(isinstance(given[k], str) and INSIGHTS_DATE.fullmatch(given[k])
                                              for k in dates) and given["from"] <= given["to"]):  # fmt: skip
        problems.append(f"{where}: from and to are days like 2026-03-02, the first one first")
    return problems


def _insights_filter(where: str, root: Any, entities: Any) -> list[str]:
    """A filter: conditions in groups of all, any and not, at most 5 levels and 60 conditions."""
    problems: list[str] = []
    counted = [0, 0]  # conditions, groups

    def condition(node: dict[str, Any], at: str) -> None:
        problems.extend(_unknown(at, node, ("field", "op", "value")))
        if not isinstance(node.get("field"), str) or not INSIGHTS_KEY.fullmatch(node["field"]):
            problems.append(f"{at}.field: the key of a field")
        op, value = node.get("op"), node.get("value")
        if not isinstance(op, str) or op not in INSIGHTS_OPS:
            problems.append(f"{at}.op: one of {', '.join(INSIGHTS_OPS)}")
            return
        values = value if isinstance(value, list) else [value]
        if op in ("empty", "not_empty"):
            if value is not None:
                problems.append(f"{at}.value: {op} takes no value")
        elif op in ("in", "not_in") and not (isinstance(value, list) and 1 <= len(value) <= 200):
            problems.append(f"{at}.value: a list of 1 to 200 values")
        elif op == "between" and not (isinstance(value, list) and len(value) == 2):
            problems.append(f"{at}.value: two values, from and to")
        elif isinstance(value, list) != (op in ("in", "not_in", "between")):
            problems.append(f"{at}.value: one value")
        elif any(not isinstance(v, str | int | float) or (isinstance(v, str) and not 0 < len(v) <= 200) for v in values):
            problems.append(f"{at}.value: text of 1 to 200 characters, a number, true or false")
        for name in values:
            if isinstance(name, str) and name.startswith("@") and not (isinstance(entities, dict) and name in entities):
                problems.append(f"{at}.value: {name[:40]} isn't one of the file's entities")

    def walk(node: Any, at: str, depth: int) -> None:
        if not isinstance(node, dict):
            problems.append(f"{at}: a condition ({{field, op, value}}) or a group ({{all}}, {{any}} or {{not}})")
        elif "field" in node or "op" in node:
            counted[0] += 1
            condition(node, at)
        elif len(node) != 1 or not set(node) <= {"all", "any", "not"}:
            problems.append(f"{at}: a group is exactly one of all, any and not")
        elif depth > 5:
            problems.append(f"{at}: groups can be nested at most 5 levels deep")
        else:
            counted[1] += 1
            kind, content = next(iter(node.items()))
            if kind == "not":
                walk(content, f"{at}.not", depth + 1)
            elif not isinstance(content, list):
                problems.append(f"{at}.{kind}: a list")
            else:
                for n, child in enumerate(content[:61]):
                    walk(child, f"{at}.{kind}[{n}]", depth + 1)

    if root is not None and root != {}:
        walk(root, where, 1)
    if max(counted) > 60:
        problems.append(f"{where}: at most 60 conditions and 60 groups")
    return problems


def _insights_query(where: str, query: Any, entities: Any) -> list[str]:
    """What a widget asks: the data, its numbers and groupings, filters and order (the period is the widget's)."""
    if not isinstance(query, dict):
        return [f"{where}: an object (dataset, metrics, dimensions and so on)"]
    problems = []
    for key in query:
        if key in ("period", "compare"):
            problems.append(f"{where}.{key}: belongs to the widget or to the whole page, not to its question")
        elif key not in QUERY_KEYS:
            problems.append(f"{where}.{key}: unknown field")
    if not isinstance(query.get("dataset"), str) or not INSIGHTS_KEY.fullmatch(query["dataset"]):
        problems.append(f"{where}.dataset: the key of the data it asks")
    for key, least, most in (("metrics", 1, 6), ("dimensions", 0, 3)):
        value = query.get(key, [])
        if not isinstance(value, list) or not least <= len(value) <= most or not all(
                isinstance(v, str) and INSIGHTS_KEY.fullmatch(v) for v in value) or len(set(value)) != len(value):  # fmt: skip
            problems.append(f"{where}.{key}: {least} to {most} keys, each one once")
    sort = query.get("sort", [])
    if not isinstance(sort, list) or len(sort) > 3 or not all(
            isinstance(s, dict) and set(s) <= {"by", "direction"} and s.get("direction", "desc") in ("asc", "desc")
            and isinstance(s.get("by"), str) and INSIGHTS_KEY.fullmatch(s["by"]) for s in sort):  # fmt: skip
        problems.append(f"{where}.sort: at most 3 of {{by, direction: asc or desc}}")
    elif any(s["by"] not in [*_listed(query.get("metrics")), *_listed(query.get("dimensions"))] for s in sort):
        problems.append(f"{where}.sort: by one of its numbers or groupings")
    if query.get("limit") is not None:
        problems += _whole(f"{where}.limit", query["limit"], 1, 500)
    problems += _whole(f"{where}.offset", query.get("offset", 0), 0, 100_000)
    if not isinstance(query.get("other", False), bool):
        problems.append(f"{where}.other: true or false")
    return problems + _insights_filter(f"{where}.filters", query.get("filters"), entities)


def _listed(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _insights_widget(where: str, widget: Any, entities: Any) -> list[str]:
    if not isinstance(widget, dict):
        return [f"{where}: an object"]
    problems = _unknown(where, widget, WIDGET_KEYS)
    if not isinstance(widget.get("id"), str) or not WIDGET_ID.fullmatch(widget["id"]):
        problems.append(f"{where}.id: 1 to 40 letters, digits, - and _")
    kind = widget.get("type")
    if not isinstance(kind, str) or kind not in WIDGET_TYPES:
        return [*problems, f"{where}.type: one of {', '.join(WIDGET_TYPES)}"]
    problems += _words(f"{where}.title", widget.get("title", ""), 120)
    size = widget.get("size", {})
    if not isinstance(size, dict):
        problems.append(f"{where}.size: an object ({{w, h}})")
    else:
        problems += _unknown(f"{where}.size", size, ("w", "h"))
        problems += _whole(f"{where}.size.w", size.get("w", 2), 1, 4) + _whole(f"{where}.size.h", size.get("h", 1), 1, 3)
    problems += _insights_period(f"{where}.period", widget.get("period"))
    problems += _insights_period(f"{where}.compare", widget.get("compare"), ("none", "previous", "year_before"))
    problems += _insights_filter(f"{where}.filters", widget.get("filters"), entities)
    options = widget.get("options", {})
    if not isinstance(options, dict):
        return [*problems, f"{where}.options: an object ({{metric, text, module, note}})"]
    problems += _unknown(f"{where}.options", options, ("metric", "text", "module", "note"))
    given = {k: v for k, v in options.items() if v is not None}
    for key, most in (("metric", 64), ("note", 300)):
        if key in given:
            problems += _words(f"{where}.options.{key}", given[key], most)
    if (kind == "text") != ("text" in given):
        problems.append(f"{where}.options.text: a text widget has a text, and only that kind")
    elif kind == "text":
        problems += _words(f"{where}.options.text", given["text"], 4000)
    if (kind == "module") != ("module" in given):
        problems.append(f"{where}.options.module: a module's widget says which module, and only that kind")
    elif kind == "module":
        module = given["module"] if isinstance(given["module"], dict) else {}
        problems += _unknown(f"{where}.options.module", module, ("module_id", "key"))
        problems += _words(f"{where}.options.module.module_id", module.get("module_id"), 200, 1)
        problems += _words(f"{where}.options.module.key", module.get("key"), 64, 1)
    preset, query, takes = widget.get("preset"), widget.get("query"), WIDGET_TYPES[kind]
    if takes is None:
        if preset is not None or query is not None or widget.get("filters") is not None:
            problems.append(f"{where}: this kind of widget asks nothing, so it has no question and no filters")
        return problems
    if (preset is None) == (query is None):
        return [*problems, f"{where}: either a question (query) or a ready-made one (preset)"]
    if preset is not None:
        return problems + _words(f"{where}.preset", preset, 64, 1)
    problems += _insights_query(f"{where}.query", query, entities)
    if not isinstance(query, dict):
        return problems
    metrics, metric = _listed(query.get("metrics")), given.get("metric")
    if metric is not None and metric not in metrics:
        problems.append(f"{where}.options.metric: one of the numbers the widget asks for")
    drawn = 1 if metric is not None and takes[1][0] <= 1 else len(metrics)
    for what, (least, most), amount in (("groupings", takes[0], len(_listed(query.get("dimensions")))),
                                        ("numbers", takes[1], drawn)):  # fmt: skip
        if not least <= amount <= most:
            takes_words = f"{least}" if least == most else f"{least} to {most}"
            problems.append(f"{where}: the type {kind} takes {takes_words} {what}, not {amount}")
    return problems


def _insights_schedule(where: str, schedule: Any) -> list[str]:
    """When a report is suggested to run. It never runs by itself before someone turns it on."""
    if schedule is None:
        return []
    if not isinstance(schedule, dict) or schedule.get("mode") not in tuple(REPORT_MODES):
        return [f"{where}: an object whose mode is one of {', '.join(REPORT_MODES)}"]
    if "timezone" in schedule:
        return [f"{where}.timezone: the time zone is the one of whoever uses the template"]
    used = REPORT_MODES[schedule["mode"]]
    problems = [f"{where}.{k}: not part of a {schedule['mode']} schedule" for k in schedule if k not in ("mode", *used)]
    if not isinstance(schedule.get("time", "08:00"), str) or not re.fullmatch(
            r"([01]?\d|2[0-3]):[0-5]\d", schedule.get("time", "08:00")):  # fmt: skip
        problems.append(f"{where}.time: a time like 08:00")
    for key, allowed in REPORT_NUMBERS.items():
        if key in schedule:
            problems += _whole(f"{where}.{key}", schedule[key], allowed.start, allowed.stop - 1)
    if schedule["mode"] == "yearly" and not problems:
        month, day = schedule.get("month", 1), schedule.get("day_of_month", 1)
        if day > {2: 29, 4: 30, 6: 30, 9: 30, 11: 30}.get(month, 31):
            problems.append(f"{where}.day_of_month: month {month} has no day {day}")
    days = schedule.get("days", ["mon"])
    if not isinstance(days, list) or not days or any(d not in WEEKDAYS for d in days):
        problems.append(f"{where}.days: at least one of {', '.join(WEEKDAYS)}")
    if schedule["mode"] == "cron" and len(str(schedule.get("cron") or "").split()) != 5:
        problems.append(f"{where}.cron: a cron expression with five fields, like 0 8 * * 1-5")
    return problems


def check_insights(where: str, content: Any, kind: str) -> list[str]:
    """A dashboard or a report as Sonara Insights exports it (``kind``: dashboard or report), with Sonara's own rules, and
    without anything that belongs to one server: music by its name (``entities``), never by an id, and no time zone."""
    if not isinstance(content, dict):
        return [f"{where}: a {kind} file (a JSON object)"]
    if content.get("format") != INSIGHTS_FORMAT:
        return [f'{where}.format: "{INSIGHTS_FORMAT}"']
    if type(content.get("format_version")) is not int or content["format_version"] != INSIGHTS_FORMAT_VERSION:
        return [f"{where}.format_version: {INSIGHTS_FORMAT_VERSION}"]
    if content.get("kind") != kind:
        return [f'{where}.kind: "{kind}"']
    config = content.get("config")
    try:
        whole, size = (len(json.dumps(v, ensure_ascii=False, allow_nan=False).encode("utf-8")) for v in (content, config))
    except (TypeError, ValueError, RecursionError):
        return [f"{where}: values that aren't JSON"]
    if whole > INSIGHTS_MAX_BYTES or size > INSIGHTS_CONFIG_BYTES:
        return [f"{where}: at most {INSIGHTS_CONFIG_BYTES // 1024} KB (config), {INSIGHTS_MAX_BYTES // 1024} KB in all"]
    problems = _unknown(where, content, INSIGHTS_FILE_KEYS)
    problems += _words(f"{where}.name", content.get("name"), 120, 1)
    problems += _words(f"{where}.description", content.get("description", ""), 1000)
    if content.get("icon") is not None:
        problems += _words(f"{where}.icon", content["icon"], 40)
    if content.get("min_sonara") is not None and not (
        isinstance(content["min_sonara"], str) and SEMVER.fullmatch(content["min_sonara"])
    ):
        problems.append(f"{where}.min_sonara: a version like 1.15.0")
    entities = content.get("entities", {})
    if not isinstance(entities, dict) or len(entities) > INSIGHTS_MAX_ENTITIES:
        problems.append(f"{where}.entities: an object of at most {INSIGHTS_MAX_ENTITIES}, such as @1")
        entities = {}
    for key, item in entities.items():
        at = f"{where}.entities.{key[:40]}"
        if not isinstance(item, dict):
            problems.append(f"{at}: an object ({{kind, name, by, mbid}})")
            continue
        problems += _unknown(at, item, ("kind", "name", "by", "mbid"))
        for part, most in (("kind", 32), ("name", 500), ("by", 500), ("mbid", 36)):
            if item.get(part) is not None:
                problems += _words(f"{at}.{part}", item[part], most)
    problems += _insights_schedule(f"{where}.schedule", content.get("schedule"))
    if kind == "dashboard" and content.get("schedule") is not None:
        problems.append(f"{where}.schedule: only reports have one")
    here = f"{where}.config"
    if not isinstance(config, dict):
        return [*problems, f"{here}: an object"]
    if any(_ANY_UUID.search(text) for text in _strings(config)):
        problems.append(f"{here}: holds an id of someone's server (a UUID); entities names music instead")
    shown = {"dashboard": ("sections", "columns"), "report": ("widgets",)}[kind]
    problems += _unknown(here, config, ("period", "compare", "filters", *shown))
    problems += _insights_period(f"{here}.period", config.get("period"))
    problems += _insights_period(f"{here}.compare", config.get("compare"), ("previous", "year_before"))
    problems += _insights_filter(f"{here}.filters", config.get("filters"), entities)
    widgets: list[tuple[str, Any]] = []
    parts = config.get(shown[0], [])
    if not isinstance(parts, list):
        return [*problems, f"{here}.{shown[0]}: a list"]
    if kind == "report":
        widgets = [(f"{here}.widgets[{n}]", w) for n, w in enumerate(parts)]
    elif len(parts) > INSIGHTS_MAX_SECTIONS:
        problems.append(f"{here}.sections: at most {INSIGHTS_MAX_SECTIONS}")
    if kind == "dashboard" and (type(config.get("columns", 4)) is not int or config.get("columns", 4) != 4):
        problems.append(f"{here}.columns: 4")
    for n, section in enumerate(parts if kind == "dashboard" else []):
        at = f"{here}.sections[{n}]"
        if not isinstance(section, dict) or not isinstance(section.get("widgets", []), list):
            problems.append(f"{at}: an object ({{title, widgets: […]}})")
            continue
        problems += _unknown(at, section, ("title", "widgets")) + _words(f"{at}.title", section.get("title", ""), 120)
        widgets += [(f"{at}.widgets[{i}]", w) for i, w in enumerate(section.get("widgets", []))]
    if len(widgets) > INSIGHTS_MAX_WIDGETS or (kind == "report" and not widgets):
        problems.append(f"{here}: {'1 to' if kind == 'report' else 'at most'} {INSIGHTS_MAX_WIDGETS} widgets")
    seen: set[Any] = set()
    for at, widget in widgets[:INSIGHTS_MAX_WIDGETS]:
        problems += _insights_widget(at, widget, entities)
        ident = widget.get("id") if isinstance(widget, dict) else None
        if isinstance(ident, str):
            if ident in seen:
                problems.append(f"{at}.id: the id of another widget here")
            seen.add(ident)
    return problems


def _contrast(a: tuple[int, ...], b: tuple[int, ...]) -> float:
    """The contrast of two colors as WCAG measures it: 1 (none) to 21."""

    def luminance(color: tuple[int, ...]) -> float:
        parts = [c / 255 for c in color]
        red, green, blue = (p / 12.92 if p <= 0.04045 else ((p + 0.055) / 1.055) ** 2.4 for p in parts)
        return 0.2126 * red + 0.7152 * green + 0.0722 * blue

    high, low = sorted((luminance(a), luminance(b)), reverse=True)
    return (high + 0.05) / (low + 0.05)


def _card_colors(where: str, value: Any) -> list[str]:
    """A card's colors: the writing and the bars have to be readable on every background, also where two meet."""
    if not isinstance(value, dict):
        return [f"{where}: an object (background, angle, text, accent)"]
    colors = {**CARD_COLORS, **value}
    problems = _unknown(where, value, CARD_COLORS) + _whole(f"{where}.angle", colors["angle"], 0, 359)
    background = colors["background"]
    if not isinstance(background, list) or not 1 <= len(background) <= 3 or not all(
            isinstance(c, str) and COLOR.fullmatch(c) for c in background):  # fmt: skip
        problems.append(f"{where}.background: 1 to 3 colors like #1d4ed8")
    for key in ("text", "accent"):
        if not isinstance(colors[key], str) or not COLOR.fullmatch(colors[key]):
            problems.append(f"{where}.{key}: a color like #1d4ed8")
    if problems:
        return problems
    rgb = [tuple(int(c[i : i + 2], 16) for i in (1, 3, 5)) for c in background]
    shades = list(rgb)
    for a, b in pairwise(rgb):  # a gradient can be darker in the middle than at both ends
        shades += [tuple(int(x + (y - x) * n / 8 + 0.5) for x, y in zip(a, b, strict=True)) for n in range(1, 8)]
    for key, least in (("text", 4.5), ("accent", 3)):
        color = tuple(int(colors[key][i : i + 2], 16) for i in (1, 3, 5))
        worst = min(_contrast(color, shade) for shade in shades)
        if worst < least:
            problems.append(f"{where}.{key}: too close to the background ({worst:.1f}:1, needs {least}:1)")
    return problems


def check_card(where: str, content: Any) -> list[str]:
    """A statistics card design (the content of an ``insights_card`` template): the rules of Sonara's cards.parse and its
    CardDesign. Data only, so no code, pictures or addresses, and colors everybody can read."""
    if not isinstance(content, dict):
        return [f"{where}: a statistics card file (a JSON object)"]
    try:
        size = len(json.dumps(content, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8"))
    except (TypeError, ValueError, RecursionError):
        return [f"{where}: values that aren't JSON"]
    if size > CARD_MAX_BYTES:
        return [f"{where}: a card design is at most {CARD_MAX_BYTES // 1024} KB"]
    if content.get("format") != CARD_FORMAT:
        return [f'{where}.format: "{CARD_FORMAT}"']
    if type(content.get("version")) is not int or content["version"] != CARD_VERSION:
        return [f"{where}.version: {CARD_VERSION} (the format's version)"]
    problems = _unknown(where, content, CARD_FILE_KEYS)
    if not isinstance(content.get("name"), str) or not 0 < len(_line(content["name"])) <= 100:
        problems.append(f"{where}.name: 1 to 100 characters")
    problems += _words(f"{where}.description", content.get("description", ""), 1000)
    design, here = content.get("design"), f"{where}.design"
    if not isinstance(design, dict):
        return [*problems, f"{here}: an object (format, layout, align, artwork, colors and what is shown)"]
    problems += _unknown(here, design, (*CARD_CHOICES, *CARD_SWITCHES, "colors"))
    for key, choices in CARD_CHOICES.items():
        if key in design and design[key] not in choices:
            problems.append(f"{here}.{key}: one of {', '.join(choices)}")
    problems += [f"{here}.{k}: true or false" for k in CARD_SWITCHES if not isinstance(design.get(k, True), bool)]
    return problems + _card_colors(f"{here}.colors", design.get("colors", {}))


def check_insights_template(where: str, data: Any, template_id: str | None = None, kind: str | None = None) -> list[str]:
    """An official dashboard, report or card design: the whole template for Sonara 1.15.0 or later, whose content has its
    name and description. It is for every server, so it names no address, and nothing in it is only a placeholder."""
    if not isinstance(data, dict):
        return [f"{where}: a template (a JSON object)"]
    found = data.get("kind")
    if not isinstance(found, str) or found not in INSIGHTS_KINDS or found != (kind or found):
        return [f"{where}.kind: {kind or ', '.join(INSIGHTS_KINDS)}"]
    problems = _official_template(where, data, found, template_id, INSIGHTS_MIN_SONARA, "Sonara Insights came with 1.15.0")
    content = data.get("content")
    if found == "insights_card":
        return problems + check_card(f"{where}.content", content)
    problems += check_insights(f"{where}.content", content, INSIGHTS_KINDS[found])
    if not isinstance(content, dict):
        return problems
    if content.get("min_sonara") != data.get("minimum_sonara_version"):
        problems.append(f"{where}.content.min_sonara: the same as the template's minimum_sonara_version")
    if any(_URL.search(text) or _WWW.search(text) or _USERINFO.search(text) for text in _strings(content)):
        problems.append(f"{where}.content: holds an address")
    entities = content.get("entities")
    for key, item in entities.items() if isinstance(entities, dict) else ():
        if isinstance(item, dict) and (not item.get("name") or item.get("kind") not in INSIGHTS_ENTITIES):
            problems.append(f"{where}.content.entities.{key}: a name, and a kind out of {', '.join(INSIGHTS_ENTITIES)}")
    return problems


def check_insights_file(where: str, content: Any) -> list[str]:
    """A dashboard, a report or a card design on its own: which one it is stands in the file."""
    if isinstance(content, dict) and content.get("format") == CARD_FORMAT:
        return check_card(where, content)
    kind = content.get("kind") if isinstance(content, dict) else None
    return check_insights(where, content, "report" if kind == "report" else "dashboard")


def check_template_manifest(where: str, data: Any) -> list[str]:
    """A template release manifest (``template.json``); workflow templates' content is a workflow file."""
    if not isinstance(data, dict):
        return [f"{where}: a JSON object"]
    problems = []
    if not ID.fullmatch(str(data.get("id", ""))):
        problems.append(f"{where}.id: a reverse-DNS style id")
    if data.get("type", "template") != "template":
        problems.append(f"{where}.type: template")
    if data.get("kind") not in TEMPLATE_KINDS:
        problems.append(f"{where}.kind: one of {', '.join(sorted(TEMPLATE_KINDS))}")
    if not SEMVER.fullmatch(str(data.get("version", ""))):
        problems.append(f"{where}.version: a version like 1.2.3")
    if not isinstance(data.get("content"), dict):
        problems.append(f"{where}.content: an object")
    elif data.get("kind") == "workflow":
        problems += check_workflow(f"{where}.content", data["content"])
        if data["content"].get("version") not in (None, data.get("version")):
            problems.append(f"{where}: the workflow's version and the template's version differ")
    elif data.get("kind") == "collection_profile":
        problems += check_profile(f"{where}.content", data["content"])
        if data["content"].get("version") not in (None, data.get("version")):
            problems.append(f"{where}: the profile's version and the template's version differ")
    elif data.get("kind") == "migration_plan":
        problems += check_migration_plan(f"{where}.content", data["content"])
        if data["content"].get("version") not in (None, data.get("version")):
            problems.append(f"{where}: the plan's version and the template's version differ")
    elif data.get("kind") == "backup_policy":  # its version is the file format's, not the template's
        problems += check_backup_policy(f"{where}.content", data["content"])
    elif data.get("kind") == "blend_artwork":  # a cover design; its version is the file format's too
        problems += check_design(f"{where}.content", data["content"])
    elif data.get("kind") == "insights_card":
        problems += check_card(f"{where}.content", data["content"])
    elif data.get("kind") in INSIGHTS_KINDS:
        problems += check_insights(f"{where}.content", data["content"], INSIGHTS_KINDS[data["kind"]])
    return problems


def check_local_templates(root: Path = ROOT) -> list[str]:
    """Every templates/<name>/template.json and its frozen releases."""
    problems = []
    for path in sorted((root / "templates").glob("*/template.json")) + sorted(
        (root / "templates").glob("*/releases/*/template.json")
    ):
        where = path.relative_to(root).as_posix()
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except ValueError:
            problems.append(f"{where}: not valid JSON")
            continue
        problems += check_template_manifest(where, data)
        if path.parent.parent.name == "releases" and data.get("version") != path.parent.name:
            problems.append(f"{where}: its version isn't {path.parent.name}")
    return problems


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
    requires = entry.get("requires")
    if requires is not None and (
        kind != "template"
        or not isinstance(requires, dict)
        or not all(isinstance(p, str) for p in requires.get("permissions") or [])
        or not all(isinstance(m, dict) and ID.fullmatch(str(m.get("id", ""))) for m in requires.get("modules") or [])
    ):
        problems.append(
            f"{where}.requires: workflow templates only, {{permissions: [...], modules: [{{id, version}}]}}"
        )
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
            if entry.get("type") == "template":
                problems += check_template_manifest(where, manifest)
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
    parser.add_argument("--workflow", type=Path, action="append", default=[],
                        help="check a Sonara Flow workflow file instead (repeatable)")  # fmt: skip
    parser.add_argument("--profile", type=Path, action="append", default=[],
                        help="check a monitoring profile file instead (repeatable)")  # fmt: skip
    parser.add_argument("--plan", type=Path, action="append", default=[],
                        help="check a migration plan preset instead (repeatable)")  # fmt: skip
    parser.add_argument("--policy", type=Path, action="append", default=[],
                        help="check a portable backup policy instead (repeatable)")  # fmt: skip
    parser.add_argument("--design", type=Path, action="append", default=[],
                        help="check a Blend cover design file instead (repeatable)")  # fmt: skip
    parser.add_argument("--insights", type=Path, action="append", default=[],
                        help="check an Insights dashboard, report or card design instead (repeatable)")  # fmt: skip
    args = parser.parse_args(argv)
    if args.workflow or args.profile or args.plan or args.policy or args.design or args.insights:
        found = []
        files = ([(p, check_workflow) for p in args.workflow] + [(p, check_profile) for p in args.profile]
                 + [(p, check_migration_plan) for p in args.plan]
                 + [(p, check_backup_policy) for p in args.policy] + [(p, check_design) for p in args.design]
                 + [(p, check_insights_file) for p in args.insights])  # fmt: skip
        for path, check in files:
            try:
                found += check(path.name, json.loads(path.read_text(encoding="utf-8")))
            except (OSError, ValueError) as exc:
                found.append(f"{path.name}: can't be read as JSON ({exc.__class__.__name__})")
        for problem in found:
            print(problem, file=sys.stderr)
        print(f"{len(args.workflow)} workflow files, {len(args.profile)} profile files, {len(args.plan)} plan files, "
              f"{len(args.policy)} policy files, {len(args.design)} design files, {len(args.insights)} Insights files, "
              f"{len(found)} problems")  # fmt: skip
        return 1 if found else 0
    raw = args.path.read_bytes()
    try:
        index = json.loads(raw)
    except ValueError as exc:
        print(f"registry.json isn't valid JSON: {exc}", file=sys.stderr)
        return 1
    problems = check_index(index)
    if args.path == ROOT / "registry.json":
        problems += check_local_templates()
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
