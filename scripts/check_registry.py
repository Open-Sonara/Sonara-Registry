"""Check registry.json (registry_version 2: modules, themes, templates) the way Sonara reads it.

    python scripts/check_registry.py                 # format only (offline), plus the templates in templates/
    python scripts/check_registry.py --fetch         # also download every release manifest and verify it
    python scripts/check_registry.py --public-key <base64>   # also verify registry.json.sig (needs cryptography)
    python scripts/check_registry.py --workflow FILE  # check Sonara Flow workflow files (.sonara-flow.json)
    python scripts/check_registry.py --profile FILE   # check monitoring profile files (.sonara-collection-profile.json)
    python scripts/check_registry.py --plan FILE      # check migration plan presets (.sonara-migration-plan.json)
    python scripts/check_registry.py --policy FILE    # check portable backup policies (Sonara Vault)
    python scripts/check_registry.py --design FILE    # check Blend cover design files (Sonara Blend)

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
                  "blend_artwork"}  # Sonara Blend (Phase 42)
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
COVER_LICENSE, COVER_MIN_SONARA = "AGPL-3.0-or-later", (1, 14, 0)  # Blend's covers came with Sonara 1.14.0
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


def check_cover(where: str, data: Any, template_id: str | None = None) -> list[str]:
    """An official cover design: the whole ``blend_artwork`` template as Sonara's services/templates.py reads it
    (fields, lengths, versions), for Sonara 1.14.0 or later, with the design file as its content (:func:`check_design`),
    whose name and description are the template's. ``template_id``: the id templates.json lists it under."""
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
    if text.get("kind") != "blend_artwork":
        problems.append(f'{where}.kind: "blend_artwork"')
    if not isinstance(text.get("name"), str) or not 0 < len(text["name"]) <= 100:
        problems.append(f"{where}.name: 1 to 100 characters")
    if not isinstance(text.get("description"), str) or not 0 < len(text["description"]) <= 1000:
        problems.append(f"{where}.description: what it looks like, at most 1000 characters")
    for key, most in (("author", 200), ("license", 64)):
        if not isinstance(text.get(key, ""), str) or len(text.get(key, "")) > most:
            problems.append(f"{where}.{key}: at most {most} characters")
    if text.get("license") != COVER_LICENSE:
        problems.append(f"{where}.license: {COVER_LICENSE}, like the other official templates")
    if text.get("sonara_api_version", "1") != "1":
        problems.append(f'{where}.sonara_api_version: "1"')
    for key in ("version", "minimum_sonara_version", "maximum_sonara_version"):
        value = text.get(key, "1.0.0" if key == "minimum_sonara_version" else None)
        if (value is not None or key == "version") and (
            not isinstance(value, str) or len(value) > 32 or not SEMVER.fullmatch(value)
        ):
            problems.append(f"{where}.{key}: a version like 1.14.0")
    found = SEMVER.fullmatch(str(text.get("minimum_sonara_version", "")))
    if found and tuple(int(found.group(n)) for n in (1, 2, 3)) < COVER_MIN_SONARA:
        problems.append(f"{where}.minimum_sonara_version: 1.14.0 or later (Sonara Blend's covers came with 1.14.0)")
    tags = data.get("tags", [])
    if not isinstance(tags, list) or len(tags) > 10 or any(
            not isinstance(t, str) or not t.strip() or len(t.strip()) > 40 for t in tags):  # fmt: skip
        problems.append(f"{where}.tags: at most 10 tags of 1 to 40 characters")
    content = data.get("content")
    problems += check_design(f"{where}.content", content)
    if isinstance(content, dict):
        for key in ("name", "description"):
            if isinstance(content.get(key), str) and isinstance(text.get(key), str) and content[key] != data[key]:
                problems.append(f"{where}.content.{key}: the same as the template's {key}")
    return problems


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
    args = parser.parse_args(argv)
    if args.workflow or args.profile or args.plan or args.policy or args.design:
        found = []
        files = ([(p, check_workflow) for p in args.workflow] + [(p, check_profile) for p in args.profile]
                 + [(p, check_migration_plan) for p in args.plan]
                 + [(p, check_backup_policy) for p in args.policy] + [(p, check_design) for p in args.design])  # fmt: skip
        for path, check in files:
            try:
                found += check(path.name, json.loads(path.read_text(encoding="utf-8")))
            except (OSError, ValueError) as exc:
                found.append(f"{path.name}: can't be read as JSON ({exc.__class__.__name__})")
        for problem in found:
            print(problem, file=sys.stderr)
        print(f"{len(args.workflow)} workflow files, {len(args.profile)} profile files, {len(args.plan)} plan files, "
              f"{len(args.policy)} policy files, {len(args.design)} design files, {len(found)} problems")  # fmt: skip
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
