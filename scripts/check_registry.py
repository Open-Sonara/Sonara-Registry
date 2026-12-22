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
    python scripts/check_registry.py --visualizer FILE  # check presets, collections, timelines, overlays (Visualizer)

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
knows. Sonara Visualizer's templates (``kind: visualizer_preset``, ``visualizer_collection``, ``visualizer_timeline``
and ``visualizer_overlay``) are checked with the rules of Sonara's services/visualizer (:func:`check_visualizer`)
against a copy of the engine's catalog (scripts/visualizer_catalog.json): presets with the layers, effects and values
the engine knows, saying at least as much flashing and motion as Sonara works out; collections of presets; timelines of
one recording; overlays that name no device. At most 400 KB, pictures inside. The official ones are whole templates
(:func:`check_visualizer_template`); what their shader code draws only a browser shows.
Standard library only, except for signature checks.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import math
import re
import sys
import unicodedata
import urllib.parse
import urllib.request
from collections.abc import Callable
from contextlib import suppress
from html.parser import HTMLParser
from itertools import pairwise
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
ID = re.compile(r"^[a-z0-9][a-z0-9-]*(\.[a-z0-9][a-z0-9-]*)+$")
SEMVER = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:[-+][0-9A-Za-z.-]+)?$")
SHA256 = re.compile(r"^(sha256:)?[0-9a-f]{64}$")
HTTPS = re.compile(r"^https://\S{4,500}$")
MAX_MANIFEST_BYTES, MAX_TEMPLATE_BYTES = 64_000, 600_000  # Sonara's services/modules/registry.py
REVIEW = {"reviewed", "unreviewed", "flagged"}
TYPES = {"module", "theme", "template"}
TEMPLATE_KINDS = {"layout", "smart_playlist", "widget", "organization", "inbox_rules", "workflow",
                  "collection_profile", "collection",  # collection kinds: Sonara Collections (Phase 35)
                  "quality_profile",  # Sonara Quality (Phase 36)
                  "migration_plan",  # Sonara Migration (Phase 38)
                  "backup_policy",  # Sonara Vault (Phase 40)
                  "blend_artwork",  # Sonara Blend (Phase 42)
                  "insights_dashboard", "insights_report", "insights_card",  # Sonara Insights (Phase 43)
                  "visualizer_preset", "visualizer_collection", "visualizer_timeline",  # Sonara Visualizer (Phase 44)
                  "visualizer_overlay"}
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


# Sonara Visualizer (Sonara 1.16.0, Phase 44): presets, collections of presets that take turns, timelines and overlays
# (the template kinds ``visualizer_preset``, ``visualizer_collection``, ``visualizer_timeline`` and
# ``visualizer_overlay``). A template's content is the file Sonara exports: a preset (services/visualizer/documents.py,
# format "sonara.visualizer.preset"), a collection with the presets it brings (collection_files.py), a timeline of one
# recording (timeline_documents.py, timelines.py) or the options of an overlay (overlays.py). What a preset may hold
# comes from the engine's catalog: visualizer_catalog.json next to this script is a copy of Sonara's
# server/sonara/services/visualizer/catalog.json, unchanged (copy it again when Sonara's changes). Read strictly: what
# Sonara would leave out with a note (an unknown field, a built-in preset it doesn't have) is a problem here, and so is
# a text it would change. How much a preset flashes and moves is worked out the way Sonara does it (its accessibility
# floor from layers, effects and what the sound moves), and a preset may say more, never less. What this can't tell
# offline: what shader code draws (it is given only to the browser's graphics compiler, never run here or on a server),
# how the pictures inside a file look and how many pixels they have, whether the controls an overlay sets fit its
# preset, and whether a timeline's times fit its recording. This block is the same in Sonara-Templates'
# check_templates.py and Sonara-Registry's check_registry.py: keep the two in step, and in step with Sonara.
VISUALIZER_KINDS = {"visualizer_preset": "preset", "visualizer_collection": "collection",
                    "visualizer_timeline": "timeline", "visualizer_overlay": "overlay"}  # fmt: skip
VISUALIZER_MIN_SONARA = (1, 16, 0)
VISUALIZER_CATALOG = Path(__file__).resolve().parent / "visualizer_catalog.json"
VISUALIZER_TEMPLATE_BYTES = 400 * 1024  # a whole template of the registry, its pictures inside
PRESET_FORMAT, COLLECTION_FORMAT, TIMELINE_FORMAT = ("sonara.visualizer.preset", "sonara.visualizer.collection",
                                                     "sonara.visualizer.timeline")  # fmt: skip
VIZ_FLASHING, VIZ_MOTION = ("none", "mild", "strong"), ("still", "low", "medium", "high")
VIZ_SPEED, VIZ_MULTIPLY, VIZ_PLACE = (0.1, 3.0), (-100.0, 100.0), 100_000.0
VIZ_RATE, VIZ_HERTZ = (0.0, 10_000.0), (20.0, 20_000.0)
VIZ_SENSITIVITY, VIZ_THRESHOLD, VIZ_TRANSITION, VIZ_AMOUNT = 4.0, 0.95, 10.0, 1_000_000.0
VIZ_FAST_ATTACK_MS, VIZ_MILD_AT, VIZ_STRONG_AT, VIZ_FAST_SPEED = 80, 0.25, 0.6, 1.5
VIZ_MODES, VIZ_CONTRASTS, VIZ_IMAGE_TYPES = ("set", "add", "multiply"), ("normal", "high"), ("image/webp", "image/png",
                                                                                           "image/jpeg")  # fmt: skip
# what a control can be → the types of what it can change
VIZ_CONTROLS = {"number": ("number", "integer"), "boolean": ("boolean",), "choice": ("choice",), "color": ("color",),
                "gradient": ("gradient",), "text": ("text",), "image": ("image",)}  # fmt: skip
VIZ_ID = re.compile(r"[a-z][a-z0-9_-]{0,39}")
VIZ_COLOR = re.compile(r"#[0-9a-fA-F]{6}(?:[0-9a-fA-F]{2})?|transparent|palette:(?:[0-5]|bg|text)")
VIZ_HEX = re.compile(r"#[0-9a-fA-F]{6}")
VIZ_SEMVER = re.compile(r"\d{1,4}\.\d{1,4}\.\d{1,4}")
VIZ_ASSET = re.compile(r"[A-Za-z0-9_-]{1,64}")
VIZ_CODE_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
VIZ_BUILTIN = re.compile(r"builtin:([a-z0-9][a-z0-9_-]{0,39})")
VIZ_PICTURE_STARTS = {"image/png": (b"\x89PNG\r\n\x1a\n",), "image/jpeg": (b"\xff\xd8\xff",), "image/webp": (b"RIFF",)}
# what Sonara's core/text.py plain_text drops or turns into one space; a text it would change is refused here
_VIZ_INVISIBLE = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")
_VIZ_DROP = frozenset({"script", "style", "template", "noscript", "iframe", "object", "embed", "svg", "math", "head",
                       "title", "textarea", "select"})  # fmt: skip
_VIZ_BREAK = frozenset({"br", "p", "div", "li", "ul", "ol", "tr", "td", "th", "table", "h1", "h2", "h3", "h4", "h5",
                        "h6", "blockquote", "pre", "section", "article", "header", "footer", "hr", "dd",
                        "dt"})  # fmt: skip
# collections (collection_files.py, collections.py)
COLLECTION_KEYS = ("format", "version", "name", "description", "items", "order", "switch", "transition", "device_types",
                   "presets")  # fmt: skip
COLLECTION_ORDERS, COLLECTION_SWITCHES = ("sequential", "random", "weighted"), ("track", "time", "beat", "quiet")
VIZ_DEVICE_TYPES = ("browser", "desktop", "mobile", "tablet", "tv", "speaker", "other")
COLLECTION_MAX_ITEMS, COLLECTION_MAX_PRESETS = 200, 60
COLLECTION_KEY = re.compile(r"[a-z0-9][a-z0-9_-]{0,39}")
# timelines (timeline_documents.py)
TIMELINE_DAY, TIMELINE_MOST = 86_400.0, 10_000.0
TIMELINE_CHOICES = ("preset", "palette", "transition")
TIMELINE_EASES = ("linear", "hold", "ease", "square", "sqrt", "exp", "smoothstep")
TIMELINE_MARKERS = ("intro", "verse", "chorus", "bridge", "breakdown", "instrumental", "outro", "energy", "drop",
                    "quiet", "section", "custom")  # fmt: skip
TIMELINE_BASES = ("person", "estimated")
TIMELINE_RECORDING = ("title", "artist", "duration", "isrc", "mbid", "sha256")
_VIZ_TID, _VIZ_TKEY, _VIZ_TPLACE = r"[a-z][a-z0-9_-]{0,39}", r"[a-z][a-z0-9_]{0,39}", r"[a-z_]{1,20}"
TIMELINE_TARGET = re.compile(
    rf"layers\.{_VIZ_TID}\.(?:opacity|visible|params\.{_VIZ_TKEY}|transform\.{_VIZ_TPLACE}|effects\.[0-9]\.{_VIZ_TKEY})"
    rf"|effects\.[0-9]\.{_VIZ_TKEY}|camera\.{_VIZ_TPLACE}|palette\.shift|scene\.speed"
)
VIZ_ISRC = re.compile(r"[A-Z]{2}[A-Z0-9]{3}\d{7}")
VIZ_SHA256 = re.compile(r"[0-9a-f]{64}")
# overlays (overlays.py Options, Element, Style, Show): a field → its choices (a tuple), its range (low, high, whole) or
# the kind of value it takes, and its default
OVERLAY_OPTIONS: dict[str, Any] = {
    "version": ((1,), 1), "width": ((160, 3840, True), 1920), "height": ((90, 2160, True), 1080),
    "fps": ((10, 60, True), 30), "quality": (("low", "balanced", "high"), "balanced"), "transparent": (bool, True),
    "background": ("hex", "#000000"), "preset": ("preset", None), "controls": ("controls", {}),
    "elements": ("elements", None), "show": ("show", {}), "palette": (("player", "preset", "custom"), "player"),
    "colors": ("colors", []), "font": (("system", "serif", "rounded", "mono"), "system"), "player": ("player", None),
    "hide_explicit": (bool, False), "when_idle": (("hide", "visual"), "hide"),
}  # fmt: skip
OVERLAY_ELEMENT: dict[str, Any] = {
    "id": ("element_id", None), "kind": (("visual", "track", "artwork", "progress", "spectrum", "lyrics"), None),
    "x": ((0.0, 100.0, False), 0.0), "y": ((0.0, 100.0, False), 0.0), "width": ((1.0, 100.0, False), 100.0),
    "height": ((1.0, 100.0, False), 100.0), "opacity": ((0.0, 1.0, False), 1.0), "visible": (bool, True),
    "style": ("style", {}),
}  # fmt: skip
OVERLAY_STYLE: dict[str, Any] = {
    "align": (("left", "center", "right"), "left"), "size": ((0.25, 6.0, False), 1.0), "color": ("hex_or_none", None),
    "background": ("hex_or_none", None), "background_opacity": ((0.0, 1.0, False), 0.0), "radius": ((0, 50, True), 0),
    "animation": (("none", "fade", "slide"), "fade"), "lyrics": (("line", "words", "scroll"), "line"),
}  # fmt: skip
OVERLAY_SHOW = ("title", "artist", "album", "artwork", "progress", "lyrics")
OVERLAY_ELEMENT_ID = re.compile(r"[a-z0-9_-]{1,40}")
OVERLAY_MAX_ELEMENTS, OVERLAY_MAX_CONTROLS, OVERLAY_MAX_COLORS = 12, 40, 6


class _VizPlain(HTMLParser):
    """Sonara's core/text.py _Text: the words of a text without its tags."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.dropping = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in _VIZ_DROP:
            self.dropping += 1
        elif tag in _VIZ_BREAK:
            self.parts.append(" ")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in _VIZ_BREAK:
            self.parts.append(" ")

    def handle_endtag(self, tag: str) -> None:
        if tag in _VIZ_DROP:
            self.dropping = max(0, self.dropping - 1)
        elif tag in _VIZ_BREAK:
            self.parts.append(" ")

    def handle_data(self, data: str) -> None:
        if not self.dropping:
            self.parts.append(data)


def _viz_plain(raw: str) -> str:
    """What Sonara keeps of a text (core/text.py plain_text without its length cap)."""
    parser = _VizPlain()
    try:
        parser.feed(raw)
        parser.close()
        text = "".join(parser.parts)
    except Exception:
        text = re.sub(r"<[^>]*>", " ", raw)
    text = _VIZ_INVISIBLE.sub("", text)
    hidden = ("Cc", "Cf", "Cs", "Co")
    text = "".join(c if c in "\t\n\r " or unicodedata.category(c) not in hidden else " " for c in text)
    return re.sub(r"\s+", " ", text).strip()


_VIZ_LOADED: dict[str, Any] = {}


def visualizer_catalog() -> dict[str, Any]:
    """The engine's catalog (visualizer_catalog.json), read once, with what the rules look up by name. ValueError when
    the copy is missing or isn't the catalog."""
    if "catalog" in _VIZ_LOADED:
        return _VIZ_LOADED["catalog"]
    try:
        raw = json.loads(VISUALIZER_CATALOG.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"{VISUALIZER_CATALOG.name} is missing or isn't JSON: copy Sonara's "
                         "server/sonara/services/visualizer/catalog.json next to this script") from exc  # fmt: skip
    if not isinstance(raw, dict) or raw.get("format") != "sonara.visualizer.catalog":
        raise ValueError(f"{VISUALIZER_CATALOG.name} isn't the Visualizer's catalog")

    def by_id(items: Any) -> dict[str, Any]:
        return {str(i["id"]) if isinstance(i, dict) else str(i): i if isinstance(i, dict) else {"id": i}
                for i in items or ()}  # fmt: skip

    def specs(items: Any) -> dict[str, Any]:
        return {str(s["key"]): s for s in items or ()}

    def kinds(items: Any) -> dict[str, Any]:
        return {str(i["type"]): {"type": str(i["type"]), "label": str(i.get("label") or i["type"]),
                                 "params": specs(i.get("params")), "group": str(i.get("group") or ""),
                                 "backends": tuple(i.get("backends") or ()),
                                 "flashing": str(i.get("flashing") or "none"),
                                 "motion": str(i.get("motion") or "still"), "cost": float(i.get("cost") or 0),
                                 "coverage": float(i.get("coverage", 1)), "inputs": by_id(i.get("inputs")),
                                 "outputs": by_id(i.get("outputs"))} for i in items or ()}  # fmt: skip

    palette = raw.get("palette") or {}
    found = {
        "version": raw["version"], "limits": raw["limits"], "categories": by_id(raw["categories"]),
        "sources": by_id(raw["sources"]), "blends": set(by_id(raw["blends"])), "masks": set(by_id(raw["masks"])),
        "curves": set(by_id(raw["curves"])), "transitions": by_id(raw["transitions"]), "layers": kinds(raw["layers"]),
        "effects": kinds(raw["effects"]), "nodes": kinds(raw.get("nodes")), "camera": specs(raw.get("camera")),
        "transform": specs(raw.get("transform")), "background": specs(raw.get("background")),
        "layer": specs(raw.get("layer")), "scene": specs(raw.get("scene")), "palette": specs(palette.get("params")),
        "palette_sources": set(by_id(palette.get("sources"))),
        "palette_behaviors": set(by_id(palette.get("behaviors"))),
        "builtin": {str(b["id"]): b for b in raw["builtin"]},
    }  # fmt: skip
    _VIZ_LOADED["catalog"] = found
    return found


class _VizWrong(Exception):
    """This value can't be used; the problem is written down already."""


def _viz_target_spec(scene: dict[str, Any], path: Any, cat: dict[str, Any]) -> dict[str, Any] | None:
    """What a path of a scene names (documents.target_spec): ``layers.<id>.params.<key>``,
    ``layers.<id>.transform.<key>``, ``layers.<id>.opacity`` or ``.visible``, ``layers.<id>.effects.<n>.<key>``,
    ``effects.<n>.<key>``, ``camera.<key>``, ``background.color``, ``palette.shift`` or ``.speed``, ``scene.speed``.
    None: nothing."""
    if not isinstance(path, str) or len(path) > 160:
        return None
    head, *rest = path.split(".")
    groups = {key: cat[key] for key in ("scene", "palette", "camera", "background")}
    if head in groups:
        return groups[head].get(rest[0]) if len(rest) == 1 else None
    if head == "effects" and len(rest) == 2:
        return _viz_effect_spec(scene.get("effects"), rest[0], rest[1], cat)
    if head != "layers" or len(rest) < 2:
        return None
    layer = next((item for item in scene.get("layers") or () if item.get("id") == rest[0]), None)
    if layer is None:
        return None
    part, *names = rest[1:]
    if not names:
        return cat["layer"].get(part)
    if part == "transform" and len(names) == 1:
        return cat["transform"].get(names[0])
    if part == "params" and len(names) == 1:
        kind = cat["layers"].get(layer.get("type", ""))
        return kind["params"].get(names[0]) if kind is not None else None
    if part == "effects" and len(names) == 2:
        return _viz_effect_spec(layer.get("effects"), names[0], names[1], cat)
    return None


def _viz_effect_spec(effects: Any, index: str, key: str, cat: dict[str, Any]) -> dict[str, Any] | None:
    items = effects or ()
    if not re.fullmatch(r"\d{1,2}", index) or int(index) >= len(items):
        return None
    kind = cat["effects"].get(items[int(index)].get("type", ""))
    return kind["params"].get(key) if kind is not None else None


def _viz_range(spec: dict[str, Any], mode: str) -> tuple[float, float]:
    """What a connection's min and max may be: values of what it moves, what is added to them, or a factor."""
    if mode == "multiply":
        return VIZ_MULTIPLY
    if spec.get("type") not in ("number", "integer"):
        return 0.0, 1.0
    low, high = float(spec.get("min", -VIZ_AMOUNT)), float(spec.get("max", VIZ_AMOUNT))
    return (low - high, high - low) if mode == "add" else (low, high)


def _viz_value_at(scene: dict[str, Any], path: str, spec: dict[str, Any]) -> Any:
    """What a path has now, the catalog's default where nothing is written (documents._value_at)."""
    head, *rest = path.split(".")
    if head == "scene":
        return scene.get(rest[0], spec.get("default"))
    node: Any = scene.get(head)
    if head == "layers":
        node = next((item for item in node or () if item.get("id") == rest[0]), None)
        rest = rest[1:]
    if head == "effects" or rest[0] == "effects":  # effects.<n>.<key>: the key is one of its parameters
        rest = [*rest[:-1], "params", rest[-1]]
    for key in rest:
        node = node[int(key)] if isinstance(node, list) else node.get(key) if isinstance(node, dict) else None
    return spec.get("default") if node is None else node


def _viz_control_default(scene: dict[str, Any], control: dict[str, Any], cat: dict[str, Any]) -> Any:
    """Where a control stands while the scene is as it was written (documents.control_default)."""
    first = control["targets"][0]
    spec = _viz_target_spec(scene, first["path"], cat) or {}
    now = _viz_value_at(scene, first["path"], spec)
    if control["type"] != "number":
        return now
    low, high = float(first.get("min", spec.get("min", 0))), float(first.get("max", spec.get("max", 1)))
    return round(max(0.0, min(1.0, (float(now) - low) / (high - low))), 6) if high != low else 0.0


def _viz_circular(edges: list[dict[str, Any]]) -> bool:
    waits: dict[str, set[str]] = {}
    for edge in edges:
        waits.setdefault(edge["to"].partition(".")[0], set()).add(edge["from"].partition(".")[0])
    while waits:
        ready = [node for node, before in waits.items() if not before & waits.keys()]
        if not ready:
            return True
        for node in ready:
            del waits[node]
    return False


def _viz_web_address(value: str) -> bool:
    """An http(s) address without a name and password in it (documents._web_address)."""
    try:
        parts = urllib.parse.urlsplit(value.strip())
        return (parts.scheme in ("http", "https") and bool(parts.hostname) and "@" not in parts.netloc
                and not re.search(r"[\s<>\"'`\\\x00-\x1f\x7f]", value.strip()))  # fmt: skip
    except ValueError:
        return False


class _VizWalk:
    """One pass over a preset file, as Sonara's documents._Walk makes it with ``assets="embedded"`` (pictures inside),
    but strict. Every method returns what Sonara would keep, so the floor and the size are worked out from the same
    document."""

    def __init__(self, cat: dict[str, Any], where: str) -> None:
        self.cat, self.where, self.problems = cat, where, []
        self.known_assets: set[str] = set()
        self.code_bytes = 0

    def wrong(self, path: str, message: str) -> _VizWrong:
        self.problems.append(f"{self.where}.{path}: {message}" if path else f"{self.where}: {message}")
        return _VizWrong()

    def object(self, raw: Any, path: str, known: Any) -> dict[str, Any]:
        if not isinstance(raw, dict):
            raise self.wrong(path, "is missing" if raw is None else "has to be an object")
        for key in raw:
            if key not in known:
                at = f"{path}.{str(key)[:40]}" if path else str(key)[:40]
                self.wrong(at, "unknown field (Sonara would leave it out)")
        return {k: v for k, v in raw.items() if k in known}

    def items(self, raw: Any, path: str, most: int, read: Callable[[Any, str], Any]) -> list[Any]:
        if raw is None:
            return []
        if not isinstance(raw, list):
            raise self.wrong(path, "has to be a list")
        if len(raw) > most:
            raise self.wrong(path, f"at most {most}, there are {len(raw)}")
        found = []
        for index, item in enumerate(raw):
            try:
                found.append(read(item, f"{path}.{index}"))
            except _VizWrong:
                continue
        return found

    def once(self, items: list[dict[str, Any]], path: str) -> list[dict[str, Any]]:
        seen: set[str] = set()
        for item in items:
            if item["id"] in seen:
                self.wrong(path, f"the id {item['id']!r} is used twice")
            seen.add(item["id"])
        return items

    def number(self, raw: Any, path: str, low: float, high: float, *, whole: bool = False) -> float | int:
        kind = "a whole number" if whole else "a number"
        if isinstance(raw, bool) or not isinstance(raw, int | float):
            raise self.wrong(path, f"has to be {kind}")
        if (isinstance(raw, float) and not math.isfinite(raw)) or (whole and raw != raw // 1):
            raise self.wrong(path, f"has to be {kind}")
        if not low <= raw <= high:
            raise self.wrong(path, f"has to be between {low:g} and {high:g}")
        return int(raw) if whole else round(raw, 6)

    def boolean(self, raw: Any, path: str) -> bool:
        if not isinstance(raw, bool):
            raise self.wrong(path, "has to be true or false")
        return raw

    def one_of(self, raw: Any, path: str, values: Any, what: str = "one of the choices") -> str:
        known = sorted(values)
        if not isinstance(raw, str) or raw not in known:
            shown = f"{raw!r} " if isinstance(raw, str) and VIZ_ID.fullmatch(raw) else ""
            listed = f" (there are {', '.join(known)})" if 0 < len(known) <= 12 else ""
            raise self.wrong(path, f"{shown}isn't {what}{listed}")
        return raw

    def text(self, raw: Any, path: str, most: int, *, needed: bool = False, lines: bool = False) -> str:
        """Words as Sonara keeps them: no markup, no characters that disguise others, no space twice or at the ends, on
        one line unless ``lines``."""
        if raw is not None and not isinstance(raw, str):
            raise self.wrong(path, "has to be text")
        if raw is not None and len(raw) > most:
            raise self.wrong(path, f"is too long (at most {most} characters)")
        value = raw or ""
        kept = "\n".join(_viz_plain(line) for line in value.splitlines()).strip("\n") if lines else _viz_plain(value)
        if kept != value:
            raise self.wrong(path, "has to be plain text: Sonara would change it (markup, control characters, spaces "
                                   "twice or at an end" + (")" if lines else ", or more than one line)"))  # fmt: skip
        if needed and not value:
            raise self.wrong(path, "is missing")
        return value

    def ident(self, raw: Any, path: str) -> str:
        if not isinstance(raw, str) or not VIZ_ID.fullmatch(raw):
            raise self.wrong(path, "has to be an id of small letters, digits, - and _ (at most 40)")
        return raw

    def color(self, raw: Any, path: str) -> str:
        if not isinstance(raw, str) or not VIZ_COLOR.fullmatch(raw):
            raise self.wrong(path, "has to be a color: #1f7a6d, palette:0 to palette:5, palette:bg, palette:text or "
                                   "transparent")  # fmt: skip
        return raw.lower()

    def hex(self, raw: Any, path: str) -> str:
        if not isinstance(raw, str) or not VIZ_HEX.fullmatch(raw):
            raise self.wrong(path, "has to be a color like #1f7a6d")
        return raw.lower()

    def image(self, raw: Any, path: str) -> str:
        """None, ``artwork`` for the song's cover, or ``asset:<id>`` of a picture inside the file."""
        if raw is None or raw == "" or raw == "artwork":
            return raw or ""
        ident = raw.removeprefix("asset:") if isinstance(raw, str) and raw.startswith("asset:") else ""
        if not VIZ_ASSET.fullmatch(ident):
            raise self.wrong(path, "has to be a picture of the preset (asset:<id>), artwork or empty: addresses aren't "
                                   "opened")  # fmt: skip
        if ident not in self.known_assets:
            raise self.wrong(path, f"there is no picture {ident!r} in this file")
        return f"asset:{ident}"

    def code(self, raw: Any, path: str) -> str:
        if raw is None:
            return ""
        if not isinstance(raw, str):
            raise self.wrong(path, "has to be text")
        most, together = self.cat["limits"]["code_bytes"], self.cat["limits"]["code_total_bytes"]
        size = len(raw.encode("utf-8", "replace"))
        if size > most:
            raise self.wrong(path, f"is too long (at most {most // 1024} KB)")
        if VIZ_CODE_CONTROL.search(raw):
            raise self.wrong(path, "has characters that can't be in shader code")
        self.code_bytes += size
        if self.code_bytes > together:
            raise self.wrong(path, f"all code of a preset together is at most {together // 1024} KB")
        return raw.replace("\r\n", "\n").replace("\r", "\n")

    def value(self, spec: dict[str, Any], raw: Any, path: str) -> Any:
        kind = str(spec["type"])
        if kind in ("number", "integer"):
            low, high = float(spec.get("min", -VIZ_AMOUNT)), float(spec.get("max", VIZ_AMOUNT))
            return self.number(raw, path, low, high, whole=kind == "integer")
        if kind == "boolean":
            return self.boolean(raw, path)
        if kind == "choice":
            return self.one_of(raw, path, [str(c["value"]) for c in spec.get("choices") or ()])
        if kind == "color":
            return self.color(raw, path)
        if kind == "gradient":
            return self.gradient(raw, path)
        if kind == "text":
            return self.text(raw, path, int(spec.get("max_length") or self.cat["limits"]["text"]), lines=True)
        if kind == "image":
            return self.image(raw, path)
        if kind == "band":
            return self.band(raw, path)
        if kind == "code":
            return self.code(raw, path)
        raise self.wrong(path, "can't be set with this catalog")

    def gradient(self, raw: Any, path: str) -> list[dict[str, Any]]:
        def stop(item: Any, at: str) -> dict[str, Any]:
            found = self.object(item, at, ("at", "color"))
            return {"at": self.number(found.get("at"), f"{at}.at", 0, 1),
                    "color": self.color(found.get("color"), f"{at}.color")}  # fmt: skip

        stops = self.items(raw, path, self.cat["limits"]["gradient_stops"], stop)
        if not raw:
            raise self.wrong(path, "needs a color at least")
        return sorted(stops, key=lambda item: float(item["at"]))

    def band(self, raw: Any, path: str) -> dict[str, int]:
        found = self.object(raw, path, ("from", "to"))
        start = round(self.number(found.get("from"), f"{path}.from", *VIZ_HERTZ))
        end = round(self.number(found.get("to"), f"{path}.to", *VIZ_HERTZ))
        if end <= start:
            raise self.wrong(path, "has to go from a lower to a higher frequency")
        return {"from": start, "to": end}

    def params(self, raw: Any, path: str, specs: dict[str, Any]) -> dict[str, Any]:
        found: dict[str, Any] = {}
        for key, value in self.object({} if raw is None else raw, path, specs).items():
            try:
                found[key] = self.value(specs[key], value, f"{path}.{key}")
            except _VizWrong:
                continue
        return found

    def kind(self, raw: dict[str, Any], path: str, kinds: dict[str, Any], what: str) -> dict[str, Any]:
        found = raw.get("type")
        if not isinstance(found, str) or found not in kinds:
            shown = f" {found!r}" if isinstance(found, str) and VIZ_ID.fullmatch(found) else " like this"
            raise self.wrong(f"{path}.type", f"Sonara has no {what}{shown}")
        return kinds[found]

    def effect(self, raw: Any, path: str) -> dict[str, Any]:
        found = self.object(raw, path, ("type", "enabled", "params"))
        kind = self.kind(found, path, self.cat["effects"], "effect")
        return {"type": kind["type"], "enabled": self.boolean(found.get("enabled", True), f"{path}.enabled"),
                "params": self.params(found.get("params"), f"{path}.params", kind["params"])}  # fmt: skip

    def mask(self, raw: Any, path: str) -> dict[str, Any]:
        found = self.object(raw, path, ("type", "layer", "feather", "invert", "size"))
        mask = {"type": self.one_of(found.get("type"), f"{path}.type", self.cat["masks"]),
                "feather": self.number(found.get("feather", 0.05), f"{path}.feather", 0, 1),
                "invert": self.boolean(found.get("invert", False), f"{path}.invert"),
                "size": self.number(found.get("size", 0.8), f"{path}.size", 0, 2)}  # fmt: skip
        if mask["type"] == "layer":
            mask["layer"] = self.ident(found.get("layer"), f"{path}.layer")
        elif "layer" in found:
            self.wrong(f"{path}.layer", "belongs to the mask of the type layer (Sonara would leave it out)")
        return mask

    def layer(self, raw: Any, path: str) -> dict[str, Any]:
        found = self.object(raw, path, ("id", "type", "name", "visible", "opacity", "blend", "transform", "mask",
                                        "params", "effects"))  # fmt: skip
        kind = self.kind(found, path, self.cat["layers"], "layer")
        transform = self.cat["transform"]
        layer: dict[str, Any] = {
            "id": self.ident(found.get("id"), f"{path}.id"), "type": kind["type"],
            "visible": self.boolean(found.get("visible", True), f"{path}.visible"),
            "opacity": self.number(found.get("opacity", 1), f"{path}.opacity", 0, 1),
            "blend": self.one_of(found.get("blend", "normal"), f"{path}.blend", self.cat["blends"],
                                 "a way of blending"),
            "transform": {**{k: s["default"] for k, s in transform.items() if s.get("default") is not None},
                          **self.params(found.get("transform"), f"{path}.transform", transform)},
            "params": self.params(found.get("params"), f"{path}.params", kind["params"]),
        }  # fmt: skip
        if found.get("name"):
            layer["name"] = self.text(found["name"], f"{path}.name", self.cat["limits"]["label"])
        if found.get("mask") is not None:
            layer["mask"] = self.mask(found["mask"], f"{path}.mask")
        if found.get("effects"):
            layer["effects"] = self.items(found["effects"], f"{path}.effects", self.cat["limits"]["layer_effects"],
                                          self.effect)  # fmt: skip
        return layer

    def palette(self, raw: Any, path: str) -> dict[str, Any]:
        found = self.object({} if raw is None else raw, path, ("source", "behavior", "colors", "background", "text",
                                                               "shift", "speed", "monochrome", "contrast"))  # fmt: skip
        cat = self.cat
        palette: dict[str, Any] = {
            "source": self.one_of(found.get("source", "preset"), f"{path}.source", cat["palette_sources"]),
            "behavior": self.one_of(found.get("behavior", "fixed"), f"{path}.behavior", cat["palette_behaviors"]),
            "shift": self.value(cat["palette"]["shift"], found.get("shift", 0), f"{path}.shift"),
            "speed": self.value(cat["palette"]["speed"], found.get("speed", cat["palette"]["speed"]["default"]),
                                f"{path}.speed"),
            "monochrome": self.boolean(found.get("monochrome", False), f"{path}.monochrome"),
            "contrast": self.one_of(found.get("contrast", "normal"), f"{path}.contrast", VIZ_CONTRASTS),
        }  # fmt: skip
        if found.get("colors") is not None:
            palette["colors"] = self.items(found["colors"], f"{path}.colors", 6, self.hex)
            if len(found["colors"]) < 2:
                raise self.wrong(f"{path}.colors", "needs 2 to 6 colors")
        for key in ("background", "text"):
            if found.get(key) is not None:
                palette[key] = self.hex(found[key], f"{path}.{key}")
        return palette

    def target(self, raw: Any, path: str, scene: dict[str, Any], *, moving: bool = True) -> str:
        spec = _viz_target_spec(scene, raw, self.cat)
        if spec is None:
            raise self.wrong(path, "names something that isn't in this preset")
        if moving and spec.get("animatable") is not True:
            raise self.wrong(path, f"{spec.get('label', raw)} can't be moved by the sound")
        return str(raw)

    def mapping(self, raw: Any, path: str, scene: dict[str, Any]) -> dict[str, Any]:
        known = ("id", "enabled", "source", "band", "target", "mode", "min", "max", "sensitivity", "threshold",
                 "invert", "curve", "attack", "release")  # fmt: skip
        found = self.object(raw, path, known)
        source = self.one_of(found.get("source"), f"{path}.source", self.cat["sources"], "something that is measured")
        target = self.target(found.get("target"), f"{path}.target", scene)
        mode = self.one_of(found.get("mode", "set"), f"{path}.mode", VIZ_MODES)
        low, high = _viz_range(_viz_target_spec(scene, target, self.cat) or {}, mode)
        start, end = (1.0, 1.0) if mode == "multiply" else (low, high)
        mapping = {
            "id": self.ident(found.get("id"), f"{path}.id"),
            "enabled": self.boolean(found.get("enabled", True), f"{path}.enabled"), "source": source, "target": target,
            "mode": mode, "min": self.number(found.get("min", start), f"{path}.min", low, high),
            "max": self.number(found.get("max", end), f"{path}.max", low, high),
            "sensitivity": self.number(found.get("sensitivity", 1), f"{path}.sensitivity", 0, VIZ_SENSITIVITY),
            "threshold": self.number(found.get("threshold", 0), f"{path}.threshold", 0, VIZ_THRESHOLD),
            "invert": self.boolean(found.get("invert", False), f"{path}.invert"),
            "curve": self.one_of(found.get("curve", "linear"), f"{path}.curve", self.cat["curves"]),
            "attack": self.number(found.get("attack", 80), f"{path}.attack", *VIZ_RATE),
            "release": self.number(found.get("release", 300), f"{path}.release", *VIZ_RATE),
        }  # fmt: skip
        if found.get("band") is not None:
            mapping["band"] = self.band(found["band"], f"{path}.band")
        elif source == "band":
            raise self.wrong(f"{path}.band", "is missing: which frequencies?")
        return mapping

    def node(self, raw: Any, path: str) -> dict[str, Any]:
        found = self.object(raw, path, ("id", "type", "x", "y", "params"))
        kind = self.kind(found, path, self.cat["nodes"], "node")
        return {"id": self.ident(found.get("id"), f"{path}.id"), "type": kind["type"],
                "x": self.number(found.get("x", 0), f"{path}.x", -VIZ_PLACE, VIZ_PLACE),
                "y": self.number(found.get("y", 0), f"{path}.y", -VIZ_PLACE, VIZ_PLACE),
                "params": self.params(found.get("params"), f"{path}.params", kind["params"])}  # fmt: skip

    def graph(self, raw: Any, path: str, scene: dict[str, Any]) -> dict[str, Any]:
        found = self.object(raw, path, ("nodes", "edges"))
        limits = self.cat["limits"]
        nodes = self.once(self.items(found.get("nodes"), f"{path}.nodes", limits["nodes"], self.node), path)
        kinds = {n["id"]: self.cat["nodes"][n["type"]] for n in nodes}
        taken: set[str] = set()
        for node in nodes:
            if target := node["params"].get("target"):
                at = f"{path}.nodes.{node['id']}.params.target"
                colors = any(p.get("type") == "color" for p in kinds[node["id"]]["inputs"].values())
                with suppress(_VizWrong):
                    self.target(target, at, scene, moving=not colors)
                    if colors and (_viz_target_spec(scene, target, self.cat) or {}).get("type") != "color":
                        raise self.wrong(at, "isn't a color")

        def port(item: Any, at: str, side: str) -> tuple[str, str]:
            name, _, ident = item.partition(".") if isinstance(item, str) else ("", "", "")
            kind = kinds.get(name)
            if kind is None:
                raise self.wrong(at, "names a node that isn't there")
            ports = kind["inputs"] if side == "input" else kind["outputs"]
            if ident not in ports:
                raise self.wrong(at, f"{kind['label']} has no such {side}")
            return f"{name}.{ident}", str(ports[ident].get("type", "number"))

        def edge(item: Any, at: str) -> dict[str, Any]:
            given = self.object(item, at, ("from", "to"))
            start, gives = port(given.get("from"), f"{at}.from", "output")
            end, takes = port(given.get("to"), f"{at}.to", "input")
            if gives != takes:
                raise self.wrong(at, f"connects a {gives} to a {takes}")
            if end in taken:
                raise self.wrong(f"{at}.to", "already gets its value from another node")
            taken.add(end)
            return {"from": start, "to": end}

        edges = self.items(found.get("edges"), f"{path}.edges", limits["edges"], edge)
        if _viz_circular(edges):
            raise self.wrong(f"{path}.edges", "go round in a circle: a node can't depend on itself")
        return {"nodes": nodes, "edges": edges}

    def transition(self, raw: Any, path: str) -> dict[str, Any]:
        found = self.object(raw, path, ("type", "duration"))
        return {"type": self.one_of(found.get("type"), f"{path}.type", self.cat["transitions"], "a transition"),
                "duration": self.number(found.get("duration", 1.5), f"{path}.duration", 0, VIZ_TRANSITION)}  # fmt: skip

    def scene(self, raw: Any, path: str) -> dict[str, Any]:
        """``fallback``: the scene for browsers without WebGL 2, so everything in it has to work without."""
        found = self.object(raw, path, ("background", "layers", "effects", "camera", "palette", "mappings", "graph",
                                        "transition", "speed"))  # fmt: skip
        cat, limits = self.cat, self.cat["limits"]
        if found.get("layers") is None:
            raise self.wrong(f"{path}.layers", "is missing")
        scene: dict[str, Any] = {
            "background": {"color": "palette:bg", **self.params(found.get("background"), f"{path}.background",
                                                                 cat["background"])},
            "layers": self.items(found["layers"], f"{path}.layers", limits["layers"], self.layer),
            "effects": self.items(found.get("effects"), f"{path}.effects", limits["effects"], self.effect),
            "palette": self.palette(found.get("palette"), f"{path}.palette"),
            "speed": self.number(found.get("speed", 1), f"{path}.speed", *VIZ_SPEED),
        }  # fmt: skip
        self.once(scene["layers"], f"{path}.layers")
        for layer in scene["layers"] if path == "fallback" else ():
            kind = cat["layers"][layer["type"]]
            if "canvas2d" not in kind["backends"]:
                self.wrong(
                    f"{path}.layers.{layer['id']}.type",
                    f"{kind['label']} needs WebGL 2, so it can't be in the replacement for browsers without",
                )
        names = {layer["id"] for layer in scene["layers"]}
        for layer in scene["layers"]:
            other = (layer.get("mask") or {}).get("layer")
            if other is not None and (other not in names or other == layer["id"]):
                self.wrong(f"{path}.layers.{layer['id']}.mask.layer", "names a layer that isn't there")
        if found.get("camera") is not None:
            scene["camera"] = self.params(found["camera"], f"{path}.camera", cat["camera"])
        mappings = self.items(found.get("mappings"), f"{path}.mappings", limits["mappings"],
                              lambda item, at: self.mapping(item, at, scene))  # fmt: skip
        scene["mappings"] = self.once(mappings, f"{path}.mappings")
        if found.get("graph") is not None:
            graph = self.graph(found["graph"], f"{path}.graph", scene)
            if graph["nodes"]:
                scene["graph"] = graph
        if found.get("transition") is not None:
            scene["transition"] = self.transition(found["transition"], f"{path}.transition")
        return scene

    def meta(self, raw: Any) -> dict[str, Any]:
        limits = self.cat["limits"]
        found = self.object(raw, "meta", ("name", "description", "author", "version", "license", "category", "tags",
                                          "homepage", "based_on"))  # fmt: skip
        meta: dict[str, Any] = {}

        def put(key: str, read: Callable[[Any, str], Any]) -> None:
            with suppress(_VizWrong):
                meta[key] = read(found.get(key), f"meta.{key}")

        def version(value: Any, at: str) -> str:
            if value is None:
                return "1.0.0"
            if not isinstance(value, str) or not VIZ_SEMVER.fullmatch(value):
                raise self.wrong(at, "has to be a version like 1.0.0")
            return value

        def tags(value: Any, at: str) -> list[str]:
            found_ = self.items(value, at, limits["tags"], lambda t, i: self.text(t, i, limits["tag"], needed=True))
            kept = list({tag.lower(): tag for tag in reversed(found_)}.values())[::-1]
            if len(kept) != len(found_):
                self.wrong(at, "has a tag twice (Sonara would keep it once)")
            return kept

        def homepage(value: Any, at: str) -> str:
            if not isinstance(value, str) or len(value) > limits["homepage"] or not _viz_web_address(value):
                raise self.wrong(at, "has to be an address that starts with https:// or http://")
            return value.strip()

        def based_on(value: Any, at: str) -> dict[str, Any]:
            given = self.object(value, at, ("name", "author"))
            return {k: self.text(given.get(k), f"{at}.{k}", limits[k]) for k in ("name", "author")}

        put("name", lambda v, at: self.text(v, at, limits["name"], needed=True))
        put("description", lambda v, at: self.text(v, at, limits["description"], lines=True))
        put("author", lambda v, at: self.text(v, at, limits["author"]))
        put("version", version)
        put("license", lambda v, at: self.text(v, at, limits["license"]))
        put("category", lambda v, at: self.one_of(v, at, self.cat["categories"], "a category"))
        put("tags", tags)
        if found.get("homepage"):
            put("homepage", homepage)
        if found.get("based_on") is not None:
            put("based_on", based_on)
        return meta

    def control(self, raw: Any, path: str, scene: dict[str, Any]) -> dict[str, Any]:
        found = self.object(raw, path, ("id", "label", "help", "type", "targets", "default"))
        limits = self.cat["limits"]
        kind = self.one_of(found.get("type", "number"), f"{path}.type", VIZ_CONTROLS)

        def target(item: Any, at: str) -> dict[str, Any]:
            given = self.object(item, at, ("path", "min", "max"))
            out: dict[str, Any] = {"path": self.target(given.get("path"), f"{at}.path", scene, moving=False)}
            spec = _viz_target_spec(scene, out["path"], self.cat) or {}
            if spec.get("type") not in VIZ_CONTROLS[kind]:
                raise self.wrong(f"{at}.path", f"a control of the type {kind} can't change {spec.get('label')}")
            if kind == "number":
                low, high = _viz_range(spec, "set")
                for key, end in (("min", low), ("max", high)):
                    out[key] = self.number(given.get(key, end), f"{at}.{key}", low, high)
            elif "min" in given or "max" in given:
                self.wrong(at, "min and max belong to controls of the type number (Sonara would leave them out)")
            return out

        control: dict[str, Any] = {
            "id": self.ident(found.get("id"), f"{path}.id"),
            "label": self.text(found.get("label"), f"{path}.label", limits["label"], needed=True), "type": kind,
            "targets": self.items(found.get("targets"), f"{path}.targets", limits["control_targets"], target),
        }  # fmt: skip
        if not found.get("targets"):
            raise self.wrong(f"{path}.targets", "is missing: what does it change?")
        if found.get("help"):
            control["help"] = self.text(found["help"], f"{path}.help", limits["note"])
        if control["targets"]:  # worked out from the scene, whatever a file says
            control["default"] = _viz_control_default(scene, control, self.cat)
            said = found.get("default")
            if "default" in found and said != control["default"] and not (
                    isinstance(said, int | float) and not isinstance(said, bool)
                    and isinstance(control["default"], int | float)
                    and abs(float(said) - float(control["default"])) <= 1e-6):  # fmt: skip
                self.wrong(f"{path}.default", f"is worked out from the scene: {control['default']!r}, or leave it out")
        return control

    def pictures(self, raw: Any) -> list[dict[str, Any]]:
        """Pictures inside a file: their size together, their kind and their base64. Sonara decodes them when it takes
        them in; how many pixels they have is checked there."""
        limits, total = self.cat["limits"], [0]

        def picture(item: Any, at: str) -> dict[str, Any]:
            found = self.object(item, at, ("id", "name", "mime", "data"))
            ident = found.get("id")
            if not isinstance(ident, str) or not VIZ_ASSET.fullmatch(ident):
                raise self.wrong(f"{at}.id", "has to be an id of letters, digits, - and _ (at most 64)")
            mime = self.one_of(found.get("mime"), f"{at}.mime", VIZ_IMAGE_TYPES, "a kind of picture Sonara takes")
            data = found.get("data")
            if not isinstance(data, str) or not data:
                raise self.wrong(f"{at}.data", "is missing")
            total[0] += len(data) * 3 // 4
            if total[0] > limits["asset_bytes"]:
                most = f"{limits['asset_bytes'] / 1_000_000:g} MB"
                raise self.wrong(f"{at}.data", f"all pictures together are at most {most}")
            try:
                decoded = base64.b64decode(data, validate=True)
            except (binascii.Error, ValueError):
                raise self.wrong(f"{at}.data", "isn't a picture in base64") from None
            if not decoded.startswith(VIZ_PICTURE_STARTS[mime]) or (mime == "image/webp" and decoded[8:12] != b"WEBP"):
                raise self.wrong(f"{at}.data", f"isn't a picture of the kind {mime}")
            return {"id": ident, "name": self.text(found.get("name"), f"{at}.name", limits["name"]), "mime": mime,
                    "data": data}  # fmt: skip

        return self.once(self.items(raw, "assets", limits["assets"], picture), "assets")

    def accessibility(self, raw: Any, document: dict[str, Any]) -> dict[str, Any]:
        found = self.object({} if raw is None else raw, "accessibility", ("flashing", "motion", "note"))
        least = dict(zip(("flashing", "motion"), viz_floor(document, self.cat), strict=True))
        says: dict[str, Any] = {}
        for key, order in (("flashing", VIZ_FLASHING), ("motion", VIZ_MOTION)):
            claimed = order[0]
            if found.get(key) is not None:
                with suppress(_VizWrong):
                    claimed = self.one_of(found[key], f"accessibility.{key}", order)
            says[key] = max(claimed, least[key], key=order.index)
            if found.get(key) is not None and says[key] != claimed:
                what = "It flashes" if key == "flashing" else "It moves"
                self.wrong(f"accessibility.{key}", f"{what} more than it says: at least {says[key]!r} (Sonara "
                                                   "works it out from the layers, effects and what the sound "
                                                   "moves)")  # fmt: skip
        if found.get("note"):
            with suppress(_VizWrong):
                says["note"] = self.text(found["note"], "accessibility.note", self.cat["limits"]["note"])
        return says

    def document(self, raw: Any) -> dict[str, Any]:
        if not isinstance(raw, dict):
            raise self.wrong("", "a preset file (a JSON object)")
        if raw.get("format") != PRESET_FORMAT:
            raise self.wrong("format", f"this isn't a Visualizer preset (its format has to be {PRESET_FORMAT!r})")
        version = raw.get("version")
        if not isinstance(version, int) or isinstance(version, bool) or version < 1:
            raise self.wrong("version", "is missing")
        if version > 1:
            raise self.wrong("version", "was made with a newer version of Sonara than this check knows")
        found = self.object(raw, "", ("format", "version", "meta", "accessibility", "scene", "controls", "fallback",
                                      "assets"))  # fmt: skip
        pictures = self.pictures(found["assets"]) if found.get("assets") else []
        self.known_assets = {p["id"] for p in pictures}
        document: dict[str, Any] = {"format": PRESET_FORMAT, "version": 1, "meta": {}, "accessibility": {}}
        with suppress(_VizWrong):
            document["meta"] = self.meta(found.get("meta"))
        scene = document["scene"] = self.scene(found.get("scene"), "scene")
        controls = self.items(found.get("controls"), "controls", self.cat["limits"]["controls"],
                              lambda item, at: self.control(item, at, scene))  # fmt: skip
        document["controls"] = self.once(controls, "controls")
        if found.get("fallback") is not None:
            fallback = self.scene(found["fallback"], "fallback")
            if fallback["layers"]:
                document["fallback"] = fallback
            else:
                self.wrong("fallback.layers", "has none (Sonara would leave the fallback out)")
        if pictures:
            document["assets"] = pictures
        used = {v.removeprefix("asset:") for v in _viz_values(document, "image") if v.startswith("asset:")}
        for picture in pictures:
            if picture["id"] not in used:
                self.wrong(f"assets.{picture['id']}", "isn't used by any layer")
        document["accessibility"] = self.accessibility(found.get("accessibility"), document)
        return document


def _viz_storable(value: Any, where: str) -> list[str]:
    """What PostgreSQL can't keep (a NUL, half of a surrogate pair), and lists and objects more than 40 deep."""
    waiting: list[tuple[Any, int]] = [(value, 0)]
    while waiting:
        node, depth = waiting.pop()
        if isinstance(node, str):
            if re.search("[\x00\ud800-\udfff]", node):
                return [f"{where}: has a character that can't be stored"]
        elif isinstance(node, dict | list):
            if depth >= 40:
                return [f"{where}: is nested more than 40 levels deep"]
            inner = [*node.keys(), *node.values()] if isinstance(node, dict) else node
            waiting += [(child, depth + 1) for child in inner]
    return []


def _viz_params(document: dict[str, Any]) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    """(specs, values) of every set of parameters in a checked document."""
    cat, found = visualizer_catalog(), []
    for name in ("scene", "fallback"):
        scene = document.get(name)
        if not scene:
            continue
        found.append((cat["background"], scene.get("background") or {}))
        found += [(cat["effects"][e["type"]]["params"], e["params"]) for e in scene.get("effects") or ()]
        for layer in scene.get("layers") or ():
            found.append((cat["layers"][layer["type"]]["params"], layer["params"]))
            found += [(cat["effects"][e["type"]]["params"], e["params"]) for e in layer.get("effects") or ()]
    return found


def _viz_values(document: dict[str, Any], kind: str) -> list[Any]:
    """The values of the parameters of one type (``code``, ``image``) in a checked document."""
    return [v for specs, values in _viz_params(document) for k, v in values.items() if v and specs[k]["type"] == kind]


def _viz_swing(scene: dict[str, Any], cat: dict[str, Any], target: str, mode: str, start: float, end: float) -> float:
    """How much one quick connection can change the brightness of the whole picture, 0 to 1 (documents._swing)."""
    spec = _viz_target_spec(scene, target, cat)
    flash = float((spec or {}).get("flash") or 0)
    if spec is None or not flash:
        return 0.0
    parts = target.split(".")
    layer = next((i for i in scene["layers"] if parts[0] == "layers" and i["id"] == parts[1]), None)
    if layer is not None and not layer["visible"] and parts[2:] != ["visible"]:
        return 0.0
    share = 1.0
    if spec["type"] in ("number", "integer"):
        span = float(spec["max"]) - float(spec["min"])
        moved = abs(end - start) * (abs(float(_viz_value_at(scene, target, spec))) if mode == "multiply" else 1.0)
        share = min(1.0, moved / span) if span > 0 else 0.0
    if layer is None:
        return share * flash
    common = len(parts) == 3 or parts[2] == "transform"  # the same for every layer: a small one changes less
    weight = cat["layers"][layer["type"]]["coverage"] if common else 1.0
    return share * flash * weight * (1.0 if parts[2] == "opacity" else float(layer["opacity"]))


def _viz_node_value(node: dict[str, Any], key: str, cat: dict[str, Any]) -> float:
    default = cat["nodes"][node["type"]]["params"].get(key, {}).get("default", 0)
    return float(node["params"].get(key, default))


def _viz_moved(scene: dict[str, Any], cat: dict[str, Any]) -> list[tuple[bool, str, str, float, float]]:
    """(quick, target, mode, min, max) of every connection from the sound to something (documents._moved)."""
    found = []
    for item in scene.get("mappings") or ():
        if item["enabled"]:
            quick = cat["sources"].get(item["source"], {}).get("kind") == "event" or item["attack"] < VIZ_FAST_ATTACK_MS
            found.append((quick, item["target"], item["mode"], float(item["min"]), float(item["max"])))
    graph = scene.get("graph") or {}
    nodes = {n["id"]: n for n in graph.get("nodes") or ()}
    for edge in graph.get("edges") or ():
        node, before = nodes[edge["to"].partition(".")[0]], nodes[edge["from"].partition(".")[0]]
        target = node["params"].get("target")
        if not target:
            continue
        smooth = before["type"] == "smooth" and _viz_node_value(before, "attack", cat) >= VIZ_FAST_ATTACK_MS
        if any(port.get("type") == "color" for port in cat["nodes"][node["type"]]["inputs"].values()):
            found.append((not smooth, target, "set", 0.0, 1.0))
        else:
            low, high = (_viz_node_value(node, key, cat) for key in ("min", "max"))
            found.append((not smooth, target, str(node["params"].get("mode", "set")), low, high))
    return found


def _viz_scene_floor(scene: dict[str, Any], cat: dict[str, Any]) -> tuple[int, int]:
    shown = [item for item in scene["layers"] if item["visible"]]
    effects = [*(scene.get("effects") or ()), *(e for item in shown for e in item.get("effects") or ())]
    kinds = [*(cat["layers"][item["type"]] for item in shown),
             *(cat["effects"][e["type"]] for e in effects if e["enabled"])]  # fmt: skip
    flashing = max((VIZ_FLASHING.index(k["flashing"]) for k in kinds), default=0)
    motion = max((VIZ_MOTION.index(k["motion"]) for k in kinds), default=0)
    total, shaken = 0.0, False
    for quick, target, mode, start, end in _viz_moved(scene, cat):
        shaken = shaken or target == "camera.shake"
        total += _viz_swing(scene, cat, target, mode, start, end) if quick else 0.0
    total = math.floor(total * 1e4 + 0.5) / 1e4  # rounded, so that both languages agree at the edge
    if total >= VIZ_MILD_AT:
        flashing = max(flashing, VIZ_FLASHING.index("strong" if total >= VIZ_STRONG_AT else "mild"))
    if scene.get("speed", 1) > VIZ_FAST_SPEED or shaken:
        motion = min(motion + 1, len(VIZ_MOTION) - 1)
    return flashing, motion


def viz_floor(document: dict[str, Any], cat: dict[str, Any] | None = None) -> tuple[str, str]:
    """(flashing, motion): the least a checked preset has to say about itself (documents.floor). The scene drawn without
    WebGL counts too."""
    cat = cat or visualizer_catalog()
    found = [_viz_scene_floor(document[name], cat) for name in ("scene", "fallback") if document.get(name)]
    return (VIZ_FLASHING[max((f for f, _ in found), default=0)], VIZ_MOTION[max((m for _, m in found), default=0)])


def viz_requirements(document: dict[str, Any]) -> dict[str, Any]:
    """What a browser needs for a checked preset (documents.requirements): the backends that draw every visible layer,
    the cost (100 is what the balanced profile allows at 1080p), shader code, pictures, what of the sound moves it."""
    cat = visualizer_catalog()
    scene = document["scene"]
    kinds = [cat["layers"][item["type"]] for item in scene["layers"] if item.get("visible", True)]
    drawn = [*kinds, *(cat["effects"][e["type"]] for e in scene.get("effects") or () if e.get("enabled", True))]
    backends = [b for b in ("webgl2", "canvas2d", "lite") if all(b in k["backends"] for k in drawn)]
    if document.get("fallback") and "canvas2d" not in backends:
        backends.append("canvas2d")
    sources = {m["source"] for m in scene.get("mappings") or () if m.get("enabled", True)}
    nodes = (scene.get("graph") or {}).get("nodes") or ()
    sources |= {str(n["params"].get("source") or n["type"]) for n in nodes} & cat["sources"].keys()
    return {"backends": backends, "cost": round(sum(k["cost"] for k in drawn), 1),
            "code": bool(_viz_values(document, "code")),
            "images": len({v for v in _viz_values(document, "image") if v.startswith("asset:")}),
            "sources": sorted(sources), "groups": sorted({k["group"] for k in kinds if k["group"]})}  # fmt: skip


def read_visualizer_preset(where: str, content: Any) -> tuple[list[str], dict[str, Any] | None]:
    """A preset file (pictures inside) with Sonara's rules: (problems, the document as Sonara keeps it, or None)."""
    try:
        cat = visualizer_catalog()
    except ValueError as exc:
        return [f"{where}: {exc}"], None
    problems = _viz_storable(content, where)
    if problems:
        return problems, None
    walk = _VizWalk(cat, where)
    try:
        document = walk.document(content)
        bare = {k: v for k, v in document.items() if k != "assets"}
        size = len(json.dumps(bare, ensure_ascii=False, separators=(",", ":")).encode())
        if size > cat["limits"]["document_bytes"]:
            most = cat["limits"]["document_bytes"] // 1024
            raise walk.wrong("", f"is too large ({size // 1024} KB, at most {most} KB without pictures)")
    except _VizWrong:
        return walk.problems, None
    return walk.problems, None if walk.problems else document


def check_visualizer_preset(where: str, content: Any) -> list[str]:
    """A Visualizer preset file (the content of a ``visualizer_preset`` template)."""
    return read_visualizer_preset(where, content)[0]


def _viz_flat(where: str, value: Any, rule: Any) -> list[str]:
    """One plain value of a collection or an overlay: choices (a tuple), a range (low, high, whole), bool, hex."""
    if isinstance(rule, tuple) and len(rule) == 3 and not isinstance(rule[0], str):
        low, high, whole = rule
        if isinstance(value, bool) or not isinstance(value, int | float) or (whole and not isinstance(value, int)) or (
                isinstance(value, float) and not math.isfinite(value)) or not low <= value <= high:  # fmt: skip
            return [f"{where}: {'a whole number' if whole else 'a number'} from {low:g} to {high:g}"]
    elif isinstance(rule, tuple):
        if isinstance(value, bool) or value not in rule:
            return [f"{where}: one of {', '.join(map(str, rule))}"]
    elif rule is bool:
        if not isinstance(value, bool):
            return [f"{where}: true or false"]
    elif rule in ("hex", "hex_or_none") and not (value is None and rule == "hex_or_none") and not (
            isinstance(value, str) and VIZ_HEX.fullmatch(value)):  # fmt: skip
        return [f"{where}: a color like #1f7a6d{' or null' if rule == 'hex_or_none' else ''}"]
    return []


def _viz_builtin(where: str, value: Any, cat: dict[str, Any]) -> list[str]:
    """A preset that comes with Sonara, by its reference (``builtin:aurora``)."""
    found = VIZ_BUILTIN.fullmatch(value) if isinstance(value, str) else None
    if found is None:
        return [f"{where}: a preset that comes with Sonara, like builtin:aurora (others aren't on other servers)"]
    if found.group(1) not in cat["builtin"]:
        return [f"{where}: Sonara has no built-in preset {found.group(1)!r} (Sonara would leave it out)"]
    return []


def read_visualizer_collection(where: str, content: Any) -> tuple[list[str], dict[str, Any] | None]:
    """A collection file (collection_files.read_file), read strictly: (problems, facts as Sonara works them out: how
    much the presets flash and move, what a browser needs for all of them, how many take turns)."""
    try:
        cat = visualizer_catalog()
    except ValueError as exc:
        return [f"{where}: {exc}"], None
    if not isinstance(content, dict):
        return [f"{where}: a collection file (a JSON object)"], None
    if content.get("format") != COLLECTION_FORMAT:
        return [f'{where}.format: "{COLLECTION_FORMAT}"'], None
    if isinstance(content.get("version"), bool) or content.get("version") != 1:
        return [f"{where}.version: 1 (the format's version)"], None
    problems = _viz_storable(content, where) + [f"{where}.{str(k)[:40]}: unknown field (Sonara would leave it out)"
                                                for k in content if k not in COLLECTION_KEYS]  # fmt: skip
    walk = _VizWalk(cat, where)
    for key, most, needed, lines in (("name", 100, True, False), ("description", 1000, False, True)):
        with suppress(_VizWrong):
            walk.text(content.get(key, ""), key, most, needed=needed, lines=lines)
            if key in content and content[key] is None:
                walk.wrong(key, "has to be text")
    problems += walk.problems
    problems += _viz_flat(f"{where}.order", content.get("order", "sequential"), COLLECTION_ORDERS)
    switch = content.get("switch", {})
    if not isinstance(switch, dict):
        problems.append(f"{where}.switch: an object ({{on, seconds, beats}})")
    else:
        problems += [f"{where}.switch.{str(k)[:40]}: unknown field" for k in switch
                     if k not in ("on", "seconds", "beats")]  # fmt: skip
        problems += _viz_flat(f"{where}.switch.on", switch.get("on", "track"), COLLECTION_SWITCHES)
        problems += _viz_flat(f"{where}.switch.seconds", switch.get("seconds", 120), (10, 3600, True))
        problems += _viz_flat(f"{where}.switch.beats", switch.get("beats", 64), (4, 1024, True))
    transition = content.get("transition")
    if transition is not None:
        if not isinstance(transition, dict) or set(transition) - {"type", "duration"}:
            problems.append(f"{where}.transition: an object ({{type, duration}})")
        else:
            problems += _viz_flat(f"{where}.transition.type", transition.get("type"), tuple(sorted(cat["transitions"])))
            problems += _viz_flat(f"{where}.transition.duration", transition.get("duration", 1.5),
                                  (0, VIZ_TRANSITION, False))  # fmt: skip
    devices = content.get("device_types", [])
    if not isinstance(devices, list) or len(devices) > 20 or any(d not in VIZ_DEVICE_TYPES for d in devices) or len(
            set(devices)) != len(devices):  # fmt: skip
        problems.append(f"{where}.device_types: each once, of {', '.join(VIZ_DEVICE_TYPES)}")
    presets = content.get("presets", {})
    if not isinstance(presets, dict) or len(presets) > COLLECTION_MAX_PRESETS or not all(
            isinstance(k, str) and COLLECTION_KEY.fullmatch(k) for k in presets):  # fmt: skip
        problems.append(f"{where}.presets: at most {COLLECTION_MAX_PRESETS} presets, by keys of small letters, digits, "
                        "- and _")  # fmt: skip
        presets = {}
    items = content.get("items")
    if not isinstance(items, list) or not items or len(items) > COLLECTION_MAX_ITEMS:
        return [*problems, f"{where}.items: 1 to {COLLECTION_MAX_ITEMS} presets that take turns"], None
    seen: set[str] = set()
    for n, item in enumerate(items):
        at = f"{where}.items.{n}"
        if not isinstance(item, dict) or set(item) - {"preset", "weight"} or not isinstance(item.get("preset"), str):
            problems.append(f"{at}: an object ({{preset, weight}})")
            continue
        name = item["preset"]
        problems += _viz_flat(f"{at}.weight", item.get("weight", 1), (1, 10, True))
        if name in seen:
            problems.append(f"{at}: is there twice: give it a weight instead")
        seen.add(name)
        if name not in presets:
            problems += _viz_builtin(f"{at}.preset", name, cat) if name.startswith("builtin:") else [
                f"{at}.preset: names {name[:60]!r}, which isn't among its presets"]  # fmt: skip
    looks: list[tuple[str, str, list[str]]] = []
    for key, document in presets.items():
        if key not in seen:
            problems.append(f"{where}.presets.{key}: isn't one of the items (nobody would ever see it)")
            continue
        found, checked = read_visualizer_preset(f"{where}.presets.{key}", document)
        problems += found
        if checked is not None:
            says = checked["accessibility"]
            looks.append((says["flashing"], says["motion"], viz_requirements(checked)["backends"]))
    for name in seen - set(presets):
        entry = cat["builtin"].get(name.removeprefix("builtin:"))
        if entry is not None:
            looks.append((str(entry.get("flashing", "none")), str(entry.get("motion", "still")),
                          list(entry.get("backends") or ())))  # fmt: skip
    if problems or not looks:
        return problems, None
    return problems, {"flashing": max((f for f, _, _ in looks), key=VIZ_FLASHING.index),
                      "motion": max((m for _, m, _ in looks), key=VIZ_MOTION.index),
                      "backends": [b for b in ("webgl2", "canvas2d", "lite") if all(b in bs for _, _, bs in looks)],
                      "presets": len(seen)}  # fmt: skip


def check_visualizer_collection(where: str, content: Any) -> list[str]:
    """A Visualizer collection file (the content of a ``visualizer_collection`` template)."""
    return read_visualizer_collection(where, content)[0]


def check_visualizer_timeline(where: str, content: Any) -> list[str]:
    """A timeline of one recording (timeline_documents.check and timelines._published), read strictly: markers and keys
    at times of the song, the recording it is for told by title and artist, ISRC or MusicBrainz id, only built-in
    presets, and never any words or sound of the song."""
    try:
        cat = visualizer_catalog()
    except ValueError as exc:
        return [f"{where}: {exc}"]
    if not isinstance(content, dict):
        return [f"{where}: a timeline file (a JSON object)"]
    if content.get("format") != TIMELINE_FORMAT:
        return [f'{where}.format: "{TIMELINE_FORMAT}"']
    if isinstance(content.get("version"), bool) or content.get("version") != 1:
        return [f"{where}.version: 1 (the format's version)"]
    problems = _viz_storable(content, where)
    if problems:
        return problems
    walk, limits = _VizWalk(cat, where), cat["limits"]
    found = walk.object(content, "", ("format", "version", "meta", "recording", "markers", "tracks", "presets"))
    with suppress(_VizWrong):
        meta = walk.object({} if found.get("meta") is None else found["meta"], "meta", ("name", "description", "author",
                                                                                        "license"))  # fmt: skip
        for key, lines in (("name", False), ("description", True), ("author", False), ("license", False)):
            with suppress(_VizWrong):
                walk.text(meta.get(key), f"meta.{key}", limits[key], needed=key == "name", lines=lines)
    recording = found.get("recording")
    if not isinstance(recording, dict):
        walk.wrong("recording", "has to say which recording it's for: title and artist, ISRC or MusicBrainz id")
    else:
        walk.object(recording, "recording", TIMELINE_RECORDING)
        for key in ("title", "artist"):
            with suppress(_VizWrong):
                walk.text(recording.get(key), f"recording.{key}", 300)
        for key, form, said in (("isrc", VIZ_ISRC, "an ISRC like GBAYE6900001"),
                                ("mbid", _ANY_UUID, "a MusicBrainz recording id"),
                                ("sha256", VIZ_SHA256, "the SHA-256 of the file, 64 hexadecimal digits")):  # fmt: skip
            value = recording.get(key)
            if value is None:
                continue
            plain = value.replace("-", "").upper() if key == "isrc" and isinstance(value, str) else value
            if not isinstance(plain, str) or not form.fullmatch(plain.lower() if key == "sha256" else plain):
                walk.wrong(f"recording.{key}", said)
        if recording.get("duration") is not None:
            with suppress(_VizWrong):
                walk.number(recording["duration"], "recording.duration", 0.001, TIMELINE_DAY)
        named = (recording.get("title") and recording.get("artist")) or recording.get("isrc") or recording.get("mbid")
        if not named:
            walk.wrong("recording", "has to say which recording it's for: title and artist, ISRC or MusicBrainz id")

    def marker(raw: Any, path: str) -> dict[str, Any]:
        given = walk.object(raw, path, ("id", "time", "end", "kind", "label", "basis"))
        out = {"id": walk.ident(given.get("id"), f"{path}.id"),
               "time": walk.number(given.get("time"), f"{path}.time", 0, TIMELINE_DAY),
               "kind": walk.one_of(given.get("kind", "custom"), f"{path}.kind", TIMELINE_MARKERS),
               "label": walk.text(given.get("label"), f"{path}.label", limits["label"]),
               "basis": walk.one_of(given.get("basis", "person"), f"{path}.basis", TIMELINE_BASES)}  # fmt: skip
        if given.get("end") is not None and walk.number(given["end"], f"{path}.end", 0, TIMELINE_DAY) < out["time"]:
            raise walk.wrong(f"{path}.end", "is before its beginning")
        return out

    left = [limits["timeline_keys"]]

    def track(raw: Any, path: str) -> dict[str, Any]:
        given = walk.object(raw, path, ("id", "target", "enabled", "keys"))
        target = given.get("target")
        if not isinstance(target, str) or (target not in TIMELINE_CHOICES and not TIMELINE_TARGET.fullmatch(target)):
            raise walk.wrong(f"{path}.target", "nothing can be moved with it: preset, palette, transition, or a path "
                                               "like layers.<id>.opacity")  # fmt: skip
        choice = target in TIMELINE_CHOICES

        def choose(value: Any, at: str) -> str:
            if not isinstance(value, str):
                raise walk.wrong(at, "has to be text")
            if target == "preset":
                problems_ = _viz_builtin(at, value, cat)
                if problems_:
                    walk.problems += problems_
                    raise _VizWrong()
                return value
            if target == "transition":
                return walk.one_of(value, at, cat["transitions"], "a transition")
            if value in cat["palette_sources"]:
                return value
            colors = value.lower().split(",")
            if not 2 <= len(colors) <= 6 or not all(VIZ_HEX.fullmatch(c) for c in colors):
                raise walk.wrong(at, "has to be where the colors come from (artwork, theme …), or 2 to 6 colors like "
                                     "#1f7a6d,#59c9a5")  # fmt: skip
            return value.lower()

        def key(item: Any, at: str) -> dict[str, Any]:
            one = walk.object(item, at, ("time", "value", "ease"))
            return {"time": walk.number(one.get("time"), f"{at}.time", 0, TIMELINE_DAY),
                    "value": choose(one.get("value"), f"{at}.value") if choice
                    else walk.number(one.get("value"), f"{at}.value", -TIMELINE_MOST, TIMELINE_MOST),
                    "ease": walk.one_of(one.get("ease", "hold" if choice else "linear"), f"{at}.ease",
                                        TIMELINE_EASES)}  # fmt: skip

        keys = walk.items(given.get("keys"), f"{path}.keys", left[0], key)
        left[0] -= len(keys)
        if len({k["time"] for k in keys}) != len(keys):
            walk.wrong(f"{path}.keys", "two keys at the same time (Sonara would keep the later one)")
        return {"id": walk.ident(given.get("id"), f"{path}.id"), "target": target,
                "enabled": walk.boolean(given.get("enabled", True), f"{path}.enabled"),
                "keys": sorted(keys, key=lambda k: k["time"])}  # fmt: skip

    document: dict[str, Any] = {}
    for name, most, read in (("markers", limits["markers"], marker), ("tracks", limits["timeline_tracks"], track)):
        with suppress(_VizWrong):
            document[name] = walk.once(walk.items(found.get(name), name, most, read), name)
    said = found.get("presets")
    if said is not None and (not isinstance(said, dict) or len(said) > 50 or not all(
            isinstance(v, str) and len(v) <= 100 for v in said.values())):  # fmt: skip
        walk.wrong("presets", "the names of its presets, by their reference")
    if not walk.problems and len(json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode()) > limits[
            "document_bytes"]:  # fmt: skip
        walk.wrong("", f"is too large (at most {limits['document_bytes'] // 1024} KB)")
    return walk.problems


def check_visualizer_overlay(where: str, content: Any) -> list[str]:
    """The layout of an overlay for streaming software (overlays.check_template and Options), read strictly: a preset
    that comes with Sonara or none, and never a device. Whether the controls it sets are its preset's Sonara checks when
    the overlay is made."""
    try:
        cat = visualizer_catalog()
    except ValueError as exc:
        return [f"{where}: {exc}"]
    if not isinstance(content, dict) or not isinstance(content.get("options"), dict):
        return [f"{where}: an overlay ({{options: {{…}}}})"]
    problems = [f"{where}.{str(k)[:60]}: isn't part of an overlay" for k in content if k != "options"]
    options, here = content["options"], f"{where}.options"
    problems += [f"{here}.{str(k)[:40]}: unknown field" for k in options if k not in OVERLAY_OPTIONS]
    for key, (rule, default) in OVERLAY_OPTIONS.items():
        value, at = options.get(key, default), f"{here}.{key}"
        if rule == "preset":
            if value is not None:
                problems += _viz_builtin(at, value, cat)
        elif rule == "player":
            if value is not None:
                problems.append(f"{at}: a template can't name a device")
        elif rule == "controls":
            if not isinstance(value, dict) or len(value) > OVERLAY_MAX_CONTROLS or any(
                    not isinstance(k, str) or not VIZ_ID.fullmatch(k) or not isinstance(v, bool | int | float | str)
                    or (isinstance(v, float) and not math.isfinite(v)) for k, v in value.items()):  # fmt: skip
                problems.append(f"{at}: at most {OVERLAY_MAX_CONTROLS} values of its preset's controls, by their ids")
            elif value and options.get("preset") is None:
                problems.append(f"{at}: choose a preset first")
        elif rule == "colors":
            if not isinstance(value, list) or len(value) > OVERLAY_MAX_COLORS or not all(
                    isinstance(c, str) and VIZ_HEX.fullmatch(c) for c in value):  # fmt: skip
                problems.append(f"{at}: at most {OVERLAY_MAX_COLORS} colors like #1f7a6d")
        elif rule == "show":
            if not isinstance(value, dict) or set(value) - set(OVERLAY_SHOW) or not all(
                    isinstance(v, bool) for v in value.values()):  # fmt: skip
                problems.append(f"{at}: true or false for each of {', '.join(OVERLAY_SHOW)}")
        elif rule == "elements":
            if key not in options:  # Sonara's three: the picture, the cover and what plays
                continue
            if not isinstance(value, list) or len(value) > OVERLAY_MAX_ELEMENTS:
                problems.append(f"{at}: at most {OVERLAY_MAX_ELEMENTS} elements")
                continue
            ids: list[Any] = []
            for n, element in enumerate(value):
                problems += _viz_element(f"{at}.{n}", element)
                ids.append(element.get("id") if isinstance(element, dict) else None)
            if len(set(map(str, ids))) != len(ids):
                problems.append(f"{at}: every element needs an id of its own")
        else:
            problems += _viz_flat(at, value, rule)
    return problems


def _viz_element(where: str, element: Any) -> list[str]:
    if not isinstance(element, dict):
        return [f"{where}: an object (id, kind, x, y, width, height, opacity, visible, style)"]
    problems = [f"{where}.{str(k)[:40]}: unknown field" for k in element if k not in OVERLAY_ELEMENT]
    for key, (rule, default) in OVERLAY_ELEMENT.items():
        value, at = element.get(key, default), f"{where}.{key}"
        if rule == "element_id":
            if not isinstance(value, str) or not OVERLAY_ELEMENT_ID.fullmatch(value):
                problems.append(f"{at}: 1 to 40 small letters, digits, - and _")
        elif rule == "style":
            if not isinstance(value, dict):
                problems.append(f"{at}: an object")
                continue
            problems += [f"{at}.{str(k)[:40]}: unknown field" for k in value if k not in OVERLAY_STYLE]
            for name, (kind, start) in OVERLAY_STYLE.items():
                problems += _viz_flat(f"{at}.{name}", value.get(name, start), kind)
        elif value is None:
            problems.append(f"{at}: is missing")
        else:
            problems += _viz_flat(at, value, rule)
    return problems


def check_visualizer(where: str, content: Any, kind: str) -> list[str]:
    """A file of the Visualizer (``kind``: preset, collection, timeline or overlay) with Sonara's rules."""
    checks = {"preset": check_visualizer_preset, "collection": check_visualizer_collection,
              "timeline": check_visualizer_timeline, "overlay": check_visualizer_overlay}  # fmt: skip
    return checks[kind](where, content)


def check_visualizer_file(where: str, content: Any) -> list[str]:
    """A file of the Visualizer on its own: which one it is stands in its format (an overlay's has none)."""
    formats = {PRESET_FORMAT: "preset", COLLECTION_FORMAT: "collection", TIMELINE_FORMAT: "timeline"}
    found = content.get("format") if isinstance(content, dict) else None
    if isinstance(found, str) and found in formats:
        return check_visualizer(where, content, formats[found])
    if isinstance(content, dict) and "options" in content and "format" not in content:
        return check_visualizer_overlay(where, content)
    return [f"{where}.format: one of {', '.join(formats)} (or an overlay's {{options}})"]


def visualizer_facts(kind: str, content: Any) -> dict[str, Any] | None:
    """What the registry says of a preset or a collection before anybody downloads it (Sonara's TemplateVisualizer):
    category, flashing, motion, backends and for a collection how many presets take turns. Worked out from the file, as
    Sonara works them out again before installing. None for the other kinds, or a file with problems."""
    if kind == "visualizer_preset":
        problems, document = read_visualizer_preset("content", content)
        if problems or document is None:
            return None
        says = document["accessibility"]
        return {"category": document["meta"]["category"], "flashing": says["flashing"], "motion": says["motion"],
                "backends": viz_requirements(document)["backends"]}  # fmt: skip
    if kind == "visualizer_collection":
        problems, facts = read_visualizer_collection("content", content)
        return None if problems else facts
    return None


def check_visualizer_template(where: str, data: Any, template_id: str | None = None,
                              kind: str | None = None) -> list[str]:  # fmt: skip
    """An official preset, collection, timeline or overlay: the whole template for Sonara 1.16.0 or later, at most 400
    KB with its pictures, whose content has its name and description. It is for every server, so it names no address and
    no id, its presets are originals (none converted from MilkDrop or based on another) under the official license and
    say how much they flash and move, and nothing in it is only a placeholder."""
    if not isinstance(data, dict):
        return [f"{where}: a template (a JSON object)"]
    found = data.get("kind")
    if not isinstance(found, str) or found not in VISUALIZER_KINDS or found != (kind or found):
        return [f"{where}.kind: {kind or ', '.join(VISUALIZER_KINDS)}"]
    problems = _official_template(where, data, found, template_id, VISUALIZER_MIN_SONARA,
                                  "Sonara Visualizer came with 1.16.0")  # fmt: skip
    try:
        size = len(json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    except (TypeError, ValueError, RecursionError):
        return [*problems, f"{where}: values that aren't JSON"]
    if size > VISUALIZER_TEMPLATE_BYTES:
        most = VISUALIZER_TEMPLATE_BYTES // 1024
        problems.append(f"{where}: at most {most} KB with its pictures ({size // 1024} KB)")
    content, here = data.get("content"), f"{where}.content"
    problems += check_visualizer(here, content, VISUALIZER_KINDS[found])
    if not isinstance(content, dict):
        return problems
    inside = content.get("presets") if found == "visualizer_collection" else None
    presets = {"": content} if found == "visualizer_preset" else inside if isinstance(inside, dict) else {}
    if found in ("visualizer_preset", "visualizer_timeline"):
        meta = content.get("meta") if isinstance(content.get("meta"), dict) else {}
        for key in ("name", "description"):
            if meta.get(key, "") != data.get(key):
                problems.append(f"{here}.meta.{key}: the same as the template's {key}")
    for key, preset in presets.items():
        at = f"{here}.presets.{key}" if key else here
        meta = preset.get("meta") if isinstance(preset, dict) and isinstance(preset.get("meta"), dict) else {}
        said = preset.get("accessibility") if isinstance(preset, dict) else None
        says = said if isinstance(said, dict) else {}
        if meta.get("license") != OFFICIAL_LICENSE:
            problems.append(f"{at}.meta.license: {OFFICIAL_LICENSE}, like the other official templates")
        if "based_on" in meta or any(isinstance(layer, dict) and layer.get("type") == "milkdrop"
                                     for name in ("scene", "fallback") for layer in
                                     ((preset.get(name) or {}).get("layers") or ())):  # fmt: skip
            problems.append(f"{at}: official presets are originals, not converted from MilkDrop or based on another")
        if not {"flashing", "motion"} <= set(says):
            problems.append(f"{at}.accessibility: say how much it flashes and moves (flashing, motion)")
    other = set(_viz_not_words(content))
    texts = [t for t in _strings(content) if t not in other]
    if any(_URL.search(t) or _WWW.search(t) or _USERINFO.search(t) for t in texts):
        problems.append(f"{here}: holds an address")
    if any(_ANY_UUID.search(t) for t in texts):
        problems.append(f"{here}: holds an id of someone's server (a UUID)")
    return problems


def _viz_not_words(content: dict[str, Any]) -> list[str]:
    """What in a file (a preset, or the presets of a collection) is no words: shader code, whose comments may hold
    anything and which never runs, and the base64 of pictures."""
    try:
        cat = visualizer_catalog()
    except ValueError:
        return []
    found: list[str] = []
    inside = content.get("presets") if isinstance(content, dict) else None
    for preset in [content, *(inside.values() if isinstance(inside, dict) else ())]:
        pictures = preset.get("assets") if isinstance(preset, dict) else None
        found += [p["data"] for p in pictures or () if isinstance(p, dict) and isinstance(p.get("data"), str)] if (
            isinstance(pictures, list)) else []  # fmt: skip
        for name in ("scene", "fallback"):
            scene = preset.get(name) if isinstance(preset, dict) else None
            for layer in (scene.get("layers") or ()) if isinstance(scene, dict) else ():
                kind = cat["layers"].get(layer.get("type")) if isinstance(layer, dict) else None
                params = layer.get("params") if isinstance(layer, dict) else None
                if kind is not None and isinstance(params, dict):
                    found += [v for k, v in params.items() if isinstance(v, str) and kind["params"].get(k, {}).get(
                        "type") == "code"]  # fmt: skip
    return found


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
    elif data.get("kind") in VISUALIZER_KINDS:  # its version is the file format's too
        problems += check_visualizer(f"{where}.content", data["content"], VISUALIZER_KINDS[data["kind"]])
        size = len(json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        if size > VISUALIZER_TEMPLATE_BYTES:
            most = VISUALIZER_TEMPLATE_BYTES // 1024
            problems.append(f"{where}: a Visualizer template is at most {most} KB, pictures inside ({size // 1024} KB)")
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
    problems += _visualizer_facts(where, entry) if "visualizer" in entry else []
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


def _visualizer_facts(where: str, entry: dict[str, Any]) -> list[str]:
    """What an entry of a preset or collection says of it for a list (Sonara's TemplateVisualizer): category, flashing,
    motion, backends and how many presets take turns. Sonara works them out again from the file before installing."""
    facts, here = entry["visualizer"], f"{where}.visualizer"
    if entry.get("type") != "template" or entry.get("kind") not in ("visualizer_preset", "visualizer_collection"):
        return [f"{here}: only entries of presets and collections of the Visualizer have it"]
    if not isinstance(facts, dict):
        return [f"{here}: an object ({{category, flashing, motion, backends, presets}})"]
    problems = [f"{here}.{str(k)[:40]}: unknown field" for k in facts
                if k not in ("category", "flashing", "motion", "backends", "presets")]  # fmt: skip
    category = facts.get("category")
    if category is not None and (not isinstance(category, str) or not 0 < len(category) <= 40):
        problems.append(f"{here}.category: at most 40 characters")
    for key, order in (("flashing", VIZ_FLASHING), ("motion", VIZ_MOTION)):
        if facts.get(key) is not None and facts[key] not in order:
            problems.append(f"{here}.{key}: one of {', '.join(order)}")
    backends = facts.get("backends", [])
    if not isinstance(backends, list) or len(backends) > 10 or not all(isinstance(b, str) for b in backends):
        problems.append(f"{here}.backends: at most 10, like webgl2, canvas2d and lite")
    presets = facts.get("presets")
    if presets is not None and (isinstance(presets, bool) or not isinstance(presets, int) or not 0 <= presets <= 1000):
        problems.append(f"{here}.presets: how many presets take turns, 0 to 1000")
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
        # what Sonara reads of a manifest: a template's since 1.15.0 can be larger (pictures inside)
        most = MAX_TEMPLATE_BYTES if entry.get("type") == "template" else MAX_MANIFEST_BYTES
        for release in entry.get("releases") or []:
            where = f"{entry.get('id')} {release.get('version')}"
            try:
                with urllib.request.urlopen(release["manifest_url"], timeout=20) as response:
                    raw = response.read(most + 1)
            except Exception as exc:
                problems.append(f"{where}: couldn't download the manifest ({exc.__class__.__name__})")
                continue
            if len(raw) > most:
                problems.append(f"{where}: the manifest is larger than {most // 1000:,} KB")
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
    parser.add_argument("--visualizer", type=Path, action="append", default=[],
                        help="check a Visualizer preset, collection, timeline or overlay (repeatable)")  # fmt: skip
    args = parser.parse_args(argv)
    if args.workflow or args.profile or args.plan or args.policy or args.design or args.insights or args.visualizer:
        found = []
        files = ([(p, check_workflow) for p in args.workflow] + [(p, check_profile) for p in args.profile]
                 + [(p, check_migration_plan) for p in args.plan]
                 + [(p, check_backup_policy) for p in args.policy] + [(p, check_design) for p in args.design]
                 + [(p, check_insights_file) for p in args.insights]
                 + [(p, check_visualizer_file) for p in args.visualizer])  # fmt: skip
        for path, check in files:
            try:
                found += check(path.name, json.loads(path.read_text(encoding="utf-8")))
            except (OSError, ValueError) as exc:
                found.append(f"{path.name}: can't be read as JSON ({exc.__class__.__name__})")
        for problem in found:
            print(problem, file=sys.stderr)
        print(f"{len(args.workflow)} workflow files, {len(args.profile)} profile files, {len(args.plan)} plan files, "
              f"{len(args.policy)} policy files, {len(args.design)} design files, {len(args.insights)} Insights files, "
              f"{len(args.visualizer)} Visualizer files, {len(found)} problems")  # fmt: skip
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
