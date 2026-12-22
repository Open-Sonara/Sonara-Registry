# Sonara registry

The directory of modules, themes and templates for [Sonara](https://github.com/Open-Sonara/Sonara), the self-hosted music platform. One index, [`registry.json`](registry.json), lists every entry with its releases, checksums and review status, so Sonara administrators can browse and install them, and everyone can apply templates.

| Kind | What it is | Official ones live in |
|------|------------|-----------------------|
| **Modules** | Small web services that add features (recognition, music services, pages…) | [Open-Sonara/Sonara-Modules](https://github.com/Open-Sonara/Sonara-Modules) |
| **Themes** | Color palettes for dark and light mode, a corner radius and a font. Data only: no stylesheets or scripts | [Open-Sonara/Sonara-Themes](https://github.com/Open-Sonara/Sonara-Themes) |
| **Templates** | Reusable configurations: workspace layouts, smart playlists, Now Playing widgets, folder naming, Inbox rules | [`templates/`](templates) in this repository |
| **Workflow templates** | Sonara Flow workflows to start from (template kind `workflow`) | [Open-Sonara/Sonara-Templates](https://github.com/Open-Sonara/Sonara-Templates), copied into [`templates/flow-*`](templates) here |
| **Monitoring profiles** | Sonara Collections and Sonara Watch monitoring profiles (template kind `collection_profile`) | [Open-Sonara/Sonara-Templates](https://github.com/Open-Sonara/Sonara-Templates), copied into [`templates/profile-*`](templates) here |
| **Migration plans** | Sonara Migration plan presets (template kind `migration_plan`) | [Open-Sonara/Sonara-Templates](https://github.com/Open-Sonara/Sonara-Templates), copied into [`templates/plan-*`](templates) here |
| **Cover designs** | Sonara Blend cover designs (template kind `blend_artwork`). Data only: a layout, pictures, colors and text, no images or code | [Open-Sonara/Sonara-Templates](https://github.com/Open-Sonara/Sonara-Templates), copied into [`templates/cover-*`](templates) here |
| **Dashboards and reports** | Sonara Insights dashboards and reports (template kinds `insights_dashboard` and `insights_report`). Data only: what each widget asks and how it is drawn, never anyone's numbers | [Open-Sonara/Sonara-Templates](https://github.com/Open-Sonara/Sonara-Templates), copied into [`templates/dashboard-*` and `templates/report-*`](templates) here |
| **Statistics cards** | Sonara Insights card designs (template kind `insights_card`). Data only: a shape, a layout and colors, no images or code | [Open-Sonara/Sonara-Templates](https://github.com/Open-Sonara/Sonara-Templates), copied into [`templates/card-*`](templates) here |
| **Visualizer presets and more** | Sonara Visualizer presets, collections of presets, timelines of one recording and overlays for streaming software (template kinds `visualizer_preset`, `visualizer_collection`, `visualizer_timeline` and `visualizer_overlay`). Data for Sonara's own layers; a preset may also hold shader code, which only goes to the shader compiler, and up to 4 pictures | [Open-Sonara/Sonara-Templates](https://github.com/Open-Sonara/Sonara-Templates), copied into [`templates/visual-*`, `templates/visuals-*`, `templates/timeline-*` and `templates/overlay-*`](templates) here |

## Using it in Sonara

```bash
SONARA_REGISTRY_URL=https://raw.githubusercontent.com/Open-Sonara/Sonara-Registry/main/registry.json
SONARA_REGISTRY_PUBLIC_KEY=On9oem6eztY1RJrXERwLe7Vvu5dPBvmMs+63A0OsP9g=
SONARA_OFFICIAL_PUBLIC_KEY=On9oem6eztY1RJrXERwLe7Vvu5dPBvmMs+63A0OsP9g=
```

Sonara never installs, updates or applies anything by itself. Administrators install modules (switched off, permissions waiting for review) and themes; templates are copied into an account (or, for folder naming and Inbox rules, the server settings) when someone applies one.

## Official and community entries

Official and community entries share the index. **An entry is official only when it carries an `official_signature`** made with the official key ([`registry.pub`](registry.pub)) over the entry's canonical JSON — the entry without `official` and `official_signature`, keys sorted, no spaces, UTF-8. Its releases' manifests are signed with the same key, and Sonara refuses an official release whose signature doesn't match. An `official` field in an entry is ignored; nobody can mark their own entry official.

The index itself is signed into `registry.json.sig` with the same key.

## Submitting an entry

Open a pull request that adds **one file**, `entries/<your id>.json`. Don't edit `registry.json`: it is built from `official/` and `entries/` by `scripts/build_registry.py` when the maintainers merge.

**Every entry:**
- a reverse-DNS `id` you control (`community.<you>.<name>`, `com.example.<name>`…);
- `type`: `module`, `theme` or `template` (templates also need `kind`: `layout`, `smart_playlist`, `widget`, `organization`, `inbox_rules`, `workflow`, since Sonara Collections (Phase 35) `collection_profile` and `collection`, since Sonara Quality (Phase 36) `quality_profile`, since Sonara Migration (Phase 38) `migration_plan`, since Sonara Vault (Phase 40) `backup_policy`, since Sonara Blend (Phase 42) `blend_artwork`, since Sonara Insights (Phase 43) `insights_dashboard`, `insights_report` and `insights_card`, and since Sonara Visualizer (Phase 44) `visualizer_preset`, `visualizer_collection`, `visualizer_timeline` and `visualizer_overlay`);
- a public source `repository` and an SPDX `license`;
- releases whose manifest is published at a stable `https://` address, with its SHA-256 checksum (`sha256sum`), and whose `id` and `version` match the entry.

**Modules** additionally: the manifest passes `POST /api/v1/modules/validate`; images are published (`image`, `image_digest`); the module asks only for the permissions it uses and explains them; it runs as a non-root user and never needs the Docker socket or host paths. See [MODULES.md](https://github.com/Open-Sonara/Sonara-Docs/blob/main/MODULES.md).

**Themes** additionally: the theme passes Sonara's contrast checks (`POST /api/v1/themes/check`, or `python scripts/build_themes.py --check` from [Sonara-Themes](https://github.com/Open-Sonara/Sonara-Themes)); images are https with checksums. See [THEMES.md](https://github.com/Open-Sonara/Sonara-Docs/blob/main/THEMES.md).

**Workflow templates** additionally: the release's `template.json` has `kind: "workflow"` and a Sonara Flow workflow file as its `content` (export one from Sonara: the workflow's menu → Export), with the same `version`; optional `tags`. The entry may repeat the file's `requires` (`{ permissions, modules }`) and use `categories` as tags, so people see what it needs before they use it. The workflow must not carry secrets or ids from your server (Sonara's export removes them). `python scripts/check_registry.py --workflow FILE` checks a workflow file's format and graph; `uv run python -m sonara.services.flow.portable FILE` in a Sonara checkout also checks its node types and settings. Sonara imports a workflow template switched off, with a review, and turns off its "permanently delete"-style options. See [FLOW.md](https://github.com/Open-Sonara/Sonara-Docs/blob/main/FLOW.md).

**Monitoring profile templates** additionally: the release's `template.json` has `kind: "collection_profile"` and a portable monitoring profile as its `content` (`format: "sonara-collection-profile"`, `format_version: 1`, `name`, `description`, `version`, `min_sonara`, `settings`; export one from Sonara's monitoring profiles), with the same `version`. The profile must not carry secrets or ids from your server. `python scripts/check_registry.py --profile FILE` checks a profile file's format; Sonara checks the settings when someone uses it, creates the profile with automatic acquisition off and marks it for review (it needs `collections.use`). See [WATCH.md](https://github.com/Open-Sonara/Sonara-Docs/blob/main/WATCH.md).

**Migration plan templates** additionally: the release's `template.json` has `kind: "migration_plan"` and a plan preset as its `content` (`format: "sonara-migration-plan"`, `format_version: 1`, `name`, `description`, `version`, `min_sonara`, `plan`: the source types it suits, the categories, media mode, metadata and playlist policies, and an automation policy of `suppress` or `defer`), with the same `version`. A preset never holds credentials, addresses, file paths, accounts or ids from a server (Sonara refuses one that does); `python scripts/check_registry.py --plan FILE` applies Sonara's rules. Using one creates a draft plan (it needs `migration.use`); nothing is imported before a person approves a preview. See [MIGRATION.md](https://github.com/Open-Sonara/Sonara-Docs/blob/main/MIGRATION.md).

**Backup policy templates** additionally: the release's `template.json` has `kind: "backup_policy"` and a portable Sonara Vault policy as its `content`, the file Vault exports (`format: "sonara.backup_policy"`, `version: 1` (the format's), `name`, `description`, `policy`: the policy's own rules, and `destinations`: what its destinations should be, such as "an encrypted off-site destination"). It never holds destinations, library folders, keys, the schedule's time zone, credentials, addresses, file paths or ids from a server; `python scripts/check_registry.py --policy FILE` applies Sonara's rules. Using one creates a policy that is switched off until someone with `vault.manage` reviews it and chooses its destinations. See [BACKUPS.md](https://github.com/Open-Sonara/Sonara-Docs/blob/main/BACKUPS.md).

**Cover design templates** additionally: the release's `template.json` has `kind: "blend_artwork"` and a Sonara Blend cover design as its `content` (`format: "sonara.blend_artwork"`, `version: 1` (the format's), `name`, `description`, `design`: the layout, the pictures it uses (album covers, artist pictures, participants' initials), the gradient and the text), at most 16 KB. A design is data only: Sonara knows each of its fields and values and refuses anything else, so it never holds images, addresses, styles or code; `python scripts/check_registry.py --design FILE` applies Sonara's rules. Sonara reads them from 1.14.0 on; using one keeps it with your cover designs, to choose in a Blend, and needs `blend.use`.

**Dashboard and report templates** additionally: the release's `template.json` has `kind: "insights_dashboard"` or `"insights_report"` and, as its `content`, the file Sonara Insights exports (`format: "sonara-insights"`, `format_version: 1`, `kind`: `dashboard` or `report`, `name`, `description`, `config`: the widgets and what each one asks, `entities`: the music it names, and for a report the suggested `schedule`). Music is named, never given by an id of your server, and the schedule holds no time zone; people, devices and playlists have to be chosen again by whoever uses the template. `python scripts/check_registry.py --insights FILE` applies Sonara's rules, except whether the data a widget asks for exists: that only Sonara knows, so use the template on a server first. Sonara reads them from 1.15.0 on. Using one needs `insights.use`, and whatever permission its data needs; a report with a schedule doesn't run by itself until it is turned on.

**Statistics card templates** additionally: the release's `template.json` has `kind: "insights_card"` and a card design as its `content` (`format: "sonara.insights_card"`, `version: 1` (the format's), `name`, `description`, `design`: the shape, the layout, whether artwork is shown, the colors, and whether the period, the name and the small Sonara mark are shown), at most 16 KB. A design is data only, like a cover design, and its text and bars have to be readable on its background (a contrast of at least 4.5:1 and 3:1). `--insights FILE` checks these files too. Sonara reads them from 1.15.0 on; using one keeps it with your card designs and needs `insights.use`.

**Visualizer templates** additionally: the release's `template.json` has `kind: "visualizer_preset"`, `"visualizer_collection"`, `"visualizer_timeline"` or `"visualizer_overlay"` and, as its `content`, the file Sonara Visualizer exports: a preset (`format: "sonara.visualizer.preset"`, `version: 1` (the format's), `meta`, `accessibility`, `scene`: layers, effects and mappings, `controls`, `assets`: pictures), a collection (`"sonara.visualizer.collection"`: the presets that take turns, built-in ones or presets inside the file, how and when they change, the devices it suits), a timeline (`"sonara.visualizer.timeline"`: the recording it fits, named by title, artist, ISRC, MusicBrainz id or checksum, and its markers and keys in seconds) or an overlay's options (`{ options }`: size, frame rate, a built-in preset and what the page shows). The whole manifest is at most 400 KB with its pictures (a manifest of a template may be up to 600 KB, of anything else 64 KB). A preset says how much it flashes and moves (`accessibility.flashing` `none`, `mild` or `strong`, `accessibility.motion` `still`, `low`, `medium` or `high`), never less than Sonara works out from its layers, effects and mappings. A template never names a person, a device or a preset of your server (`preset:<id>`); presets come with Sonara (`builtin:<id>`) or inside the file. `python scripts/check_registry.py --visualizer FILE` applies Sonara's rules strictly: a field Sonara would leave out or text it would change is a problem. It reads Sonara's catalog of layers, effects and built-in presets from `scripts/visualizer_catalog.json`, an unchanged copy of Sonara's `server/sonara/services/visualizer/catalog.json`. Whether shader code compiles and how a preset looks only Sonara can tell, so open it in Sonara first. An entry of a preset or a collection may say what the file says, for lists: `visualizer: { category, flashing, motion, backends, presets }`; Sonara works it out again from the file before anybody installs it. Sonara reads them from 1.16.0 on. Using one needs `visualizer.use`; a preset or a collection stays connected to its entry, so Sonara offers its updates, and an overlay shows only while the server's and the person's settings allow overlays.

**Before you open the pull request,** run `python scripts/build_registry.py` (it stops on problems such as a duplicate id or an official field) and `python scripts/check_registry.py --fetch` (it downloads and checks every release). Commit only your `entries/` file, not the rebuilt `registry.json`.

A minimal community entry:

```json
{
  "type": "theme",
  "id": "community.example.forest",
  "name": "Forest",
  "description": "Moss greens on dark bark.",
  "author": "Your Name",
  "license": "MIT",
  "repository": "https://github.com/you/sonara-forest",
  "security_review": { "status": "unreviewed" },
  "releases": [
    {
      "version": "1.0.0",
      "manifest_url": "https://github.com/you/sonara-forest/releases/download/v1.0.0/theme.json",
      "manifest_sha256": "<sha256 of that file>",
      "minimum_sonara_version": "1.0.0"
    }
  ]
}
```

## Reviews

`security_review.status` is `unreviewed` until a maintainer reviews the entry (`reviewed`, with `reviewer`, `reviewed_at`, and optional `notes` and `report_url`), or `flagged` when a problem is found. Sonara shows the status before anything is installed.

## Maintainers

- Official modules: `python scripts/build_registry.py --key <key> --export ../Sonara-Registry/official` in Sonara-Modules. Official themes: `python scripts/build_themes.py --key <key> --export ../Sonara-Registry/official` in Sonara-Themes.
- Official templates: edit `templates/<name>/template.json`, bump `version`, then `python scripts/build_registry.py --release-template <name> --key <key>`.
- Official workflow templates live in [Open-Sonara/Sonara-Templates](https://github.com/Open-Sonara/Sonara-Templates). With a checkout next to this one, `python scripts/build_registry.py --workflows ../Sonara-Templates --key <key>` copies every template its `templates.json` lists into `templates/flow-<name>/` (the workflow file becomes the template's `content`; its `tags`, and the file's `requires`, go into the entry), freezes a release for each new `version` (a changed file whose version wasn't bumped stops the build), then signs the entries and the index. Sonara downloads them from this repository, checksummed and signed, like the other official templates. The official monitoring profiles listed under `profiles` in the same file come in the same way, into `templates/profile-<name>/` as `collection_profile` templates (the profile file becomes the `content`; its `min_sonara` becomes the release's minimum Sonara version). The Sonara Migration plan presets listed under `plans` come in as `migration_plan` templates, into `templates/plan-<name>/`. The Sonara Blend cover designs listed under `covers` already are whole `blend_artwork` templates (with the id and tags `templates.json` lists) and come in as they are, into `templates/cover-<name>/`. So do the Sonara Insights dashboards, reports and card designs listed under `dashboards`, `reports` and `cards`, into `templates/dashboard-<name>/`, `templates/report-<name>/` and `templates/card-<name>/`, and the Sonara Visualizer presets, collections, timelines and overlays listed under `visuals`, `visual_collections`, `timelines` and `overlays`, into `templates/visual-<name>/`, `templates/visuals-<name>/`, `templates/timeline-<name>/` and `templates/overlay-<name>/`; the entry of a preset or a collection gets `visualizer`, worked out from the file. Without `--key` nothing new is signed and official entries are left as they were.
- Build and sign the index: `python scripts/build_registry.py --key <key>`. `--check` fails when `registry.json` is out of date or its signature doesn't match.
- [`community.json`](community.json) repeats the community modules in the older format (registry_version 1) for Sonara's community directory (one of Sonara's default directories, or set with `SONARA_COMMUNITY_MODULES_URL`), signed into `community.json.sig` with the official key.

## License

MIT. Each listed module, theme and template has its own license.
