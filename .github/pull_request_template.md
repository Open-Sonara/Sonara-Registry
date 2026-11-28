## Entry

- **Type** (module, theme or template; for templates also the kind):
- **Id:**
- **Repository:**
- **Release(s) added:**

## Checklist

- [ ] The pull request adds or changes one file in `entries/`, and not `registry.json`.
- [ ] The source is public and licensed; `license` is its SPDX id.
- [ ] Each release manifest is at a stable `https://` address, and `manifest_sha256` is its checksum.
- [ ] The manifest's `id` and `version` match this entry.
- [ ] `python scripts/build_registry.py` and `python scripts/check_registry.py --fetch` pass.
- [ ] There is no `official` field or `official_signature` (only the Sonara project signs official entries).

**Modules:**
- [ ] The manifest passes `POST /api/v1/modules/validate` on a current Sonara.
- [ ] The image is published and listed with `image` and `image_digest`.
- [ ] It asks only for the permissions it uses, and the README explains each one.
- [ ] It runs as a non-root user and needs no Docker socket, host paths or other modules' data.

**Themes:**
- [ ] It passes `POST /api/v1/themes/check` (contrast) on a current Sonara.
- [ ] Images are https addresses with SHA-256 checksums.
