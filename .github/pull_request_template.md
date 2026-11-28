## Module

- **Id:**
- **Repository:**
- **Release(s) added:**

## Checklist

- [ ] The source is public and licensed; `license` is its SPDX id.
- [ ] Each release manifest is at a stable `https://` address, and `manifest_sha256` is its checksum.
- [ ] The manifest's `id` and `version` match this entry; it passes `POST /api/v1/modules/validate` on a current Sonara.
- [ ] The image is published and listed with `image` and `image_digest`.
- [ ] It asks only for the permissions it uses, and the README explains each one.
- [ ] It runs as a non-root user and needs no Docker socket, host paths or other modules' data.
- [ ] `python scripts/check_registry.py --fetch` passes.
- [ ] `official` is `false`.
