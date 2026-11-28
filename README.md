# Sonara community module registry

The directory of **community** modules for [Sonara](https://github.com/Open-Sonara/Sonara). Each module lives in its author's own repository. This repository only lists them in [`registry.json`](registry.json), with their releases, checksums and review status, so Sonara administrators can find and install them.

Official modules, maintained by the Sonara project, live in [Open-Sonara/Sonara-Modules](https://github.com/Open-Sonara/Sonara-Modules).

## Using it in Sonara

Point Sonara at the index:

```bash
SONARA_COMMUNITY_MODULES_URL=https://raw.githubusercontent.com/Open-Sonara/Sonara-Registry/main/registry.json
```

**What administrators see:** the directory, under **Administration → Modules**. Installing a release downloads its manifest, checks the checksum, and registers the module switched off, with its permissions waiting for review. Sonara never installs or updates anything by itself, and it never pulls or runs containers: you run the module's image yourself.

**Signing:** once the index is signed (see [Signing](#signing)), also set `SONARA_COMMUNITY_MODULES_PUBLIC_KEY`. Sonara then refuses a changed or unsigned index. Until then, the directory shows as **unverified**.

The full format and Sonara's rules are in [Sonara's docs/MODULES.md](https://github.com/Open-Sonara/Sonara-Docs/blob/main/MODULES.md#community-module-directory).

## Submitting a module

Open a pull request that adds your module to `modules` in `registry.json`.

**Before you open it, make sure that:**
- **Source:** the module's source is in a public repository and has a license (an SPDX id in `license`).
- **Releases:**
  - Each release publishes its manifest at a stable `https://` address, and gives the manifest's SHA-256 checksum. Compute it with [`sonara-registry release`](https://github.com/Open-Sonara/Sonara-SDK/tree/main/python#publishing-in-a-module-directory), or `sha256sum manifest.json`.
  - The manifest's `id` and `version` match the entry and the release.
  - The manifest passes `POST /api/v1/modules/validate` on a current Sonara.
  - Container images are published, and the release lists `image` and `image_digest`.
- **Permissions:** the module asks only for the permissions it uses, and its README explains each one.
- **Image:** it runs as a non-root user, keeps state in a volume, and never needs the Docker socket, host paths or other modules' data.
- **Checks:** `python scripts/check_registry.py --fetch` passes.

Use a reverse-DNS `id` you control (`community.<you>.<module>`, `com.example.<module>`…). `official` is always `false` here.

A minimal entry:

```json
{
  "id": "community.example.scanner",
  "name": "Example Scanner",
  "description": "Scans a NAS folder for new music.",
  "author": "Your Name",
  "license": "MIT",
  "official": false,
  "categories": ["library_scanner"],
  "repository": "https://github.com/you/sonara-example-scanner",
  "documentation": "https://github.com/you/sonara-example-scanner#readme",
  "security_review": { "status": "unreviewed" },
  "releases": [
    {
      "version": "1.0.0",
      "released_at": "2026-12-01T00:00:00Z",
      "manifest_url": "https://github.com/you/sonara-example-scanner/releases/download/v1.0.0/manifest.json",
      "manifest_sha256": "<sha256 of that file>",
      "sonara_api_version": "1",
      "minimum_sonara_version": "1.0.0",
      "image": "ghcr.io/you/sonara-example-scanner:1.0.0",
      "image_digest": "sha256:<digest>"
    }
  ]
}
```

To publish a new release, add it to `releases` in another pull request. Releases are never edited or removed, except to flag a problem.

## Review

Every submission starts as `unreviewed`.

- **Reviewed:** a maintainer has read the source of that release. They checked the permissions it asks for and its network use, and confirmed the manifest matches the code. The review goes in `security_review`, with the reviewer, the date and notes.
- **Flagged:** a module with a known problem stays listed and is marked `flagged` with notes, so administrators who already run it can find out. Malicious modules are removed.

A review is a best effort, not a guarantee. Administrators still decide what to grant each module.

## Signing

Maintainers sign the index with an Ed25519 key kept offline:

```bash
pip install "sonara-sdk[registry] @ git+https://github.com/Open-Sonara/Sonara-SDK#subdirectory=python"
sonara-registry keygen registry-key.pem          # once; prints the public key to publish here
sonara-registry sign registry.json --key registry-key.pem
python scripts/check_registry.py --public-key <public key>
```

Commit `registry.json.sig` together with every change to `registry.json`. Never commit the private key; `*.pem` is ignored. The public key will be published in this README once it exists.

## Checks

```bash
python scripts/check_registry.py            # format, the same rules Sonara applies
python scripts/check_registry.py --fetch    # also downloads each release manifest and verifies it
python -m pytest scripts                    # tests for the checker
```

CI runs these from the Actions tab.

## License

The index and scripts are MIT-licensed ([LICENSE](LICENSE)). Each listed module has its own license.
