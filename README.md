# Pixel OS Portable Modules Repository

Private GitHub repository for `pxpkg` (the Pixel OS Linux-style package manager).

## Directory Layout

Each portable module lives in its own self-contained folder under `packages/<id>/`:

- `manifest.json` — package metadata (`id`, `version`, `category`, `description`, `depends`, `grants`)
- `module.pxsrc` — ABI 2 template source (max 127 bytes, SHA-256 verified on install)
- `config.conf` — default `key=value` settings installed into `/opt/modules/<id>/config.conf` (preserved across upgrades)

## Automated Indexing (GitHub Actions)

Whenever you push changes to `packages/` on `main`, `.github/workflows/build-repo.yml` runs `scripts/repo_build.py --check` to validate every manifest, compute SHA-256 digests, and regenerate:

- `index.json` — human-readable package metadata
- `index.conf` — pipe-delimited index consumed by the Mac's owner-key SSH sync helper; includes a SHA-256 for each source payload

## Adding a New Module

1. Create `packages/<id>/manifest.json`, `packages/<id>/module.pxsrc`, and `packages/<id>/config.conf`.
2. Run `python3 scripts/repo_build.py --check` locally to verify schema, capability grants, and dependency references.
3. Commit and push to your private GitHub repository.
4. On the Mac, sign into GitHub CLI and run `python3 tools/pxpkg_tui.py --sync-only` from the Pixel OS checkout. It fetches over HTTPS and sends verified records to the Pi over owner-key SSH. Start the TUI without `--sync-only` to manage packages. The Pi’s LAN dashboard shows the catalog without storing GitHub credentials.
