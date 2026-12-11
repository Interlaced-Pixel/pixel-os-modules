# Pixel OS Portable Modules Repository

Private GitHub repository template for `pxpkg` (the Pixel OS Linux-style package manager).

## Directory Layout

Each portable module lives in its own self-contained folder under `packages/<id>/`:

- `manifest.json` — package metadata (`id`, `version`, `category`, `description`, `depends`, `grants`)
- `module.pxsrc` — ABI 2 template source (max 127 bytes, SHA-256 verified on install)
- `config.conf` — default `key=value` settings installed into `/opt/modules/<id>/config.conf` (preserved across upgrades)

## Automated Indexing (GitHub Actions)

Whenever you push changes to `packages/` on `main`, `.github/workflows/build-repo.yml` runs `scripts/repo_build.py --check` to validate every manifest, compute SHA-256 digests, and regenerate:

- `index.json` — consumed by the Pixel OS Web Panel (`#packages`) and interactive TUI (`tools/pxpkg_tui.py`)
- `index.conf` — pipe-delimited index consumed by the LAN HTTP mirror bridge (`tools/pxpkg_mirror.py`) and bare-metal `pxpkg update`

## Adding a New Module

1. Create `packages/<id>/manifest.json`, `packages/<id>/module.pxsrc`, and `packages/<id>/config.conf`.
2. Run `python3 scripts/repo_build.py --check` locally to verify schema, capability grants, and dependency references.
3. Commit and push to your private GitHub repository.
4. Sync from the Pixel OS Web Panel (**Packages → Sync GitHub Repo**), the interactive TUI (`tools/pxpkg_tui.py`), or `pxpkg update` over the LAN mirror.
