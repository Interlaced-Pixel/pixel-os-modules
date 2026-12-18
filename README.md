# Pixel OS isolated module repository

Every package release is built as a `PXUSR1` AArch64 bundle and runs at EL0 in a supervised process. The repository builder rejects manifests without an isolated runtime and removes stale `.pxelf3` artifacts. The firmware package manager verifies the bundle hash, ABI, limits, and exact capability mask before staging and starting it.

## Package layout

Each package has its legacy source under `src/`, an EL0 entry point under `user/`, and a `manifest.json` declaring the EL0 source, requested capabilities, maximum pages, and stack pages. `config.conf` retains package defaults. The EL0 SDK is in `modules/sdk` in Pixel OS.

Build the package bundles and repository indexes from the Pixel OS source checkout:

```sh
CROSS=aarch64-elf- node pixelos-modules/scripts/repo_build.cjs --build-prebuilt
```

Build releases in the Pixel OS checkout, where the shared SDK and Swarm sources are available. Publish the resulting `prebuilt/<id>.pxusr`, `index.json`, and `index.conf` together with the matching package manifests. The Pixel OS build also regenerates `backend/pxpkg_builtin.h` for built-in installs. A rebuild does not bump package versions; increment each changed package's `manifest.json` version so devices can detect an update.

The root workflow verifies manifest versions, catalog hashes, and published `PXUSR1` bundle headers after a push to this repository.

## Runtime status

`audit_lite`, `healthcheck`, `motd`, `netmon`, `snes`, and `uptime_beacon` have EL0 bundles. `tor` is safely contained at EL0 but currently returns HTTP 503: its legacy implementation still depends on socket, TLS, crypto-context, and worker APIs that are not available to user processes. Its current bundle performs no network operations.

Native PXELF3 packages are not accepted by the package manager or module loader. Reintroducing an EL1 module path is prohibited.
