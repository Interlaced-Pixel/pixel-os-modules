# Pixel OS Portable Modules
The public module catalog for Pixel OS. Anyone can browse or download these ABI 2 packages. You do not need a GitHub account to sync or install them on your own Pixel OS device.

## Sync and install
On the computer where your Pixel OS tools are installed, run:

    python3 tools/pxpkg_tui.py --host <device-hostname-or-ip> --user <owner-user> --known-hosts <your-device-known-hosts> --sync-only

The tool fetches the public index over HTTPS, checks each source SHA-256, then sends records over your owner-key SSH connection. If dialing an IP rather than the hostname supplied during provisioning, add the matching `--host-key-alias`. Install a package from the Pi's owner SSH console with `pxpkg install <id>`. The public catalog grants no access to a device.

## Package layout
- `packages/<id>/manifest.json` contains package metadata, dependencies and ABI capability grants.
- `module.pxsrc` is the ABI 2 template source.
- `config.conf` contains example defaults, not secrets.
- `index.json` and `index.conf` are generated. `python3 scripts/repo_build.py --check` validates the modules and refreshes both indexes. GitHub Actions rebuilds the indexes after package changes.

Never commit Wi-Fi credentials, SSH private keys, access tokens, or personalized disk images here.
