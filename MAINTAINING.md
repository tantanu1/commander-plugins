# Maintaining commander-plugins

TLDR: this repo is generated. Do not edit it by hand; changes are made in the Commander source
and exported here.

- **Source of truth:** the (private) Commander repo. `tools/export_plugins.sh <this clone>`
  regenerates everything here except `.git`, then runs a privacy scan that fails the export on
  any finding. Changes made directly in this repo are overwritten by the next export.
- **Versions:** every plugin has its own version in `plugins/<p>/plugin.toml`. Any change to a
  plugin's code (or to the shared `plugins/abi` glue it links) bumps it: patch = fix,
  minor = feature. The workspace version in `Cargo.toml` is the Commander version the export
  came from.
- **Releases:** push a tag `vX.Y.Z` equal to the workspace version. `.github/workflows/release.yml`
  builds 5 targets (Windows x64/arm64, Linux x64, macOS x64/arm64) and publishes one zip per
  plugin per target (`<id>-<version>-<target>.zip`, installable alone) plus a bundle
  (`commander-plugins-<X.Y.Z>-<target>.zip`). A published release is never modified: tag a new
  version instead.
- **Registry:** github.com/tantanu1/commander-plugin-registry picks up new versions from the
  latest release (hourly, or at once when the `REGISTRY_SYNC_TOKEN` secret is set). The owner
  approves every registry publish.
- **CI:** `ci.yml` runs fmt, clippy and tests on every push. Actions are pinned by commit SHA.
- **Commits** use the GitHub no-reply identity, never a personal email.
- **Tests that touch real devices/containers** (adb, docker, wsl) are `#[ignore]`; run them with
  `cargo test -p commander_<x> -- --ignored`.
