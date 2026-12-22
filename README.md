<p align="center"><img src="https://raw.githubusercontent.com/tantanu1/top-commander/main/docs/logo.svg" width="96" alt="Commander logo"></p>

<h1 align="center">Commander plugins</h1>

<p align="center">
Open-source plugins and the plugin SDK for
<a href="https://github.com/tantanu1/top-commander">Commander</a>, the fast, modern two-panel file manager for Windows, Linux and macOS.
</p>

<p align="center">
<a href="https://github.com/tantanu1/commander-plugins/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/tantanu1/commander-plugins?style=for-the-badge&color=2563C8"></a>
<a href="https://github.com/tantanu1/commander-plugins/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/tantanu1/commander-plugins/ci.yml?branch=main&style=for-the-badge&label=ci"></a>
<a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-8FA6D6?style=for-the-badge"></a>
<img alt="Windows | Linux | macOS" src="https://img.shields.io/badge/Windows%20%7C%20Linux%20%7C%20macOS-native-57AB5A?style=for-the-badge">
<img alt="Written in Rust" src="https://img.shields.io/badge/written%20in-Rust-CE422B?style=for-the-badge&logo=rust">
</p>

<h3 align="center">
<a href="#install">Install</a>
&nbsp;·&nbsp; <a href="#plugins">Plugins</a>
&nbsp;·&nbsp; <a href="#write-your-own-plugin">Write a plugin</a>
&nbsp;·&nbsp; <a href="#build-from-source">Build</a>
&nbsp;·&nbsp; <a href="#contributing">Contributing</a>
</h3>

<p align="center"><img src="https://raw.githubusercontent.com/tantanu1/top-commander/main/docs/screens/plugins-options.png" width="85%" alt="Commander Options > Plugins: installed plugins with Browse registry and Update buttons"></p>

**S3, SFTP, SMB, OneDrive, Docker, WSL, Android, VMware, Proxmox: all of them as normal panels.**
Most plugins here are *vfs* plugins: a remote or special file system shows up as a folder, and
copy, move, view, edit and delete work as they do on disk. The rest add viewers and editors to
F3, Ctrl+Q and F4.

## Install

In Commander: **Options > Plugins > Browse registry**, pick a plugin, Install. Updates show up
in the same dialog.

Or by hand: download a zip from the [releases](https://github.com/tantanu1/commander-plugins/releases)
and drop it on a panel. Details: [docs/INSTALL-PLUGINS.md](docs/INSTALL-PLUGINS.md).

## Plugins

Each plugin's user doc (setup, usage, config keys, limitations) is linked in the last column.

### Remote storage

| Plugin | What it does | Source | Doc |
|---|---|---|---|
| S3 | Amazon S3 and S3-compatible storage (MinIO, R2, ...) as `s3://` | [plugins/s3](plugins/s3) | [doc](docs/plugins/s3.md) |
| Google Cloud Storage | GCS buckets as `gs://` with an HMAC key; uses the s3 plugin's library | [plugins/gcs](plugins/gcs) | [doc](docs/plugins/gcs.md) |
| FTP | FTP client: browse and copy files on FTP servers like a local folder | [plugins/ftp](plugins/ftp) | [doc](docs/plugins/ftp.md) |
| FTPS | FTP over explicit TLS (`ftps://`); uses the ftp plugin's library | [plugins/ftps](plugins/ftps) | [doc](docs/plugins/ftps.md) |
| SFTP | SFTP (SSH) client with key, agent and known_hosts checks | [plugins/sftp](plugins/sftp) | [doc](docs/plugins/sftp.md) |
| SMB | SMB 2/3 client (Windows shares, Samba, NAS), pure Rust | [plugins/smb](plugins/smb) | [doc](docs/plugins/smb.md) |
| OneDrive | Your OneDrive (personal, work or school) as `onedrive://` over Microsoft Graph; needs your own free Azure app ID (see its doc) | [plugins/onedrive](plugins/onedrive) | [doc](docs/plugins/onedrive.md) |
| Google Drive | Your Google Drive (My Drive, Shared with me, shared drives) as `gdrive://`, browser sign-in; needs your own free Google Cloud OAuth client (see its doc) | [plugins/gdrive](plugins/gdrive) | [doc](docs/plugins/gdrive.md) |

### Virtual machines, containers and devices

| Plugin | What it does | Source | Doc |
|---|---|---|---|
| VMware VMs | Files inside running VMware Workstation / Player / Fusion VMs | [plugins/vmware](plugins/vmware) | [doc](docs/plugins/vmware-vms-disk.md) |
| VMware vCenter | Datastore files (ISOs, VM folders, disks), each VM's files and, with VMware Tools running, the files inside VMs on vCenter / ESXi, as `vc://` | [plugins/vcenter](plugins/vcenter) | [doc](docs/plugins/vcenter.md) |
| Proxmox VE | Files inside running Proxmox VE VMs (guest agent) and containers, plus storage files (ISOs, templates, backups) and VM / container disks, as `pve://` | [plugins/proxmox](plugins/proxmox) | [doc](docs/plugins/proxmox.md) |
| Docker | Files inside running Docker containers as `docker://` | [plugins/docker](plugins/docker) | [doc](docs/plugins/docker.md) |
| WSL | WSL distros' files as `wsl://` (Windows only) | [plugins/wsl](plugins/wsl) | [doc](docs/plugins/wsl.md) |
| Android (ADB) | Files on Android devices over adb as `adb://` | [plugins/adb](plugins/adb) | [doc](docs/plugins/adb.md) |

### System

| Plugin | What it does | Source | Doc |
|---|---|---|---|
| System | Processes, services, installed programs as `sys://` (F8 terminates / uninstalls) | [plugins/sys](plugins/sys) | [doc](docs/plugins/system.md) |
| Registry | The Windows Registry as folders and text values, `reg://` (Windows only) | [plugins/reg](plugins/reg) | [doc](docs/plugins/registry.md) |
| Vault | Encrypted folders browsed as `vault://<name>`: passphrase (plus this PC's TPM on Windows), recovery key, encrypted backups, auto-lock; plaintext never touches the disk | [plugins/vault](plugins/vault) | [doc](docs/plugins/vault.md) |

### Archives, viewers and editors

| Plugin | What it does | Source | Doc |
|---|---|---|---|
| 7-Zip | rar, iso, cab, 7z, encrypted archives through your installed 7-Zip | [plugins/sevenzip](plugins/sevenzip) | [doc](docs/plugins/sevenzip.md) |
| PDF viewer | PDF pages in the Lister (F3) and quick view (Ctrl+Q): page up/down, fit width / fit page, zoom; pure Rust (hayro) | [plugins/pdfview](plugins/pdfview) | [doc](docs/plugins/pdfview.md) |
| Office viewer | Excel (.xlsx/.xlsm), Word (.docx) and PowerPoint (.pptx) files as pages in the Lister (F3) and quick view (Ctrl+Q); pure Rust, viewing only | [plugins/office](plugins/office) | [doc](docs/plugins/office.md) |
| PdfCraft editor | F4 on a PDF opens it in [PdfCraft](https://github.com/storytold/pdfcraft) (bundled on Windows / Linux: the official build; macOS: installed separately); no code, just a `plugin.toml` | [plugins/pdfcraft](plugins/pdfcraft) | [doc](docs/plugins/pdfcraft.md) |
| Video preview | Videos and audio in the Lister (F3) and quick view (Ctrl+Q); Windows: bundles libVLC (LGPL-2.1+) from VideoLAN; macOS: the system player | [plugins/videopreview](plugins/videopreview) | [doc](docs/plugins/videopreview.md) |

## Write your own plugin

A Commander plugin is a native library (C ABI v1) or a stdio program, plus a `plugin.toml`
manifest. Any language that can do one of those works.

| | |
|---|---|
| Developer guide | [docs/PLUGIN-DEV.md](docs/PLUGIN-DEV.md) |
| C header (the ABI) | [sdk/include/commander_plugin.h](sdk/include/commander_plugin.h) |
| Examples | [C](sdk/examples/hello-c), [Rust](sdk/examples/hello-rust), [Python](sdk/examples/hello-python) |
| Rust helper crate | [plugins/abi](plugins/abi) (`commander_plugin_abi`): the ABI types and glue the Rust plugins here use |
| Real-world reference | Every plugin in [plugins/](plugins) |

Want it in Browse registry? See
[commander-plugin-registry](https://github.com/tantanu1/commander-plugin-registry#list-your-plugin).

## Build from source

Rust stable (edition 2024):

```sh
cargo build --release          # target/release: the plugin libraries (.dll / .so / .dylib)
cargo test
cargo clippy --all-targets -- -D warnings
```

A plugin folder is `plugins/<name>/plugin.toml` plus the built library next to it
(`ftps` uses the `ftp` library: install both).

<details>
<summary>Building the release zips</summary>

```sh
cargo build --release --locked --target <target>
bash scripts/fetch-libvlc.sh <target> libvlc-dist
bash scripts/fetch-pdfcraft.sh <target> pdfcraft-dist
LIBVLC_DIR=libvlc-dist PDFCRAFT_DIR=pdfcraft-dist bash scripts/package.sh <target> <version> dist
```

</details>

## Releases

Official builds are the [releases](https://github.com/tantanu1/commander-plugins/releases) of this
repo, for `x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc`, `x86_64-unknown-linux-gnu`,
`aarch64-apple-darwin` and `x86_64-apple-darwin`:

- `<id>-<plugin version>-<target>.zip`: one plugin (`ftps` also holds `ftp`, whose library it uses;
  `wsl` and `registry` are built for Windows only, `videopreview` for Windows and macOS; its Windows zip holds libVLC's DLLs, the Windows / Linux `pdfcraft` zips the official PdfCraft build; no zip over 128 MiB).
- `commander-plugins-<version>-<target>.zip`: all plugins.

A tag `vX.Y.Z` is the Commander version this repo was exported from (= `version` in
[Cargo.toml](Cargo.toml)); each plugin's own version is in its `plugin.toml` and in its zip
name. Pushing the tag runs [.github/workflows/release.yml](.github/workflows/release.yml):
release build per target, [scripts/package.sh](scripts/package.sh) packs the zips, and they are
published as the GitHub Release of that tag. What changed: [CHANGELOG.md](CHANGELOG.md).

## Contributing

Issues and pull requests are welcome: bug reports, fixes, new plugins. For now only the owner
merges. By contributing you agree that your contribution is licensed under the MIT license of
this repo.

This repo is exported from the Commander source tree, so an accepted change is applied there and
synced back here (see [MAINTAINING.md](MAINTAINING.md)).

## License

[MIT](LICENSE). Third-party notices: [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt). The SDK
example [sdk/examples/hello-python](sdk/examples/hello-python) is public domain (CC0).
Commander itself is not part of this repo.

## Related

- [Commander](https://github.com/tantanu1/top-commander): the app, downloads and docs.
- [commander-plugin-registry](https://github.com/tantanu1/commander-plugin-registry): the signed
  index Commander reads in Browse registry.
