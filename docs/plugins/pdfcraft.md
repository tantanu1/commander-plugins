# PdfCraft editor

**F4 (Edit)** on a `.pdf` file opens it in [PdfCraft](https://github.com/storytold/pdfcraft), a
free PDF editor written in Rust. On **Windows and Linux, PdfCraft comes with the plugin**:
installing the plugin is all you need. On **macOS, install PdfCraft yourself** (see below). The
plugin has no code of its own: it holds the official PdfCraft build (Windows, Linux) and tells
Commander how to start it (`pdfcraft --mode edit <file>`). Commander 0.0.60 or newer (0.0.59:
plugin 0.1.0, PdfCraft installed separately everywhere).

F3 / Ctrl+Q on a PDF are not affected (the PDF viewer plugin shows the pages there). Other files
keep your configured editor. To use your usual editor for PDFs again, turn the plugin off in
**Options > Plugins**.

## Bundled PdfCraft (Windows, Linux)

The plugin zip holds the official, unmodified PdfCraft 0.23.2 build for your system (a large
download: about 110 MB) in the plugin's `pdfcraft` folder; `pdfcraft-cli` is left out. PdfCraft
keeps its settings in its usual per-user folders, so they survive plugin updates.

## macOS: install PdfCraft

The macOS build is not bundled (it is too large for the plugin registry). Download it from
[github.com/storytold/pdfcraft/releases/latest](https://github.com/storytold/pdfcraft/releases/latest)
and put PdfCraft.app in `/Applications`.

## Where Commander looks

First found wins; the bundled copy comes first, then an installed one:

| | |
|---|---|
| Windows | `<plugin>\pdfcraft\pdfcraft.exe`, `%ProgramFiles%\ArtCraft\PdfCraft\pdfcraft.exe` (MSI, per machine), `%LOCALAPPDATA%\Programs\ArtCraft\PdfCraft\pdfcraft.exe` (MSI, per user), then `pdfcraft.exe` on your PATH |
| Linux | `<plugin>/pdfcraft/bin/pdfcraft`, then `pdfcraft` on your PATH (the .deb / .rpm install `/usr/bin/pdfcraft`) |
| macOS | `/Applications/PdfCraft.app`, then `pdfcraft` on your PATH |

If none is found (macOS without PdfCraft, or the bundled copy was deleted), F4 says so and offers
an **Open download page** button.

## How it works

- Local files: PdfCraft opens the file itself; save in PdfCraft as usual.
- Files on plugin drives (S3, SFTP, ...) and in zip / tar archives: Commander edits a temporary
  copy and writes each save back, as with any F4 editor.
- The program is started directly (never through a shell), with the file as one argument.

## Credits and licenses

PdfCraft (https://github.com/storytold/pdfcraft): Copyright (c) 2026 ArtCraft Team and the PdfCraft
contributors. Licensed under the MIT License or the Apache License, Version 2.0, at your option. It
is not part of Commander; on Windows and Linux this plugin ships its official build unmodified,
with its own license files: `pdfcraft/LICENSE-MIT`, `LICENSE-APACHE` and `NOTICE` (Linux: under
`pdfcraft/share/doc/pdfcraft/`), plus the licenses of the third-party material (fonts, models) it
bundles, as listed in its `NOTICE`. The ArtCraft name, wordmark and logos are trademarks of the
ArtCraft Team and are not covered by that license; they appear here only as part of the unmodified
PdfCraft. This plugin (a `plugin.toml`) is MIT.
