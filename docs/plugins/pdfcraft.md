# PdfCraft editor

**F4 (Edit)** on a `.pdf` file opens it in [PdfCraft](https://github.com/storytold/pdfcraft), a
free PDF editor written in Rust. The plugin has no code of its own: it only tells Commander where
PdfCraft is installed and how to start it (`pdfcraft --mode edit <file>`). Windows, Linux and
macOS, Commander 0.0.59 or newer.

F3 / Ctrl+Q on a PDF are not affected (the PDF viewer plugin shows the pages there). Other files
keep your configured editor. To use your usual editor for PDFs again, turn the plugin off in
**Options > Plugins**.

## Install PdfCraft

PdfCraft is a separate download (about 150 MB):
[github.com/storytold/pdfcraft/releases/latest](https://github.com/storytold/pdfcraft/releases/latest).
If F4 can't find it, Commander says so and offers an **Open download page** button.

Commander looks for it, first found wins:

| | |
|---|---|
| Windows | `%ProgramFiles%\ArtCraft\PdfCraft\pdfcraft.exe` (MSI, per machine), `%LOCALAPPDATA%\Programs\ArtCraft\PdfCraft\pdfcraft.exe` (MSI, per user), then `pdfcraft.exe` on your PATH |
| Linux | `pdfcraft` on your PATH (the .deb / .rpm install `/usr/bin/pdfcraft`) |
| macOS | `/Applications/PdfCraft.app`, then `pdfcraft` on your PATH |

**Portable zip:** unpack it anywhere and add that folder to your PATH (Windows: Settings >
System > About > Advanced system settings > Environment Variables), then restart Commander.

## How it works

- Local files: PdfCraft opens the file itself; save in PdfCraft as usual.
- Files on plugin drives (S3, SFTP, ...) and in zip / tar archives: Commander edits a temporary
  copy and writes each save back, as with any F4 editor.
- The program is started directly (never through a shell), with the file as one argument.

## Credits and licenses

PdfCraft is made by storytold and is dual-licensed MIT / Apache-2.0; it is not part of
Commander and not bundled with this plugin. This plugin (a `plugin.toml`) is MIT.
