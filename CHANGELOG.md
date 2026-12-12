# Changelog

User-facing changes per release. The release workflows copy the `## vX.Y.Z` section into the
GitHub release notes (app: the whole section; plugins: its `### Plugins` part) and refuse to
publish a tag that has no section here. Add the section in the version-bump commit.

## v0.0.61

### App
- Vault: encrypted folders on the `vault://` drive (Commands > Vault). Create, unlock, change passphrase, recovery key and encrypted backups. Files are viewed and edited in memory only, never written decrypted to disk; vaults lock on idle, sleep, screen lock and exit, and Ctrl+Shift+V locks all.
- Vault management: a `<New vault>` row in the `vault://` list creates a vault; right-click menus (open/lock, Properties, open vault location, export/import backup, change passphrase); Properties (Alt+Enter); Remove from list (Shift+F8, files kept); Delete vault (F8, type the name to confirm; removes only the vault's files and its TPM key).
- `<New connection>` and `<New vault>` rows stay at the top of their lists, whatever the sort order.
- Lister JSON view: `.json` files open as pretty-printed, foldable JSON (keys in file order, colored by type). Select like a text editor (drag, Shift+arrows, Shift+click, double-click a value); Ctrl+C copies the selection, or the node under the cursor as JSON; Ctrl+A then Ctrl+C copies the whole document; Ctrl+Left/Right fold and unfold; right-click offers Copy value, Copy key and Copy path (`data['a']['b'][3]`). Ctrl+F searches keys and values. Invalid JSON opens as text with the error shown and the bad character selected.

### Plugins
- office 0.1.1 (new): view Word (.docx), Excel (.xlsx) and PowerPoint (.pptx) files in the Lister (F3) and quick view (Ctrl+Q): formatting, headers/footers, tables, pictures, charts, SmartArt, theme colors, Chinese/Japanese/Korean text.

## v0.0.60

### App
- Hebrew and Arabic paths show in the right order in the Lister and dialogs.
- The tab-bar scrollbar no longer covers the tabs.
- The status line no longer shows a stale "connecting" or error state while a new connection is made.
- New option (Configuration > Options > Display): file sizes in KB / MB / GB / TB / PB. Size labels everywhere now use KB/MB/GB.

### Plugins
- pdfcraft 0.1.1: bundles PdfCraft on Windows and Linux, so F4 on a PDF works without installing it first (macOS still needs PdfCraft installed).
- onedrive 0.1.1: uses the folders of an already installed and signed-in OneDrive app, with no extra setup.

## v0.0.59

### App
- Lister: zoom images with pinch or Ctrl+mouse wheel.
- Lister PDF view: Left/Right and Ctrl+arrows flip pages.

### Plugins
- pdfcraft 0.1.0 (new): F4 on a PDF opens it in PdfCraft for editing.
- onedrive 0.1.0 (new): browse and copy OneDrive files from a Commander panel.
