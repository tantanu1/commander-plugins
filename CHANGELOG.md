# Changelog

User-facing changes per release. The release workflows copy the `## vX.Y.Z` section into the
GitHub release notes (app: the whole section; plugins: its `### Plugins` part) and refuse to
publish a tag that has no section here. Add the section in the version-bump commit.

## v0.0.63

### App
- F5/F6 of a local archive file (.zip, .tar, .7z, ...) to a plugin location (s3://, sftp://, ...)
  copies it as a file again, instead of failing with "archive <-> plugin: extract first".
- macOS: the app, the .dmg and the plugins are signed with a Developer ID and notarized by Apple,
  so they open without the "cannot be verified" warning.

### Plugins
- vault 0.1.1: Enter on `<New vault>` creates a vault again (it said "is not a vault"); a locked
  vault's right-click menu opens, and "Remove from list" / "Delete vault" are offered.

## v0.0.62

### App
- The encrypted vault is now the free, official Vault plugin (Options > Plugins). Your vaults,
  their folders and your Vault shortcuts stay as they are and open again once it is installed; until
  then a notice (and any `vault://` path) offers the install. Ctrl+Shift+V is now "Lock all"
  (cm_LockAll) for every plugin that holds secrets.
- Rename in place (Shift+F6) shows Hebrew/Arabic names in the right order: the extension and
  numbers no longer come out reversed ("fdp.").

### Plugins
- New: vault 0.1.0, the encrypted vault (`vault://`), moved out of the app unchanged.
- Rebuilt for the new secure-UI plugin ABI (no behaviour change): ftp 0.2.5, onedrive 0.1.2,
  proxmox 0.1.2, s3 0.4.5, sevenzip 0.1.5, sftp 0.2.6, smb 0.1.7, vcenter 0.1.2,
  vmware-vms-disk 0.2.4, adb 0.1.3, docker 0.1.4, wsl 0.1.3, registry 0.1.3, system 0.2.3,
  pdfview 0.1.1, office 0.1.2.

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
