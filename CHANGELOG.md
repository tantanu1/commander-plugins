# Changelog

User-facing changes per release. The release workflows copy the `## vX.Y.Z` section into the
GitHub release notes (app: the whole section; plugins: its `### Plugins` part) and refuse to
publish a tag that has no section here. Add the section in the version-bump commit.

## v0.0.79

### App
- **Faster copying of many small files.** Between SSDs that are not on USB, copy and move now take four small files at once by themselves (in our tests 10,000 small files took 8 seconds instead of 27). Everywhere else it stays one after the other. "Files copied at once per job" has a new position "automatic"; a setting of 1 from an older version becomes automatic, set it to 1 again to turn this off.
- **Much lighter drawing.** An idle window no longer draws or uses CPU. Scrolling and moving the mouse use less CPU on Windows, and without a graphics card (virtual machines) a frame takes a small part of the CPU time it took before.
- **Fixed: file names that mix Hebrew or Arabic with English** are shown in the right order everywhere, with the extension at the right end. Long ones keep their start when cut, and wrapped questions read from top to bottom. In rename and other name fields the caret stands at the right place after Hebrew text. Known limit: inside a Hebrew word in such a field the caret still follows left-to-right order.
- **Security: a hidden mark or sign of a right-to-left script can no longer make "gpj.exe" look like "exe.jpg".**
- **Security: a copied secret is cleared from the clipboard after 30 seconds, and secure views of a locked vault close, also while Commander is minimised.** If another program holds the clipboard at that moment, Commander tries again.
- **Linux: checking for updates, browsing and installing plugins, and "Update now" no longer need `curl` to be installed.** Commander makes these requests itself, with the system's certificates (those named in `SSL_CERT_FILE` / `SSL_CERT_DIR` are used as well; built-in ones if the system has none) and your proxy settings (`https_proxy`, `all_proxy`, `no_proxy`). Clearer messages say why a request failed. Known limit: proxies that need an NTLM or Kerberos sign-in do not work.
- Fixed: with several files at once, a job cancelled at the last moment could say OK with files missing, and a moved folder lost its date.
- Fixed: on drives that give no file ids (some network drives), a move could delete a file another program had just put under the old name, and with several files at once a file could be lost when names in the job overlap. A move there keeps sources that already look equal at the target.
- Fixed: "Skip file" now gets past a copy that failed its check.

### Plugins
- Office viewer 0.1.4: Hebrew and other right-to-left text shows in the right order in Word, PowerPoint and Excel files. Right-to-left paragraphs, lists, tables and sheets start from the right; invisible direction characters no longer show as small marks; niqqud sits on its letter. Word lists numbered with Hebrew letters show them. Very long paragraphs open much faster.

## v0.0.78

### App
- **Fixed: files lost by a move onto themselves.** Moving files between two paths of the same folder (a network share and the local folder behind it) and answering Overwrite deleted them. Commander now recognises files by their id on the disk and leaves them alone.
- **Fixed: a move could delete another file.** With a rename pattern inside one folder, or items from several folders, a file could take the old name of a moved file just before that one was deleted. Commander now checks that it deletes the very file it copied.
- **Plugin connections: the same for copies and moves inside one connection.** A file that could not be copied is never replaced by another file of the same job, and is named in the result. A folder is no longer copied into itself without end.
- Known limit: keep "Files copied at once per job" at 1. With a higher number, a job cancelled at the last moment can say OK with files missing. On drives that give no file ids (some network drives), a higher number can also lose a file when names in the job overlap. On such drives, also avoid moving files that another program is replacing at that moment: the new file can be deleted, even at 1.
- "File exists", the progress window and "Access denied": Enter or Space on a button reached with Tab does what that button says. Before, Enter on Skip or Cancel overwrote the file, or went on as administrator. The same fix is in the other dialogs, and Tab now reaches Cancel in all of them.
- A held key no longer confirms the next question, and no longer opens, runs or deletes one item after another in the panels; press it again for each. Alt+Enter and Shift+Enter are no longer OK in dialogs.
- Typing in a plugin's form no longer answers a "File exists" question behind it.
- Windows: names that end in a dot or a space ("x.", from WSL, Samba, git or zips) are no longer mistaken for their neighbour "x". A permanent delete of "x." used to delete "x". Such items are now deleted exactly, and refused or left out by name everywhere else; creating a name like "foo." is refused. Known limit: inside a folder with such a name, the list, sizes and search still show the neighbour's content.
- Retry of a stopped move no longer counts a missing source as moved: it says OK only for what really arrived.
- Copy, move, pack and delete of a list that holds a folder and also items inside it (search results, select all in branch view) handle each item once.
- Moving files whose names are the same, or differ only in upper and lower case, into one new archive is refused before anything is deleted. One of them used to be lost.
- A drive or share that drops in the middle of a delete no longer counts its items as trashed; the retry is offered.
- A move finished in part as administrator can be completed; Skip file also gets past a listed folder that is gone.
- macOS/Linux: zips packed by Commander store links as links, so Mac apps survive zipping.
- Unpacking uses the stored permissions in more cases, and names links that lead outside the target folder.
- Checksum verify also reads `--tag` lines, escaped names, UTF-16 files and a bare hash.
- Multi-Rename: wide mask and search fields, fits small windows, refuses more Windows device names; a refused batch no longer says it was rolled back.
- Faster start of big copy and move jobs, "Overwrite all" and queued jobs with many items.

### Plugins
- s3 0.4.15, gcs 0.1.8: a server that goes silent no longer hangs a download or a listing. A download goes on where it stopped when that is safe, and fails with an error when the file changed meanwhile.
- gdrive 0.1.7, onedrive 0.1.8: the same for a server that goes silent; a broken OneDrive download goes on instead of starting over, and Cancel stops its waits.
- wsl 0.1.6, onedrive 0.1.8: names ending in a dot or a space are refused instead of reaching the neighbour's file.

## v0.0.77

### App
- Safer moves: a move into an archive, or into or out of a plugin (S3, SFTP, Google Drive...), checks each file again before deleting the original. A file that changed meanwhile stays where it is and is named.
- Packing names every file it could not read instead of leaving it out silently.
- macOS/Linux: copy and move keep links as links (they used to become copies of the file behind them, or stop the job), so Mac apps keep their internal links. Pipes, sockets and devices are left out by name instead of hanging the job.
- macOS/Linux: unpacking keeps file permissions, so programs can run, and creates the links stored in tar, zip and 7z archives. A link that leads outside the target folder is never created. Zips packed by Commander store permissions too (links are still left out of zips, and named).
- Tar hard links unpack with their content; anything left out while unpacking is counted and named.
- Windows: links in archives are left out with a note (links in zips used to become small text files); folder links and dead links no longer stop a copy, they are left out by name.
- Uploads to plugins: folder links, dead links and special files are left out by name; moving a link to a file leaves the link in place (plugins cannot store links).
- macOS: Control+Tab and Control+Shift+Tab switch the folder tabs (also in the Window menu; Cmd+Opt+Right/Left still work). Commander's windows no longer open as macOS window tabs.
- New checksum type CRC32C (.crc32c), the one Google Cloud Storage uses: create and verify; a pasted `x-goog-hash` value is accepted as it is.
- Checksum verify says how many lines it could not understand, and which format it expected.
- Folder sync by content goes on past a file it cannot read, marks it, and asks before overwriting it.
- Fewer freezes: after a big delete, in sync compare, and while checking an archive's size. Undo of a big delete is much faster.
- A failed delete is always reported, with a retry for what is left.
- Rename errors name your file instead of an internal temporary name; the Multi-Rename buttons stay visible in small windows.
- "Unload idle plugins" also unloads viewer plugins that are no longer in use.

### Plugins
- s3 0.4.14, gcs 0.1.7: Properties show `x-goog-hash` (CRC32C, and MD5 when Google has it), also for multipart uploads, to check a file's integrity.
- gdrive 0.1.6: a file edited on Google Drive while it is being moved out is no longer sent to the trash.

## v0.0.76

### App
- Interrupted renames can be recovered: if Commander or the computer stops in the middle of a rename, multi-rename, undo of a rename, or a restore from the Recycle Bin, the next start lists the files left under a temporary name and offers to put the original names back. Nothing is deleted or overwritten; "Keep as is" saves a readable list of the names. (Not covered: renames with administrator rights on Windows.)
- Closing Commander during a multi-rename or an undo no longer cuts it off: it shows "Renaming N of M...", then closes by itself when it is done. If the rename or undo fails, the window stays open and shows the error.
- Multi-rename and undo run in the background, so a slow drive no longer freezes the window.
- macOS/Linux: copy and move with administrator rights refuse a file that is mostly empty space (more than 64 MB of holes) instead of filling the disk with it, as on Windows. Compressed files copy as before.

## v0.0.75

### App
- Google Cloud Storage: right-click a saved connection in the gs:// list > "Edit connection..." opens the connection form filled in with its settings (rename included). The saved secret is never shown; leave the field empty to keep it.
- A drive or volume root now shows its path instead of an empty name in the Finder Tags title, the Remove quarantine prompt and drag-and-drop messages.
- Internal cleanup: dialogs, background workers, macOS file attributes and the administrator copy share one implementation each (no other behaviour change).

### Plugins
- gdrive 0.1.5 / onedrive 0.1.7: file dates with a time zone offset are read correctly.
- s3 0.4.13, gcs 0.1.6, sevenzip 0.1.8, vault 0.1.5, vcenter 0.1.7, videopreview 0.1.4: shared helper code (no behaviour change).

## v0.0.74

### App
- macOS: one universal download (`commander-<version>-universal-apple-darwin.dmg`) runs natively on both Apple Silicon and Intel Macs; the per-chip downloads stay, and self-update keeps using them.
- macOS: Files > Remove quarantine clears the "downloaded from the internet" flag from the selected files (optionally including subfolders; never follows links).
- macOS: Find Files (Alt+F7) can use the Spotlight index for file names (opt-in checkbox; text inside files is still checked by reading them; results say "may be incomplete" because Spotlight skips hidden folders, app bundles and very new files).
- Windows: copy/move with administrator rights refuses links and junctions inside the folders it works on, keeps files that changed during a move instead of deleting them, and keeps alternate data streams.
- Fewer freezes: creating/removing folders, starting programs, the lister preview, Finder aliases, tags and selection files no longer block the window on a slow or hung drive.
- Fix: the plugin registry window no longer traps the Tab key.

### Plugins
- s3 0.4.12 / gcs 0.1.5: a folder move stops safely if the listing returns a key outside the folder; a UTF-8 BOM in ~/.aws/credentials or config no longer hides the first profile.
- gdrive 0.1.4 / onedrive 0.1.6: share one sign-in and account module (no behaviour change).
- office 0.1.3, proxmox 0.1.5, sftp 0.2.11, smb 0.1.11, vault 0.1.4, vcenter 0.1.6, videopreview 0.1.3, vmware-vms-disk 0.2.7: shared helper code (no behaviour change).

## v0.0.73

### App
- macOS: Quick Look (Cmd+Opt+Y) previews the selected files; Finder tags can be viewed and edited.
- macOS: copy, move and delete with administrator rights (asks for your password; Commander itself stays unprivileged).
- macOS: much faster folder listing on big folders (one bulk call instead of one per file); Keychain can hold the vault's device key; video preview plugin works on macOS.
- Copying: "not enough free space" stops the copy early with a clear message (how much more is needed) instead of failing file by file; a copy never writes through a symlink at the destination; failures in a batch are reported per file.
- Google Cloud Storage: when your gcloud sign-in has expired, Commander offers "Sign in" and runs `gcloud auth login` for you.

### Plugins
- s3 0.4.11 / gcs 0.1.4: interrupted big uploads resume where they stopped (kept for 3 days); F8 on a folder deletes in bulk (like `aws s3 rm --recursive`); a folder move continues past failed files and reports them, and stops after 20 outage failures in a row; extra checks so a lost "upload complete" answer can never lose or duplicate data; faster checksums; gcloud sign-in prompt.
- system 0.2.4: macOS support.
- vault 0.1.3: optional macOS Keychain binding (a recovery key still opens the vault on a new Mac).
- videopreview 0.1.2: macOS support (AVKit).
- adb 0.1.5, docker 0.1.6, ftp 0.2.8, ftps 0.2.6, gdrive 0.1.3, onedrive 0.1.5, proxmox 0.1.4, registry 0.1.4, sevenzip 0.1.7, sftp 0.2.10, smb 0.1.10, vcenter 0.1.5, vmware-vms-disk 0.2.6, wsl 0.1.5: rebuilt for the new folder-delete and rename-progress host features.

## v0.0.72

### App
- macOS/Linux: the command line finds programs set up in your shell profile (`code .`, nvm, pyenv, ~/bin) even when Commander is started from Finder, the Dock or a desktop launcher; F4 editor and "open with" too. A command that fails now shows its error in the panel instead of nothing.
- gs:// / s3:// connection list: F8 / Del deletes a saved Google Cloud Storage connection (after a confirm; never touches buckets or files). S3 connections live in ~/.aws and are edited there.

### Plugins
- gcs 0.1.3 / s3 0.4.10: new Bucket field in the connection form, so accounts that can only see some buckets work (no project needed; "(unset)" handled). Opening a bucket only needs permission to list it. gcloud is found however it was installed (Homebrew, Google's installer, a folder added in ~/.zshrc), and gcloud update notices no longer break sign-in.

## v0.0.71

### App
- Moves to another drive are crash-safe: each copy is flushed to disk (in batches) before its source is deleted, and only sources whose copy matches are deleted; files added or changed during the move are kept and reported. macOS also flushes the drive's write cache before deleting sources.
- Copies and downloads land under a temporary name and are renamed into place only when complete, so a crash never leaves a half-written file under the real name.
- Big folders are faster: sort, quick filter, search and select-by-mask use all cores; re-sorting 500,000 files no longer freezes the window (about 20 ms instead of up to 0.25 s); Linux/macOS listings stat in parallel.
- macOS: names with accents typed one way match names stored the other way (NFC/NFD) in rename conflicts, copy clashes, compare and select same name.
- Stability: fixes for crashes on malformed tar/MP4/documents, a crash notice on the next start, path bar no longer hangs on a dead network drive, Windows shell icons on one thread.
- Fixes: uninstalling a plugin no longer removes a library another plugin still uses; the queue strip stays clickable over dialogs.

### Plugins
- gcs 0.1.2: sign in with your Google account (`gcloud auth login`), no access key or secret needed; the default for new connections. The token stays in memory only.
- s3 0.4.9 / gcs 0.1.2: no-data-loss checks on every transfer (Content-MD5 on upload, size confirmed after copy, download checksum verified), smarter retries (Retry-After, SlowDown, adaptive request limit), streaming folder move with parallel batch deletes, F5 within a connection copies server-side, KMS and tags kept on copies over 5 GiB.

## v0.0.70

### App
- macOS: in-app update. Help › Check for updates › Update now downloads the notarized dmg, checks it against the signed update.json, then checks the copy that will run (Developer ID of the same team, Gatekeeper, bundle id, newer version), swaps it in atomically and restarts. Runs only from a signed Commander.app in a writable folder; otherwise it offers the download.
- Signed updates: update.json is now signed with the release key, so Update now works on Windows and Linux too (first time).
- SFTP: connections can be saved without a password; Commander asks for it on connect and keeps it only in memory.
- Plugin rename/move can be cancelled (Esc / queue Cancel) and the app exits promptly during one; connections close off the UI thread.

### Plugins
- s3 0.4.8 / gcs 0.1.1: moving or renaming a folder copies server-side in parallel (Files at once setting) and deletes in batches, like `aws s3 mv` (2000 objects: 25 s → 1 s), and can be cancelled. A failed or cancelled move now leaves a partial move (as the aws cli does); the error lists how many objects moved and which were not. A copy is never counted done unless S3 confirmed it. Objects over 5 GiB move with multipart copy and keep their metadata.
- sftp 0.2.9: connect without a saved password (password / keyboard-interactive prompt).

## v0.0.69

### App
More macOS, plus fixes for every OS.
- macOS: Disks dialog lists your drives with Eject and Unmount (menu: Disks...).
- macOS: right-click Open with (your apps, default first) and Reveal in Finder.
- macOS: a folder macOS won't let Commander read (Desktop, Documents, Downloads, iCloud, ...)
  explains why and offers an "Open Privacy settings" button.
- macOS: iCloud files that aren't downloaded are dimmed, and Commander never downloads them by
  accident (quick view, thumbnails, content search, duplicates and archive search skip them).
- Names with accents match however they are stored (Finder stores "Café" decomposed): quick
  search, Alt+F7, sorting, compare dirs and sync. Sync never pairs two such twins in one folder.
- macOS: new installs keep settings in ~/Library/Application Support/commander (an existing
  ~/.config/commander keeps being used). Plugins follow the same folder.
- macOS: window position is restored only onto a screen that exists.
- Shortcuts with punctuation (Cmd+, Cmd+[ ...) work on non-US keyboard layouts.
- Quick search: Cmd+Backspace clears the search.
- New connection form for Google Cloud Storage (gs://).

### Plugins
- gcs 0.1.0 (new): Google Cloud Storage as gs://. Works like S3: New connection (HMAC key from
  Cloud Storage > Settings > Interoperability), parallel downloads, multipart uploads. Needs
  Commander 0.0.69. Installing it also installs the s3 plugin it runs on.
- s3 0.4.7: serves gs:// too; settings folder follows the app on macOS.
- sevenzip 0.1.6: finds 7-Zip from Homebrew or MacPorts on macOS (7zz, then 7z, then 7za).
- ftp 0.2.7, sftp 0.2.8, smb 0.1.9, gdrive 0.1.2, onedrive 0.1.4, proxmox 0.1.3, vault 0.1.2,
  vcenter 0.1.4, vmware 0.2.5: settings folder follows the app on macOS.

## v0.0.68

### App
macOS release: Commander now behaves like a Mac app.
- Launching from Finder or the Dock finds Homebrew tools (docker, adb, 7zz, the F9 terminal):
  the PATH from /etc/paths and Homebrew is added at startup.
- Copies keep Finder metadata: tags, comments, quarantine, resource forks, permissions (ACLs)
  and the creation date. Copies on the same APFS disk are instant (clones). Locked files and
  files with access rules still copy and replace correctly.
- Delete (F8) moves to the Trash through macOS itself, without the Finder permission prompt,
  and Ctrl+Z puts items back from the Trash.
- Copy and paste files with Finder (Cmd+C / Cmd+V, and Cut).
- Drops from Finder land on the panel and row under the pointer, on Retina screens and with
  several monitors.
- Mac menu bar: About, Settings (Cmd+,), Check for Updates, Hide, Quit, Window menu. Quit from
  the menu or the Dock asks about unsaved work like the close button, and brings a hidden or
  minimized window back first.
- Open folders in Commander from Finder (Open With) or by dropping them on the Dock icon.
- Mac shortcuts: Cmd+, Settings, Cmd+Backspace Delete, Cmd+Shift+. show hidden files,
  Cmd+Shift+G go to folder, Cmd+[ / Cmd+] back and forward.
- Enter on an app (.app) launches it; Cmd+PgDn or Show Package Contents browses inside.
  Finder aliases open their target.
- Real Finder file icons (folders on network drives use a generic icon so a slow share never
  stalls the panel).
- Files macOS marks hidden (like ~/Library) follow the show-hidden setting. The Attributes
  dialog can set Hidden and Locked, and deleting or renaming a locked file says how to unlock it.

## v0.0.67

### App
- Folder sizes (Space, Alt+Shift+Enter, Calculate Occupied Space) no longer get stuck: a folder
  whose size could not be read (for example on a hung SFTP connection) used to hold up every
  later size request in that panel, even of local folders, and Esc did not help.
- A copy that skips or fails thousands of files no longer fills the screen with their names:
  Details shows the first five and "and N more", with the full list in a section you can open
  and scroll. The operation log still records every file.
- macOS: drag files from a panel to other apps (Chrome upload areas, Finder, Mail). A drag
  copies; hold Shift to move.

### Plugins
- sftp 0.2.7: copies are much faster. Many files are copied at once (16 by default: Options >
  Plugins > sftp > Settings > Files at once) and large files stream faster. In a test against
  a local SSH server with a 20 ms delay, 1500 small files downloaded in 7.7 s (before: 111 s;
  OpenSSH sftp: 145 s) and 4 x 100 MB in 2.2 s (before: 10.4 s).
- ftp 0.2.6, ftps 0.2.5, smb 0.1.8, onedrive 0.1.3, gdrive 0.1.1, docker 0.1.5, adb 0.1.4,
  wsl 0.1.4, vcenter 0.1.3: copy several files at once (new "Files at once" setting in each
  plugin's Settings). FTP reuses signed-in connections instead of signing in for every file,
  and when the server limits connections, files wait for a free one instead of failing.
  vCenter signs in again only once when its session expires during a copy.

## v0.0.66

### App
- The public repository is now github.com/tantanu1/top-commander; update checks and download
  links use the new address (the old one redirects).

### Plugins
- gdrive 0.1.0 (new): Google Drive as a drive, `gdrive://<account>/path`. Sign in with your
  Google account in the browser (needs your own free Google Cloud "Desktop app" OAuth client:
  Options > Plugins > gdrive > Settings, see the plugin docs). Each account shows My Drive,
  Shared with me and Shared drives. Browse, copy (including server-side copy inside Drive),
  move, rename, new folder, delete to trash, properties; large uploads resume after a broken
  connection and downloads pick up where they stopped. Google Docs, Sheets and Slides appear
  as link files that open in the browser.

## v0.0.65

### App
- F5/F6 to or from a plugin location starts at once and no longer looks stuck: copying begins
  after the first folder listing (the rest is listed as the copy goes, totals grow as it does),
  and many selected items are looked up together instead of one after the other. Merging into
  an existing plugin folder lists it once instead of checking every file on its own.
- Plugins with a "Files at once" setting (s3) copy that many files at the same time when every
  plugin side of the copy has it; others (e.g. FTP to S3) keep Options > Copy/Delete's count.
- In such a copy, one selected item that is missing or unreadable now fails alone; the rest is
  still copied.

### Plugins
- s3 0.4.6: copies of many files are far faster (32 files at once by default: Options > Plugins >
  s3 > Settings > Files at once, 1 to 64). In a test against a local S3 server with a 20 ms
  delay per request, 1500 small files downloaded in 1.5 s and uploaded in 3.8 s, against 7 s and
  9 s for `aws s3 cp --recursive`; 4 x 100 MB downloaded in 0.4 s (aws: 2.2 s). Uploads need one
  check request per file instead of three. Parallel ranges / parts of large files share one
  512 MiB buffer budget: when it is used up, further downloads stream with a single request and
  uploads send one part at a time.

## v0.0.64

### App
- macOS: shortcuts are Mac-native. Every Ctrl shortcut is Cmd (⌘), Alt is Option (⌥), and menus,
  the F-key bar, help and Options > Keyboard show ⌘/⌥/⇧. TC keys that macOS keeps for itself
  moved: Quick view Cmd+Y (was Ctrl+Q: quits), separate quick view Cmd+Shift+Y, multi-rename
  Cmd+Shift+M (Cmd+M minimizes), next/previous tab Cmd+Option+Right/Left (Cmd+Tab switches
  apps), sort by date Cmd+Option+Shift+F5 (Cmd+F5 is VoiceOver). Option hotkeys no longer also
  type their character (Option+F = "ƒ"). Saved keys.toml bindings keep working ("C+X" = Cmd+X).
  Windows and Linux are unchanged.
- F9 opens a terminal in the active panel's folder (cmd on Windows, Terminal on macOS, your
  desktop's terminal on Linux). Pick another in Options > Edit/View > Terminal (program and
  parameters, %1 = the folder; Windows Terminal: `wt -d %1`). The main menu stays on F10; a key
  you set yourself for F9 wins.
- macOS: Hidden paths in Options also hides `/Volumes` entries from the drive row (e.g. a
  still-mounted Commander .dmg).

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
