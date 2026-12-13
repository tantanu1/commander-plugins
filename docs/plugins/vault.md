# Vault

Encrypted folders you browse like any panel: **`vault://<name>`**. File names, sizes, the
folder tree and contents are all encrypted on disk (XChaCha20-Poly1305, a random key per file);
plaintext only ever lives in locked memory, never on disk. Windows, Linux and macOS,
Commander 0.0.62 or newer. Official plugin.

## Use

- **Vault** in the drive list (or `vault://`) lists your vaults; locked ones show a padlock.
  Enter one and type its passphrase to unlock it.
- **`<New vault>`** (first row) or **Commands > Vault > New vault...** creates one: a folder
  `<name>.cvault` where you choose. On Windows with a TPM it is bound to this PC by default
  (a copy of the folder is useless elsewhere without the recovery key).
- The **recovery key** is shown once at creation: write it down. **Forgot passphrase?** on the
  unlock prompt (or the Recover action) sets a new passphrase with it.
- Copy, move, rename, delete, F3 / F4 inside a vault work like on any drive.
- Right-click / Commands > Vault: **Lock**, **Change passphrase**, **Export backup** (one
  encrypted `.cvbak` file with its own password), **Import backup**, **Add existing vault**,
  **Properties**, **Show vault folder**, **Remove from list** (files stay), **Delete vault**
  (type the name to confirm; deleted for good).

## Auto-lock

All vaults lock (keys wiped from memory, vault panels and viewers closed) on: manual Lock,
**screen lock**, **sleep / hibernate**, **exit**, and after **60 minutes** without vault use
(Options > Plugins > Vault: 1 to 1440 minutes).

## Limits

- Protects files at rest: a stolen laptop, a copied vault folder. It cannot protect against
  malware running as you while a vault is unlocked.
- Rolling the whole vault folder back to an older copy is not detected.
- Files you copy out of a vault (F5 to a normal folder) are plain files there.
- TPM binding: Windows only. Linux and macOS: passphrase only.
