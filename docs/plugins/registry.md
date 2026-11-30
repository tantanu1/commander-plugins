# Windows Registry

The Windows Registry as a panel: keys are folders, values are text files. View, edit, copy,
create and rename keys and values. Windows only.

## How to use

- Type `reg://` in the path bar, or click the **reg** drive button (drive bar, Alt+F1 / Alt+F2):
  the 5 hives. `reg://HKEY_CURRENT_USER/Software/X` is the key `HKCU\Software\X`.
- A key's date is its last write time. A value's content is its data as text:
  - `REG_SZ` / `REG_EXPAND_SZ`: the string; `REG_MULTI_SZ`: one string per line;
  - `REG_DWORD` / `REG_QWORD`: `42 (0x2a)`;
  - other types: a hex dump (16 bytes per line);
  - after a first line `#reg:<type>` (`#reg:REG_DWORD`; unknown types `#reg:0x1234`).
- F4 edits a value. Saving: a `#reg:` first line sets the type (so copying reg -> reg, or a backup
  copied back, is lossless), else the value keeps its type, else it becomes `REG_SZ`. Numbers may
  be `42`, `0x2a` or `42 (0x2a)`. Text that doesn't fit the type is refused and nothing is
  written.
- F7 creates a key; Shift+F6 renames a key or value (never replacing an existing one).

## Names

- The default value is shown as `(Default)`.
- Characters a file name can't hold (`/ \ : * ? " < > |`, control characters), `%`, and a value
  literally named `(Default)`, `.` or `..` are shown `%XX`-encoded (`%28Default)`, `%2E`).

## Requirements: Commander 0.0.37 or newer

Older Commander versions don't know that F8 here is an action, so this plugin refuses to load
there (Options > Plugins shows it as not loaded). Update Commander first.

## Safety

- F8 deletes a value, or an **empty** key only. F8 on a key folder is refused (it never deletes a
  key tree), and F6 (move) out of `reg://` is refused (copy only). Hive roots and top-level keys
  like `HKCU\Software` are never deleted.
- Without administrator rights, writes to `HKEY_LOCAL_MACHINE` fail with "access denied".
- Up to Commander v0.0.36 this plugin was built into the app; from v0.0.37 it is installed like
  any other plugin.
