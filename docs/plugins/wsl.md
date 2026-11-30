# WSL

Browse **and change** the files of your WSL (Windows Subsystem for Linux) distros like a local
folder: view, copy in and out, edit, rename, create folders, delete. Windows only.

## How to use

- Type `wsl://` in the path bar, or click the **wsl** drive button (drive bar, Alt+F1 / Alt+F2):
  one folder per installed distro (`wsl.exe -l -q`, no console window).
- `wsl://Ubuntu/etc` is `\\wsl.localhost\Ubuntu\etc`: F3 / F4 / F5 / F6 / F7 / F8 work as on disk.
- The distro list itself is read-only.

## Requirements

- Windows 10/11 with WSL and at least one distro. No WSL / no distro = a clear "no WSL distros
  installed" message.

## How it works and limits

- Every operation goes through the `\\wsl.localhost` share (WSL's 9P server) with normal file
  calls. A distro that is not running is started by Windows on first access (slow once).
- Uploads go to `<name>.cmdr-part` first and are renamed over the target when complete; a
  cancelled or failed upload leaves nothing (an existing `.cmdr-part` of yours is never
  overwritten).
- Links show as links (their target's type); dot-files are hidden like on disk.
- Up to Commander v0.0.36 this plugin was built into the app; from v0.0.37 it is installed like
  any other plugin.
