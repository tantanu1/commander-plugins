# System (processes, services, programs)

Total Commander-style process, service and uninstaller panels: `sys://` shows them as folders,
each item a text report. Windows, Linux and macOS (services and programs: Windows and macOS).

## How to use

- Type `sys://` in the path bar, or click the **sys** drive button (drive bar, Alt+F1 / Alt+F2).
- `processes`: one file per process, `<name> (<pid>)`, size = memory in use. F3 shows its report
  (pid, parent, program, command line on Linux/macOS, memory, threads on Windows). **F8
  terminates** the process (after the normal delete confirmation). Pid 0/4, Commander itself and
  critical system processes (csrss, lsass, ..., pid 1 on Linux/macOS) are refused.
- `services` (Windows): `<display name> [<name>]`; the report shows status, start type, program
  and description. F8 stops a running service or starts a stopped one (needs administrator).
- `services` (macOS): launchd jobs, `<label> [gui]` (your agents) or `<label> [system]`
  (daemons); the report shows status, pid / last exit, plist and program. **F8 starts a stopped
  job (`launchctl kickstart`) or stops a running one (SIGTERM; jobs marked KeepAlive restart).**
  System daemons need administrator: Commander shows the `sudo launchctl ...` command instead.
- `programs` (macOS): apps in /Applications, ~/Applications and
  /System/Applications with version and bundle id. **F8 moves the app to the Trash** (never
  deletes it; apps of macOS itself are refused).
- `programs` (Windows): installed programs, `<name> <version>`; the report shows publisher,
  version, location, uninstall command and size. **F8 runs the program's uninstaller** (after the
  normal confirmation).

## Requirements: Commander 0.0.37 or newer

Older Commander versions don't know that F8 here is an action, so this plugin refuses to load
there (Options > Plugins shows it as not loaded). Update Commander first.

## Safety

- F8 here is an action, not a delete: Commander never uses it to finish a move. F6 (move) out of
  `sys://` is refused (F5 copies the reports), and F8 on a folder is refused (select the items).
- Nothing else can be changed: no copy into `sys://`, no rename, no new folders.

## Limits

- No live refresh: press Ctrl+R to reread.
- Windows does not show other processes' command lines (yet).
- Up to Commander v0.0.36 this plugin was built into the app; from v0.0.37 it is installed like
  any other plugin.
