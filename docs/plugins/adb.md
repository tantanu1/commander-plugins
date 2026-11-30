# Android (ADB)

Browse **and change** the files on your connected Android devices like a local folder: view, copy
in and out, edit, rename, create folders, delete.

## How to use

- Type `adb://` in the path bar, or click the **adb** drive button (drive bar, Alt+F1 / Alt+F2):
  one folder per connected device (`adb devices -l`, state `device`; a `:` in a serial shows as
  `_`).
- `adb://<serial>/sdcard/Download` browses the device from `/`. F3 / F4 / F5 / F6 / F7 / F8 work as
  on disk (where the device allows it: `/sdcard` is writable, most of `/` is not).

## Requirements

- `adb` (Android SDK platform-tools): found on PATH, then in `ANDROID_HOME` /
  `ANDROID_SDK_ROOT` `platform-tools`, then `%LOCALAPPDATA%\Android\Sdk\platform-tools`. Missing
  adb or no device = a clear "not found" message with a hint.
- USB debugging enabled and this computer authorized on the device.

## How it works and limits

- Every operation is one `adb` run (no console window); paths reach the device shell
  single-quoted, so spaces, quotes and Unicode names work.
- Read streams the file (`exec-out cat`); write copies to a local temp file, `adb push`es it to
  `<target>.cmdr-part` and renames it over the target (never overwriting an existing `.cmdr-part`
  of yours). Cancelling during the final push stops it and removes the `.cmdr-part`.
- Rename never replaces an existing target. Names with line breaks are skipped.
- Up to Commander v0.0.36 this plugin was built into the app; from v0.0.37 it is installed like
  any other plugin.
