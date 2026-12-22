#!/usr/bin/env bash
# Release packaging of the plugins repo (.github/workflows/release.yml). Source of truth:
# packaging/plugins-repo/package.sh in the Commander repo (tools/export_plugins.sh copies it).
# From the repo root, after `cargo build --release --locked --target <target>`, (for Windows
# targets) `bash scripts/fetch-libvlc.sh <target> <dir>` (the videopreview plugin bundles libVLC)
# and `bash scripts/fetch-pdfcraft.sh <target> <dir2>` (the pdfcraft plugin bundles PdfCraft on
# Windows and Linux; macOS: plugin.toml only):
#   LIBVLC_DIR=<dir> PDFCRAFT_DIR=<dir2> bash scripts/package.sh <target> <version> <out dir>
# Writes to <out dir>:
#   (only plugins whose plugin.toml has a library for <target>'s OS, or no [entry] at all:
#   an editor plugin like pdfcraft has no code and ships everywhere)
#   <id>-<plugin version>-<target>.zip      ONE plugin: <id>/{plugin.toml, library, README.md};
#                                           a plugin using another's library also gets that
#                                           plugin's folder (ftps -> ftp/), so it installs alone
#   commander-plugins-<version>-<target>.zip  every plugin (not in the registry: no size cap)
# A one-plugin zip over 128 MiB fails packaging: the registry's ZIP_MAX (core/src/registry.rs);
# a host rejects the whole index if any entry is bigger.
# each with INSTALL-PLUGINS.md, LICENSE.txt (MIT) + THIRD-PARTY-NOTICES.txt at the root. This
# is the layout Commander's zip install (drop on a panel, Options > Plugins, registry) and a
# plain unzip into the user plugin folder expect: one `<id>/plugin.toml` folder per plugin.
set -euo pipefail
t=${1:?usage: package.sh <target> <version> <out dir>} v=${2:?version} out=${3:?out dir}
PLUGINS="s3 gcs ftp ftps sftp smb sevenzip vmware wsl docker sys reg adb videopreview proxmox vcenter pdfview pdfcraft onedrive gdrive office vault" # folders under plugins/ (abi: shared crate)
libs=${CARGO_TARGET_DIR:-target}/$t/release
case $t in *windows*) os=windows ;; *apple*) os=macos ;; *) os=linux ;; esac
mkdir -p "$out"
out=$(cd "$out" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# `key = "value"` (first match) of a toml file.
key() { sed -n "s/^$1 = \"\(.*\)\"/\1/p" "$2" | head -1; }

# Source folder of plugin id $1 (vmware-vms-disk -> vmware).
src_of() {
  local s
  for s in $PLUGINS; do
    if [ "$(key id "plugins/$s/plugin.toml")" = "$1" ]; then echo "$s"; return; fi
  done
  echo "no plugin with id $1" >&2
  return 1
}

# No [entry] section: a plugin without code (kind editor).
codeless() { ! grep -q '^\[entry\]' "plugins/$1/plugin.toml"; }

# stage <src folder> <dir>: <dir>/<id>/{plugin.toml, README.md, library}.
stage() {
  local m=plugins/$1/plugin.toml id lib owner src
  id=$(key id "$m")
  lib=$(key "$os" "$m")
  codeless "$1" || [ -n "$lib" ] || { echo "$m: no $os library" >&2; return 1; }
  mkdir -p "$2/$id"
  cp "$m" "$2/$id/"
  cp "docs/plugins/$id.md" "$2/$id/README.md"
  case $lib in
    "") ;; # no code
    ../*/*) # library of another plugin (ftps: ../ftp/<lib>): ship that plugin too
      owner=${lib#../}
      owner=${owner%%/*}
      src=$(src_of "$owner") || return 1
      stage "$src" "$2" ;;
    */*) echo "$m: unsupported library path $lib" >&2; return 1 ;;
    *) cp "$libs/$lib" "$2/$id/" ;;
  esac
  if [ "$id" = videopreview ] && [ "$os" = windows ]; then
    # Bundled libVLC (LGPL-2.1+, separate replaceable DLLs) from scripts/fetch-libvlc.sh,
    # with its license text, notice (source offer) and per-module license table.
    [ -f "${LIBVLC_DIR:-}/libvlc/libvlc.dll" ] || { echo "videopreview: set LIBVLC_DIR (scripts/fetch-libvlc.sh)" >&2; return 1; }
    cp -R "$LIBVLC_DIR/libvlc" "$2/$id/"
    cp plugins/videopreview/COPYING.LIB plugins/videopreview/NOTICE.txt plugins/videopreview/LIBVLC-LICENSES.md "$2/$id/"
  fi
  if [ "$id" = pdfcraft ] && [ "$os" != macos ]; then
    # Bundled official PdfCraft build (MIT OR Apache-2.0, its licenses + NOTICE inside) from
    # scripts/fetch-pdfcraft.sh: the manifest's %PLUGIN%/pdfcraft/... candidates.
    [ -d "${PDFCRAFT_DIR:-}/pdfcraft" ] || { echo "pdfcraft: set PDFCRAFT_DIR (scripts/fetch-pdfcraft.sh)" >&2; return 1; }
    cp -R "$PDFCRAFT_DIR/pdfcraft" "$2/$id/"
  fi
  # pdfview: BSD notices of the fonts / CMaps compiled into it (hayro's embedded assets).
  if [ "$id" = pdfview ]; then cp plugins/pdfview/NOTICE.txt "$2/$id/"; fi
  # office: the Ubuntu Font Licence of its compiled-in fallback font.
  if [ "$id" = office ]; then cp plugins/office/NOTICE.txt "$2/$id/"; fi
}

# pack <dir> <zip>: guide + license files, then zip the contents of <dir> ('/'-separated relative names).
pack() {
  cp LICENSE "$1/LICENSE.txt"
  cp THIRD-PARTY-NOTICES.txt "$1/"
  cp docs/INSTALL-PLUGINS.md "$1/"
  rm -f "$2"
  if command -v zip >/dev/null; then
    (cd "$1" && zip -qrX "$2" .)
  elif command -v 7z >/dev/null; then
    (cd "$1" && 7z a -tzip "$2" . >/dev/null)
  else
    local py
    for py in python3 python; do "$py" -c '' 2>/dev/null && break; done
    (cd "$1" && "$py" -m zipfile -c "$2" ./*)
  fi
  echo "$(basename "$2")"
}

# Plugins with a library for this OS: a Windows-only one (wsl, reg) has no linux/macos [entry]
# key and is skipped there (it still builds everywhere).
here=""
for s in $PLUGINS; do
  if [ -n "$(key "$os" "plugins/$s/plugin.toml")" ] || codeless "$s"; then here="$here $s"; fi
done

for s in $here; do
  m=plugins/$s/plugin.toml
  id=$(key id "$m")
  stage "$s" "$work/$id"
  z=$out/$id-$(key version "$m")-$t.zip
  pack "$work/$id" "$z"
  size=$(wc -c <"$z")
  if [ "$size" -gt $((128 << 20)) ]; then
    echo "$(basename "$z"): $size bytes, over the registry's 128 MiB cap (ZIP_MAX)" >&2
    exit 1
  fi
done
all=$work/.bundle # never a plugin id (ids never start with '.')
for s in $here; do stage "$s" "$all"; done
pack "$all" "$out/commander-plugins-$v-$t.zip"
