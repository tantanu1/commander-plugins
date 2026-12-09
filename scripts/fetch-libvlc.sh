#!/usr/bin/env bash
# libVLC for the videopreview plugin's release zips (Windows targets only): downloads the OFFICIAL VLC
# Windows zip of a pinned version from download.videolan.org, checks its pinned SHA-256, and
# extracts only plugins/videopreview/libvlc-files.txt (libvlc.dll, libvlccore.dll and the LGPL-2.1+
# modules local playback needs; per-module licenses: plugins/videopreview/LIBVLC-LICENSES.md).
# Source of truth: packaging/plugins-repo/fetch-libvlc.sh in the Commander repo
# (tools/export_plugins.sh copies it to scripts/). Run from the repo root:
#   bash scripts/fetch-libvlc.sh <target> <out dir>      -> <out dir>/libvlc/...
# Other targets: nothing to do (exit 0). Bumping VLC: change VER and both SHA256 values (from
# the .sha256 files next to the zips), re-check LIBVLC-LICENSES.md and NOTICE.
set -euo pipefail
t=${1:?usage: fetch-libvlc.sh <target> <out dir>} out=${2:?out dir}
VER=3.0.24
case $t in
  x86_64-pc-windows-msvc)
    dir=win64 sha=fcf30850371ad10c9373cc4f0f4501e7dee49e3e9ae9f20c72fb2661a1ca6323 ;;
  aarch64-pc-windows-msvc)
    dir=winarm64 sha=f096226211f67f8e06e50cd0d6a948d842db128ff22a676dc1ca1cc6114baba5 ;;
  *) echo "fetch-libvlc: $t: no libVLC bundle (Windows targets only)"; exit 0 ;;
esac
zip=vlc-$VER-$dir.zip
url=https://download.videolan.org/pub/videolan/vlc/$VER/$dir/$zip
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl -fsSL --retry 3 -o "$work/$zip" "$url"
echo "$sha  $work/$zip" | sha256sum -c -
list=$(tr -d '\r' < plugins/videopreview/libvlc-files.txt | grep -v '^#' | sed '/^$/d')
mkdir -p "$out/libvlc"
# Some GitHub Windows runner images lack unzip: Python's zipfile does the same two jobs.
if command -v unzip >/dev/null; then
  zlist() { unzip -Z1 "$1"; }
  zget() { local z=$1 d=$2; shift 2; unzip -q "$z" "$@" -d "$d"; }
else
  py=$(command -v python3 || command -v python)
  zlist() { "$py" -c 'import sys, zipfile; print(*zipfile.ZipFile(sys.argv[1]).namelist(), sep=chr(10))' "$1" | tr -d '\015'; }
  zget() { "$py" -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2], sys.argv[3:])' "$@"; }
fi
have=$(zlist "$work/$zip")
names=()
for f in $list; do
  if grep -qxF "vlc-$VER/$f" <<<"$have"; then names+=("vlc-$VER/$f")
  elif [[ $f == plugins/* ]]; then echo "fetch-libvlc: $dir has no $f (skipped: e.g. x86-only SSE2 module)"
  else echo "fetch-libvlc: $zip has no $f" >&2; exit 1
  fi
done
zget "$work/$zip" "$work/x" "${names[@]}"
cp -R "$work/x/vlc-$VER/." "$out/libvlc/"
echo "libVLC $VER ($dir): $(find "$out/libvlc" -type f | wc -l) files, $(du -sh "$out/libvlc" | cut -f1)"
