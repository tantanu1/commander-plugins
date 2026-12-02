#!/usr/bin/env bash
# LGPL corresponding source of the libVLC bundled with the videopreview plugin: downloads every
# tarball in plugins/videopreview/libvlc-sources.txt (VLC 3.0.24 + each contrib library linked
# into a bundled DLL; url, else the mirror), checks its pinned hash, and writes it as
# <out dir>/videopreview-src-<file>. The release workflow attaches these next to the zips.
# Source of truth: packaging/plugins-repo/fetch-libvlc-sources.sh in the Commander repo
# (tools/export_plugins.sh copies it to scripts/). Run from the repo root:
#   bash scripts/fetch-libvlc-sources.sh <out dir>
set -euo pipefail
out=${1:?usage: fetch-libvlc-sources.sh <out dir>}
mkdir -p "$out"
n=0
while IFS='|' read -r name version license file hash url mirror; do
  case $name in ''|'#'*) continue ;; esac
  dst=$out/videopreview-src-$file
  alg=${hash%%:*} sum=${hash#*:}
  ok=
  for u in "$url" "$mirror"; do
    [ -n "$u" ] || continue
    if curl -fsSL --retry 3 -o "$dst" "$u" && echo "$sum  $dst" | "${alg}sum" -c --quiet -; then
      ok=1; break
    fi
    echo "fetch-libvlc-sources: $name $version: $u failed or hash mismatch" >&2
  done
  [ -n "$ok" ] || { rm -f "$dst"; echo "fetch-libvlc-sources: no good copy of $file" >&2; exit 1; }
  n=$((n + 1))
  echo "$name $version ($license): $(basename "$dst")"
done < <(tr -d '\r' < plugins/videopreview/libvlc-sources.txt)
echo "fetch-libvlc-sources: $n tarballs, $(du -sh "$out" | cut -f1)"
