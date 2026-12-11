#!/usr/bin/env bash
# PdfCraft for the pdfcraft plugin's release zips: downloads the OFFICIAL PdfCraft build
# (https://github.com/storytold/pdfcraft, MIT OR Apache-2.0) of a pinned version for <target>,
# checks its pinned SHA-256 and unpacks it, unmodified, into <out dir>/pdfcraft/ (minus
# pdfcraft-cli, which F4 never starts, and Windows' portable.txt, so PdfCraft keeps its settings
# in the per-user folders, not in the plugin folder an upgrade replaces). Its LICENSE-MIT,
# LICENSE-APACHE, NOTICE and font/model licenses ship inside the build and stay with it.
# Source of truth: packaging/plugins-repo/fetch-pdfcraft.sh in the Commander repo
# (tools/export_plugins.sh copies it to scripts/). Run from the repo root:
#   bash scripts/fetch-pdfcraft.sh <target> <out dir>      -> <out dir>/pdfcraft/...
# Windows: pdfcraft/pdfcraft.exe; Linux: pdfcraft/bin/pdfcraft. macOS: nothing (exit 0, no
# folder; package.sh then ships plugin.toml only): the only macOS build is a ~470 MB universal
# app whose zip would exceed the registry's 128 MiB cap, and thinning it would modify its
# signed binary, so macOS users install PdfCraft themselves.
# Bumping PdfCraft: change VER and every SHA256 (the release's SHA256SUMS.txt; check it against
# your own download), re-check the in-archive paths above (plugins/pdfcraft/plugin.toml).
set -euo pipefail
t=${1:?usage: fetch-pdfcraft.sh <target> <out dir>} out=${2:?out dir}
VER=0.23.2
case $t in
  x86_64-pc-windows-msvc)
    asset=windows-x64-portable.zip sha=8ff837be2c27953da6e22eea943915e491352eb0c7e70440850d88712ab17f4d ;;
  aarch64-pc-windows-msvc)
    asset=windows-arm64-portable.zip sha=2f9ee816657e644263559555e1b60e68d211f1792ff44b9733aadda7d9430162 ;;
  x86_64-unknown-linux-gnu)
    asset=linux-x86_64.tar.gz sha=82285d45bd9ca450ac4531328d45bb25f1a6063ce9a8ef3e80ca76578ea4857e ;;
  aarch64-unknown-linux-gnu)
    asset=linux-aarch64.tar.gz sha=77a7de0e073891b60b47f114aca292762fcd98e78b4cdb4eb06fa742284ef5f3 ;;
  *-apple-darwin)
    echo "fetch-pdfcraft: $t: not bundled on macOS (installed PdfCraft is used)"; exit 0 ;;
  *) echo "fetch-pdfcraft: $t: no PdfCraft build for this target" >&2; exit 1 ;;
esac
file=pdfcraft-$VER-$asset
url=https://github.com/storytold/pdfcraft/releases/download/v$VER/$file
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl -fsSL --retry 3 -o "$work/$file" "$url"
if command -v sha256sum >/dev/null; then echo "$sha  $work/$file" | sha256sum -c -
else echo "$sha  $work/$file" | shasum -a 256 -c -; fi
dst=$out/pdfcraft
rm -rf "$dst"
mkdir -p "$dst"
case $asset in # zip / tarball: one top folder named like the file
  *.zip)
    top=pdfcraft-$VER-${asset%.zip}
    # Some GitHub Windows runner images lack unzip: Python's zipfile does the same job.
    if command -v unzip >/dev/null; then unzip -q "$work/$file" -d "$work/x"
    else
      py=$(command -v python3 || command -v python)
      "$py" -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' "$work/$file" "$work/x"
    fi
    rm -f "$work/x/$top/pdfcraft-cli.exe" "$work/x/$top/portable.txt"
    [ -f "$work/x/$top/pdfcraft.exe" ] || { echo "fetch-pdfcraft: $file has no $top/pdfcraft.exe" >&2; exit 1; }
    cp -R "$work/x/$top/." "$dst/" ;;
  *.tar.gz)
    top=pdfcraft-$VER-${asset%.tar.gz}
    mkdir -p "$work/x"
    tar -xzf "$work/$file" -C "$work/x"
    rm -f "$work/x/$top/bin/pdfcraft-cli"
    [ -x "$work/x/$top/bin/pdfcraft" ] || { echo "fetch-pdfcraft: $file has no $top/bin/pdfcraft" >&2; exit 1; }
    cp -R "$work/x/$top/." "$dst/" ;;
esac
# Plugin zips refuse symbolic links; and PdfCraft's license files must ship with it.
if [ -n "$(find "$dst" -type l)" ]; then
  echo "fetch-pdfcraft: $file contains symbolic links:" >&2; find "$dst" -type l >&2; exit 1
fi
case $asset in *.zip) lic=$dst ;; *) lic=$dst/share/doc/pdfcraft ;; esac
for f in LICENSE-MIT LICENSE-APACHE NOTICE; do
  [ -f "$lic/$f" ] || { echo "fetch-pdfcraft: $file has no ${lic#"$dst"}/$f" >&2; exit 1; }
done
echo "PdfCraft $VER ($asset): $(find "$dst" -type f | wc -l) files, $(du -sh "$dst" | cut -f1)"
