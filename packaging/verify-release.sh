#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root/dist"

found=0
for sums in SHA256SUMS-*.txt; do
    [ -e "$sums" ] || continue
    found=1
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum -c "$sums"
    else
        shasum -a 256 -c "$sums"
    fi
done

if [ "$found" -eq 0 ]; then
    echo "no SHA256SUMS files found in dist/" >&2
    exit 1
fi

for archive in yanas-net-*.tar.gz; do
    [ -e "$archive" ] || continue
    case "$archive" in
        *-src-*) continue ;;
    esac
    tar tzf "$archive" | grep './ysn' >/dev/null
    tar tzf "$archive" | grep './RELEASE_NOTES.md' >/dev/null
done

echo "release checksums and Linux/macOS archives verified"
