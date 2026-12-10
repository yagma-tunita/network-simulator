#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/../.."

[ -x ./ysn ] || { echo "ysn is not built" >&2; exit 1; }
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT

status=0
while read -r file digest; do
    [ -n "$file" ] || continue
    case "$file" in \#*) continue ;; esac
    ./ysn --quiet --trace "$tmp" "$file" >/dev/null 2>&1 || true
    got=$(sha256sum "$tmp" | awk '{print $1}')
    if [ "$got" = "$digest" ]; then
        echo "PASS  trace $file"
    else
        echo "FAIL  trace $file (want $digest got $got)"
        status=1
    fi
done < tests/golden/traces.txt
exit "$status"
