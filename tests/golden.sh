#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/.."

[ -x ./ysn ] || { echo "ysn is not built" >&2; exit 1; }

status=0
while read -r file digest; do
    [ -n "$file" ] || continue
    case "$file" in \#*) continue ;; esac
    out=$(./ysn --quiet --expect-digest "$digest" "$file" 2>&1) || {
        echo "FAIL  golden $file"
        printf '%s\n' "$out" | sed 's/^/    /'
        status=1
        continue
    }
    echo "PASS  golden $file"
done < tests/golden/corpus.txt
bash tests/golden/trace.sh || status=1
exit "$status"
