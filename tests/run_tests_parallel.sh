#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/.."

JOBS=4
if [ "$1" = "-j" ] && [ -n "$2" ]; then
    JOBS="$2"
    shift 2
fi
if [ "${JOBS}" -lt 2 ] 2>/dev/null; then
    exec bash tests/run_tests.sh
fi

make >/dev/null

ROOT="$(pwd)"
NETSIM="$ROOT/netsim"
WORK="$ROOT/build/parallel.$$"
mkdir -p "$WORK"
trap 'rm -rf "$WORK"' EXIT

RUN=""
if command -v timeout >/dev/null 2>&1; then
    RUN="timeout 60"
fi

list="$WORK/scenarios.list"
: > "$list"
for t in tests/*.txt; do
    echo "$t" >> "$list"
done
if "$NETSIM" --features 2>/dev/null | grep -q 'lua'; then
    for t in tests/*.lua; do
        [ -e "$t" ] || continue
        echo "$t" >> "$list"
    done
fi

worker() {
    local idx="$1"
    local dir="$WORK/w$idx"
    local out="$WORK/result$idx"
    mkdir -p "$dir"
    cp -a tests "$dir/tests"
    : > "$out"
    local n=0
    while IFS= read -r t; do
        if [ $((n % JOBS)) -ne "$idx" ]; then
            n=$((n + 1))
            continue
        fi
        n=$((n + 1))
        local want outtxt
        want="$(cat "${t%.*}.want" 2>/dev/null)" || true
        outtxt="$(cd "$dir" && $RUN "$NETSIM" -q "$t" 2>&1)" || true
        if printf '%s' "$outtxt" | grep -qF "$want" && \
           ! printf '%s' "$outtxt" | grep -qF 'fatal:'; then
            echo "PASS  $t" >> "$out"
        else
            {
                echo "FAIL  $t  (want: ${want})"
                printf '%s\n' "$outtxt" | sed 's/^/    /'
            } >> "$out"
        fi
    done < "$list"
}

for i in $(seq 0 $((JOBS - 1))); do
    worker "$i" &
done
wait

status=0
for i in $(seq 0 $((JOBS - 1))); do
    cat "$WORK/result$i"
    if grep -q '^FAIL ' "$WORK/result$i" 2>/dev/null; then
        status=1
    fi
done

if [ -x "$NETSIM" ]; then
    bash tests/cli_test.sh || status=1
    bash tests/examples.sh || status=1
fi

exit "$status"
