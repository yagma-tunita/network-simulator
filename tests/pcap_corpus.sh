#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/.."

CAP=tests/corpus/tcp_reference.pcap
SCN=tests/corpus/tcp_reference.txt
VER=tests/corpus/tcp_reference.verdict
SUM=tests/corpus/tcp_reference.sha256
TMP_VER=/tmp/yn_corpus_verdict.txt
TMP_DIFF=/tmp/yn_corpus_diff.txt

rm -f "$CAP"
./netsim -q "$SCN" >/dev/null
if [ ! -s "$CAP" ]; then
    echo "pcap corpus: missing capture"
    exit 1
fi

if ! sha256sum -c "$SUM" >/dev/null 2>&1; then
    echo "pcap corpus: capture digest mismatch"
    sha256sum "$CAP"
    rm -f "$CAP"
    exit 1
fi

./build/ynpcap "$CAP" > "$TMP_VER"
if ! diff -u "$VER" "$TMP_VER" > "$TMP_DIFF"; then
    echo "pcap corpus: analyzer verdict mismatch"
    cat "$TMP_DIFF"
    rm -f "$CAP"
    exit 1
fi

rm -f "$CAP"
echo "pcap corpus: ok"
