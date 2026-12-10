#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/.." || exit 1

THRESHOLD="${COVERAGE_MIN:-85}"
COV="${COV_BUILD:-build/cov}"
EXE="$COV/ysn"

rm -rf "$COV"
JOBS="${JOBS:-4}"
if ! make BUILD="$COV" TARGET="$EXE" COVERAGE=1 -j"$JOBS" >/tmp/yn_cov_build.log 2>&1; then
    echo "coverage: build failed"
    tail -20 /tmp/yn_cov_build.log
    exit 1
fi

run() {
    [ -e "$1" ] || return 0
    timeout "${COV_TEST_TIMEOUT:-10}" "$EXE" "$1" >/dev/null 2>&1 || true
}

echo "coverage: scenarios"
for t in tests/*.txt tests/*.lua tests/config.yn; do
    run "$t"
done
printf 'demo\nstate\nquit\n' | timeout "${COV_TEST_TIMEOUT:-10}" "$EXE" >/dev/null 2>&1 || true
printf 'help\nhelp topics\ncheatsheet\nsearch bgp\nabout\ndoctor\ncheck\nreport\ndraw\nstate\nquit\n' | timeout 120 "$EXE" >/dev/null 2>&1 || true
"$EXE" --help >/dev/null 2>&1 || true
"$EXE" --version >/dev/null 2>&1 || true
"$EXE" --features >/dev/null 2>&1 || true
"$EXE" --jobs 2 examples/01_two_hosts.txt no_such_file.txt >/dev/null 2>&1 || true
echo "coverage: unit"
"$EXE" --json tests/auto_ping.txt >/dev/null 2>&1 || true
"$EXE" --log /tmp/yn_cov_log.jsonl tests/auto_ping.txt >/dev/null 2>&1 || true
"$EXE" --report tests/auto_ping.txt >/dev/null 2>&1 || true
"$EXE" --check tests/auto_ping.txt >/dev/null 2>&1 || true
"$EXE" --digest tests/auto_ping.txt >/dev/null 2>&1 || true
"$EXE" --trace /tmp/yn_cov_trace.jsonl tests/auto_ping.txt >/dev/null 2>&1 || true
"$EXE" --jobs 2 examples/01_two_hosts.txt examples/03_router.txt >/dev/null 2>&1 || true
"$EXE" --json --log /tmp/yn_cov_jsonl tests/auto_ping.txt >/dev/null 2>&1 || true
"$EXE" --jobs 1 examples/01_two_hosts.txt >/dev/null 2>&1 || true
"$EXE" --expect-digest 00 tests/auto_ping.txt >/dev/null 2>&1 || true
"$EXE" --bogus >/dev/null 2>&1 || true
"$EXE" --check >/dev/null 2>&1 || true
"$EXE" --jobs 0 >/dev/null 2>&1 || true
"$EXE" --check --strict tests/auto_ping.txt >/dev/null 2>&1 || true
"$EXE" --report --digest tests/auto_ping.txt >/dev/null 2>&1 || true
printf 'quit\n' | "$EXE" -i tests/auto_ping.txt >/dev/null 2>&1 || true
"$EXE" --no-lua tests/lua_ping.lua >/dev/null 2>&1 || true
"$EXE" --quiet --keep-going tests/auto_ping.txt >/dev/null 2>&1 || true
for tmpl in basic ospf6 multicast; do
    rm -rf /tmp/yn_cov_init
    "$EXE" init /tmp/yn_cov_init --template "$tmpl" >/dev/null 2>&1 || true
    "$EXE" -q /tmp/yn_cov_init/lab.txt >/dev/null 2>&1 || true
    rm -rf /tmp/yn_cov_init
done

mkdir -p "$COV"
if g++ -std=c++17 -O0 -g --coverage -iquote . \
        tests/unit/unit_tests.cpp \
        "$COV"/obj/core/*.o "$COV"/obj/device/*.o "$COV"/obj/device/end/*.o "$COV"/obj/device/router/*.o "$COV"/obj/link/*.o \
        "$COV"/obj/engine/*.o "$COV"/obj/topo/*.o "$COV"/obj/netstack/*.o "$COV"/obj/app/LineEditor.o \
        -o "$COV"/cov_unit --coverage -lm >/tmp/yn_cov_unit.log 2>&1; then
    timeout 300 ./"$COV"/cov_unit >/dev/null 2>&1 || true
else
    echo "coverage: unit binary build failed"
    tail -15 /tmp/yn_cov_unit.log
    make clean >/dev/null 2>&1
    exit 1
fi

rm -f ./*.gcov
for d in core device device/end device/router link engine topo netstack app; do
    gcov -o "$COV/obj/$d" "$COV"/obj/$d/*.gcno
done >/tmp/yn_gcov.txt 2>&1 || true

awk -v THRESH="$THRESHOLD" '
  /^File / {
    f = $0;
    infile = ($0 ~ /\.cpp/ && $0 !~ /\/usr\// && $0 !~ /third_party\// && $0 !~ /\/usr\/lib\//);
    havefile = 1;
    next;
  }
  /No executable lines/ {
    havefile = 0;
    next;
  }
  /Lines executed:/ {
    if(!havefile) next;
    havefile = 0;
    if(!infile) next;
    if(seen[f]) next;
    seen[f] = 1;
    p=$2; sub(/.*:/,"",p); sub(/%/,"",p); t=$4+0;
    executed += (p+0)*t/100.0; total += t;
  }
  END {
    if(total == 0) { print "coverage: no data"; exit 1; }
    pct = executed*100.0/total;
    printf "coverage: %.1f%% (%d/%d project lines), threshold %s%%\n", pct, int(executed+0.5), total, THRESH;
    if(pct+0 < THRESH+0) exit 1;
  }
' /tmp/yn_gcov.txt

rc=$?
rm -f ./*.gcov
rm -f tests/netsim_test.pcap tests/netsim_tcp_test.pcap tests/netsim_saved.yn tests/netsim_ipv6_saved.yn tests/netsim_acl_saved.yn tests/netsim_acl6_saved.yn tests/netsim_nat_saved.yn tests/netsim_span_saved.yn tests/netsim_bgp_saved.yn tests/netsim_bgp_filter_saved.yn tests/netsim_bgp_asf_saved.yn tests/netsim_bgp_prepend_saved.yn tests/netsim_bgp_comm_saved.yn tests/netsim_bgp_max_saved.yn tests/netsim_lldp_saved.yn tests/netsim_bgp_rr_saved.yn tests/netsim_vrrp_saved.yn tests/netsim_portsec_saved.yn tests/netsim_lacp_saved.yn tests/netsim_stpguard_saved.yn tests/netsim_slaac_saved.yn tests/netsim_bgp_comm_saved2.yn tests/netsim_bgp_rt_saved.yn tests/netsim_pbr_saved.yn tests/netsim_igmp_saved.yn tests/netsim_snmp_saved.yn tests/netsim_snmp_v2_saved.yn tests/netsim_snmp_v3_saved.yn tests/netsim_snmp_v3_priv_saved.yn tests/netsim_qos_saved.yn tests/netsim_qospol_saved.yn tests/netsim_qosrem_saved.yn tests/netsim_dhcp6_saved.yn tests/netsim_dhcp6pd_saved.yn tests/netsim_mroute6_saved.yn tests/netsim_bgp_agg_saved.yn tests/netsim_mroute_saved.yn tests/netsim_pim_sm_saved.yn tests/netsim_pim6_sm_saved.yn tests/netsim_vrf_saved.yn tests/ospf6_saved.yn tests/netsim_ospf6_ipsec_saved.yn tests/bgp6_saved.yn
exit "$rc"
