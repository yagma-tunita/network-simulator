# yanas net — operator guide

An operator-oriented walkthrough. For the full command reference and design
notes see the top-level `README.md`.

## 1. What it is

yanas net is an engineering-grade deterministic Layer-2/Layer-3 network
simulator for building and validating offline network scenarios.
You build a network out of hosts, switches, and routers, then send traffic
(ARP, ICMP) and inspect the result. It is terminal-first, scriptable, and ships
with an embedded (Lua) scripting engine. Results are reproducible because time
is a logical clock.

> **0.1.0 beta — test release.** This build carries the beta label while the
> command set, scene format, and protocol coverage continue to expand. Feedback
> and bug reports are welcome; scene format may change before 1.0.

TCP, DHCP, DNS, and routing behavior are simulator implementations evaluated
offline. They are not live-wire stacks, production replacements, or bridges to a
real network; all traffic stays inside the simulated topology.

## 2. Build and run

Linux/macOS/WSL:

```sh
make
./ysn
```

Windows (PowerShell, MinGW-w64):

```powershell
powershell -ExecutionPolicy Bypass -File win\build.ps1
.\ysn.exe
```

The interactive prompt supports history (`↑`/`↓`), Tab completion (commands and
device names), Home/End, and Ctrl-A/E/U/K. `Ctrl-C` cancels the current line, or
interrupts a running `run`.

Type `demo` for an instant working example, or `help` for commands. Comfort
aliases: `?`/`h` = help, `ls` = devices, `ll` = links, `q` = quit, and
`show <command>` (for example `show routes R1`, `show arp PC1`, or
`show status`). `help <prefix>` lists matching commands, `help topics` groups
commands by area, and unknown commands suggest the nearest name.

## 3. Ways to drive it

| Input | Meaning |
|-------|---------|
| interactive prompt | type commands one at a time |
| `*.txt` | a script of commands, one per line (`#` comments) |
| `*.lua` | a Lua scenario (direct `topo` API, plus `exec`, `run`, `log`) |
| `*.yn` | a JSON scene (topology + optional layout) |

```sh
./ysn examples/01_two_hosts.txt
./ysn examples/05_lua.lua
./ysn examples/06_scene.yn
```

## 4. Core concepts

- **Device**: `end` (host), `switch`, or `router`.
- **Port**: a device interface with a MAC; hosts/routers also have IP/prefix.
- **Link**: connects exactly two ports.
- **VLAN**: access ports belong to one VLAN (`set-vlan`); trunks carry tags
  (`set-trunk`).
- **STP/RSTP**: spanning tree blocks redundant links (`set-stp on`, `stp-status`);
  `set-stp-mode rstp` enables 802.1w proposal/agreement.
- **Routing**: routers use longest-prefix static routes; connected subnets are
  automatic. Hosts use a default gateway (`set-gateway`).

## 5. Command cheat sheet

```
add-device <name> end|switch|router
add-port   <device> <mac> [<ip>/<prefix>]
connect    <dev:idx> <dev:idx> [delay]
add-route  <router> <dst/p> <next-hop-ip>
pbr        <router> <src/p> <dst/p> <proto|any> <next-hop> | clear
pbr-status <router>
vrf        <router> create <name> | <dev:idx> <name|default>
vrf-route  <router> <vrf> <dst/p> <next-hop>
vrf-status <router>
add-route6 <router> <dst6/prefix> <next-hop-ip6>
set-gateway <device> <gw-ip>
set-gateway6 <device> <gw-ipv6>
set-vlan   <dev:idx> <vid>
set-trunk  <dev:idx> [native-vid]
set-stp    <switch> on|off
set-stp-mode <switch> stp|rstp
set-stp-portfast <switch> <dev:idx> on|off
set-stp-bpdu-guard <switch> <dev:idx> on|off|recover
set-bridge <switch> <priority>
stp-status <switch>
span       <switch> <src-dev:idx> <dst-dev:idx> | off
lldp       <device> on|off
lldp-table <device>
snmp       <device> on <community>|off
snmp-status <device>
snmp-name  <device> <text...>
snmp-contact <device> <text...>
snmp-location <device> <text...>
snmp-get   <host> <agent-ip> <community> <oid>
snmp-set   <host> <agent-ip> <community> <oid> <value...>
snmp-trap  <host> <manager-ip> <community> <trap-oid>
snmp-v3    <device> on <user> <none|md5|sha1> [password] [priv] | off
snmp-v3-status <device>
snmp-get3  <host> <agent-ip> <user> <none|md5|sha1> <password|-> <oid> [priv]
snmp-set3  <host> <agent-ip> <user> <none|md5|sha1> <password|-> <oid> <value...>
snmp-set3p <host> <agent-ip> <user> <md5|sha1> <password> <oid> <value...>
vrrp       <router> <dev:idx> <vrid> <vip> [priority] | <dev:idx> off | clear
vrrp-status <router>
vrrp6      <router> <dev:idx> <vrid> <virtual-ip6> [priority] | <dev:idx> off | clear
vrrp6-status <router>
port-security <switch> <dev:idx> max <count> [shutdown|drop] | <dev:idx> off | clear
storm-control <switch> <dev:idx> broadcast|multicast <pps> | <dev:idx> off | clear
port-security-status <switch>
dhcp-snooping <switch> on|off | dhcp-snooping <switch> trust <dev:idx> on|off
arp-inspection <switch> on|off
dhcp-snooping-status <switch>
lacp       <switch> <dev:idx> <key> [active|passive] | <dev:idx> off | clear
lacp-status <switch>
set-link   <dev:idx> down|up|loss|dup|jitter|mtu|clear
remove-device <name>
remove-port   <dev:idx>
disconnect    <dev:idx>
rename-device <old> <new>
set-ip     <dev:idx> <ip>/<prefix>
set-ip6    <dev:idx> <ipv6>[/prefix]
ra         <router> <dev:idx> on|off
ra-status  <router>
slaac      <device> <dev:idx> on|off
arp        <device> <target-ip>
ping       <device> <target-ip> [ttl]
ping6      <device> <ipv6>
traceroute <device> <target-ip> [max-hops]
traceroute6 <device> <ipv6> [max-hops]
run [duration] | wait [duration] | step [n] | trace on|off
lookup     <device> <ip>
stats      <device>
devices | links | ports <device> | routes <router> | routes6 <router>
arp-table <device> | mac-table <switch>
export     dot|svg <file>
udp-echo   <device> on|off [port]
udp-send   <device> <ip> <dport> [df] <text...>
udp-sink   <device> on|off [port]
udp-sink-status <device>
udp-flow   <device> <dst> <dport> <count> <size> <interval>
udp-flow-stop <device>
udp-flow-status <device>
multicast-send <device> <group> <dport> <text...>
igmp-join  <device> <group>
igmp-leave <device> <group>
igmp-snooping <switch> on|off
igmp-status <switch>
join-group6 <device> <group6> [port-index]
leave-group6 <device> <group6>
multicast6-send <device> <group6> <dport> <text...>
mld-snooping <switch> on|off
mld-status <switch>
mld6-status <device>
mroute     <router> <group> <in-dev:idx> <out-dev:idx...> | clear
mroute-status <router>
mroute6    <router> <group6> <in-dev:idx> <out-dev:idx...> | clear
mroute6-status <router>
pim        <router> on <rp-ip> | off
pim-status <router>
pim6       <router> on <rp-ip6> | off
pim6-status <router>
pim-bsr    <router> on|off <priority>
pim-crp    <router> on <rp-ip> <priority> [group/prefix|default] | clear
pim6-bsr   <router> on|off <priority>
pim6-crp   <router> on <rp-ip6> <priority> [group6/prefix|default] | clear
tcp-listen <device> on|off [port]
tcp-connect <device> <ip> <port> [text...]
tcp-send   <device> <text...>
tcp-keepalive <device> on [idle interval count]|off
tcp-status <device>
tcp-backlog <device> <1-1024>
tcp-congestion <device> reno|cubic
tcp-tlp <device> on|off
tcp-prr <device> on|off
tcp-rack <device> on|off
tcp-pacing <device> on|off
tcp-plpmtud <device> on|off
tcp-port-range <device> <min> <max>
ecn-mark <router> <dev:idx> on|off
qos-mark <router> <dev:idx> <dscp|off>
qos-remark <router> <dev:idx> <from-dscp> <to-dscp> | clear
qos-police <router> <dev:idx> <pps|off>
qos-shape <router> <dev:idx> <pps|off>
port-queue <dev:idx> on <pps> <packets> [bytes] [ecn-bytes] | off
queue-status <dev:idx>
qos-priority <router> <dev:idx> <dscp|clear>
qos-status <router>
dhcp-server <device> on <start> <end> <prefix> <gateway> [dns] | off
dhcp-client <device> [port-index]
dhcp-lease-time <device> <seconds>
dhcp-release <device>
dhcp-relay  <router> <dev:idx> <server-ip>|off
dhcp6-relay <router> <dev:idx> <server6>|off
dhcp6-server <device> on <start6> <end6> <prefix> [dns6] | off
dhcp6-client <device> [port-index]
dhcp6-lease-time <device> <seconds>
dhcp6-status <device>
dhcp6-pd-server <device> on <base6> <length> [count] | off
dhcp6-pd-client <device> [port-index]
dhcp6-pd-status <device>
dns-server <device> on|off
dns-ttl    <device> <seconds>
dns-negative-ttl <device> <seconds>
dns-cache-size <device> <entries>
dns-ttl-bounds <device> <min> <max>
dns-record <device> <name> <ip> [ttl]
dns-aaaa   <device> <name> <ipv6> [ttl]
dns-cname  <device> <alias> <target> [ttl]
dns-mx     <device> <name> <preference> <exchange> [ttl]
dns-zone   <device> <zone>
dns-secondary <device> <zone> <primary-ip>
dns-notify-target <device> <zone> <ip> [ip...]
dns-notify <device> <zone>
dns-ns     <device> <owner> <nameserver>
dns-soa    <device> <zone> <mname> <rname> [ttl serial refresh retry expire minimum]
dns-query  <device> [server-ip] <name> [A|AAAA|NS|SOA|PTR|MX]
dns-axfr   <device> <server-ip> <zone>
dns-ixfr   <device> <server-ip> <zone> <serial>
dns-axfr-allow <device> <ip> [ip...] | any|none
dns-tsig   <device> <key-name> <secret> [md5|sha1|sha256]
dns-tsig-require <device> on|off
dns-update-allow <device> <ip> [ip...] | any|none
dns-update-add <device> <server-ip> <zone> <name> <ip> [ttl]
dns-update-del <device> <server-ip> <zone> <name> [A|ANY]
dns-update-check <device> <server-ip> <zone> <name> <ip>
dns-resolver <device> <ip> [ip...] | off
dns-retry  <device> <timeout> <attempts>
nat        <router> on <inside-dev:idx> <outside-dev:idx> | off
nat-port   <router> tcp|udp <public-port> <inside-ip> <inside-port>
nat-table  <router>
rip        <router> on|off
rip-status <router>
ospf        <router> on|off
ospf-status <router>
ospf6       <router> on|off
ospf6-status <router>
ospf6-router-id <router> <id>
ospf6-cost  <router> <dev:idx> <1-65535>
ospf6-passive <router> <dev:idx> on|off
ospf6-auth <router> <dev:idx> <none|md5|sha1|sha256> [password] [spi]
ospf6-area  <router> <dev:idx> <area-id>
ospf6-area-type <router> <area-id> stub|nssa|normal
ospf6-virtual-link <router> <transit-area> <remote-router-id> <remote-ipv6> | clear
ospf6-external <router> <ipv6/prefix> [metric] [type1|type2] | clear
ospf6-default-originate <router> on|off [metric] [type1|type2]
ospf6-redistribute <router> connected|static|off [metric] [type1|type2]
ospf-router-id <router> <id>
ospf-auth  <router> none|simple <password>|md5|sha1|sha256 <key-id> <key>
ospf-cost  <router> <dev:idx> <1-65535>
ospf-passive <router> <dev:idx> on|off
ospf-external <router> <ip/prefix> [metric]
ospf-default-originate <router> on|off [metric] [type1|type2]
ospf-redistribute <router> connected|static|off [metric] [type1|type2]
ospf-area  <router> <dev:idx> <area-id>
ospf-area-type <router> <area-id> stub|nssa|normal
ospf-virtual-link <router> <transit-area> <remote-router-id> | clear
ospf-summary <router> <area-id> <prefix> [not-advertise] | clear
bgp        <router> on|off
bgp-as     <router> <asn>
bgp-router-id <router> <ip>
bgp-neighbor <router> <ip> <remote-as>
bgp-network <router> <prefix>
bgp-network6 <router> <ipv6/prefix>
bgp-aggregate <router> <prefix> [summary-only] | clear
bgp-reflector <router> on|off
bgp-rr-client <router> <neighbor> on|off
bgp-community <router> <prefix> <ASN:VALUE|well-known|clear>
bgp-community-filter <router> <neighbor> allow|deny <ASN:VALUE|well-known>
bgp-route-target <router> <prefix> <ASN:VALUE|clear>
bgp-route-target-filter <router> <neighbor> allow|deny <ASN:VALUE>
bgp-path   <router> <peer> <prefix> <next-hop> <asn...>
bgp-status <router>
tcp-lite-echo   <device> on|off [port]
tcp-lite-echo-client <device> <ip> <port> <text...>
acl        <router> in|out allow|deny <src/p> <dst/p> <proto|any>
acl6       <router> in|out allow|deny <src6/p> <dst6/p> <proto|any>
map | generate tree <depth> <fanout>
state
pcap       <file> | pcap off
save       <file.yn> | load <file.yn>
new | demo | guide [two-host|switch|vlan|ospf6|bgp|nat|vrrp|list] | doctor | version | history [n] | clear | bench [n] | quit | help
```

BGP peers exchange UPDATEs and re-advertise the selected eBGP best path to other
eBGP peers (prepending the local AS and rejecting paths that contain it).
`bgp-status <router>` shows sessions, learned paths, and the selected RIB; a
three-router chain propagates a network end to end, and session loss withdraws
it from downstream peers. iBGP scaling uses `bgp-reflector <router> on` plus
`bgp-rr-client` to designate clients; reflected routes carry ORIGINATOR_ID and
CLUSTER_LIST and are not reflected back to the source or between non-clients.
`bgp-aggregate R1 10.10.0.0/23 summary-only` advertises one aggregate and
suppresses the contributing specifics. `bgp-network6 R1 2001:db8:1::/64`
advertises IPv6 unicast NLRI over the same BGP session; `bgp-status` reports
the IPv6 RIB as `rib6`.
Well-known communities (`internet`, `no-export`, `no-advertise`,
`no-export-subconfed`) control propagation; `bgp-route-target` attaches an
extended route target and `bgp-route-target-filter` matches it inbound.

## 6. Worked examples

The `examples/` directory has runnable files. A few:

**Two hosts, one link.** ARP resolves automatically, then ICMP works:

```
add-device PC1 end
add-device PC2 end
add-port PC1 aa:aa:aa:aa:aa:01 192.168.1.1/24
add-port PC2 aa:aa:aa:aa:aa:02 192.168.1.2/24
connect PC1:0 PC2:0
ping PC1 192.168.1.2
run
```

IPv6 hosts use `set-ip6 PC1:0 2001:db8:1::1/64` and
`set-ip6 PC2:0 2001:db8:2::2/64`; routers get addresses on each interface and
automatically install connected IPv6 routes. Hosts use
`set-gateway6 PC1 2001:db8:1::254`; add static routes with
`add-route6 R1 2001:db8:3::/64 2001:db8:2::2`. `ping6` resolves next hops with
NDP, `routes6 R1` prints the IPv6 table, `nd6-table R1` prints resolved IPv6
neighbors, and `traceroute6` walks IPv6 hops. Routers return ICMPv6
unreachable/time-exceeded errors; unanswered `ping6` reports
`ping6 timeout from <target> seq=<n>`. `ra R1 R1:0 on` sends router
advertisements for that interface; `slaac PC1 PC1:0 on` makes the host solicit
and autoconfigure an EUI-64 address plus default gateway from the advertised
prefix. `ra-status R1` lists advertised prefixes.

**Switch and VLAN.** Assign both switch ports to VLAN 10 (`set-vlan SW1:0 10`).
Hosts in different VLANs cannot reach each other until you bridge them with a
router or trunk.

**Router.** Put a router between `192.168.1.0/24` and `192.168.2.0/24`, set each
host's gateway to the router interface, then `ping PC1 192.168.2.1`.
`pbr R1 192.168.1.0/24 192.168.2.0/24 any 10.0.13.3` sends matching traffic to
an explicit next hop before the destination route table; `pbr-status R1` lists
ordered rules and `pbr R1 clear` removes them.
VRF: `vrf R1 create A`, `vrf R1 R1:0 A`, and
`vrf-route R1 A 10.0.1.0/24 10.0.0.2` keep connected/static lookup separate
from the default table; `vrf-status R1` lists assignments and routes.

**STP.** Connect three switches in a triangle, `set-stp` on, `run`, then ping: one
link is blocked and traffic still flows. `set-link SW3:1 down` and `run` to watch
reconvergence. `set-stp-mode SW1 rstp` (and the other switches) uses IEEE 802.1w
proposal/agreement for fast convergence; `set-link ... down|up` exercises failover.
`set-stp-portfast SW1 SW1:0 on` makes an edge port forward
immediately; `set-stp-bpdu-guard SW1 SW1:0 on` err-disables that port if it
receives a BPDU (`recover` clears the error). **SPAN.** `span SW1 SW1:0 SW1:2` mirrors frames received on port 0
to port 2; `span SW1 off` clears it. **LLDP.** `lldp PC1 on` makes a host,
switch, or router advertise every 30 s; `lldp-table PC1` lists learned neighbors
and their chassis/port IDs, expiring after the advertised TTL. **SNMP.**
`snmp R1 on public` enables a v2c agent; `snmp-get PC1 10.0.0.1 public
1.3.6.1.2.1.1.5.0` queries sysName over UDP 161. System and interface OIDs expose
sysDescr, sysName, sysUpTime, ifNumber, ifDescr, ifOperStatus, and rx/tx octets;
`snmp-status R1` shows the agent state. Writable system objects use
`snmp-set PC1 10.0.0.1 public 1.3.6.1.2.1.1.5.0 core1`; `snmp-name`,
`snmp-contact`, and `snmp-location` configure sysName/sysContact/sysLocation
locally, and `snmp-trap PC1 10.0.0.2 public 1.3.6.1.6.3.1.1.5.1` emits an
SNMPv2-Trap to a manager over UDP 162. SNMPv3 USM:
`snmp-v3 R1 on admin md5 secret123` enables authenticated requests, and
`snmp-get3 PC1 10.0.0.1 admin md5 secret123 1.3.6.1.2.1.1.5.0` performs engine
discovery then an HMAC-MD5-96 authenticated GET; use `sha1` for HMAC-SHA-96 or
`none` with `-` as the password placeholder for noAuthNoPriv. Append `priv` to
`snmp-v3`/`snmp-get3` (or use `snmp-set3p`) for authPriv with AES-128-CFB;
`snmp-v3-status` shows `priv=on|off`. **VRRP.**
`vrrp R1 R1:0 1 10.0.0.254 150` and `vrrp R2 R2:0 1 10.0.0.254 100` elect a
master on the shared LAN; hosts use the virtual IP as their gateway, and
`set-link` failure on the master triggers takeover after the master-down timer.
`vrrp-status R1` shows groups, state, and current master. **VRRPv3.**
`vrrp6 R1 R1:0 1 2001:db8:1::254 150` and
`vrrp6 R2 R2:0 1 2001:db8:1::254 100` provide IPv6 first-hop redundancy over the
same multicast/virtual-MAC model; `vrrp6-status R1` shows the IPv6 groups.
**Port security.**
`port-security SW1 SW1:1 max 1 shutdown` limits learned MACs on an uplink;
exceeding it drops frames and shuts the port (use `drop` to keep forwarding
blocked without shutdown). **Storm control.**
`storm-control SW1 SW1:0 broadcast 100` rate-limits broadcast frames per second;
`port-security-status SW1` shows secure MACs, violations, shutdown state, and
storm drops. **DHCP snooping.** `dhcp-snooping SW1 on` enables snooping;
`dhcp-snooping SW1 trust SW1:2 on` marks the server/uplink as trusted.
Server replies on untrusted ports are dropped and ACKs create IP/MAC/port
bindings. `arp-inspection SW1 on` then drops ARP from unbound senders on
untrusted ports; `dhcp-snooping-status SW1` lists trusted ports and bindings.
**LACP.** `lacp SW1 SW1:1 1 active` and `lacp SW2 SW2:0 1 active`
form a channel from matching keys; `lacp-status SW1` reports synchronization
and partner ports. Traffic is hashed across synchronized members, flooding
keeps one copy per channel, and a failed member link fails over to the rest.

## 7. Automation

Lua scripts can build scenes directly instead of emitting command strings:
`topo.add_device`, `topo.add_port`, `topo.connect`, `topo.add_route`,
`topo.add_route6`, `topo.set_ip6`, `topo.set_gateway`,
`topo.set_gateway6`, `topo.ospf6`, `topo.ospf6_router_id`, `topo.devices`,
`topo.device`, `topo.routes`, `topo.bgp`, `topo.now`, and `run([seconds])`.
Use `exec(line)` for commands not yet covered by the direct API.
`tests/lua_api.lua` is a minimal example.

Quick lab helpers are also available: `lab.two_hosts()`, `lab.switch_lan()`,
`lab.ospf6()`, `lab.bgp()`, `lab.nat()`, `lab.vlan()`, `lab.vrrp()`, `lab.reset()`, and `lab.list()`. They build ready-to-run nodes
and return the created names; see `tests/lua_lab.lua`.

`traceroute <dev> <ip>` sends probes with increasing TTL and prints each hop, so
you can see the path a packet takes. Diagnostics: `devices`, `links`,
`ports <dev>`, `routes <router>`, `routes6 <router>`, `arp-table <dev>`,
`nd6-table <dev>`, `mac-table <switch>`, `stats <dev>`, and `drop-stats <dev>`
(per-port drop reasons such as acl, mtu, loss, ttl, no-route, and vlan).
`export dot <file>` writes a Graphviz graph; `export svg <file>` writes an SVG
diagram you can open in a browser. `map` prints a terminal adjacency map.
`generate tree <depth> <fanout>` builds a large switch tree with one host per
leaf (for scale experiments). UDP echo: `udp-echo PC2 on 7` then
`udp-send PC1 10.0.0.2 7 hello` and `run`. Add `df` before the text to set the
Don't Fragment bit; an oversized datagram on a router path reports
`icmp frag needed from <router> mtu=<bytes>`. Multicast: `igmp-join PC2
239.1.1.1` joins a group, `multicast-send PC1 239.1.1.1 5000 hello` sends to it,
and `igmp-snooping SW1 on` limits delivery to member ports; `igmp-status SW1`
lists group memberships. Routed multicast uses
`mroute R1 239.1.1.1 R1:0 R1:1` (input then output interfaces);
`mroute-status R1` shows the static forwarding entries. IPv6 multicast:
`join-group6 PC2 ff3e::1234` sends MLD reports, `multicast6-send PC1 ff3e::1234
5000 hello` sends to the group, `mld-snooping SW1 on` prunes flooding, and
`mld-status SW1` / `mld6-status PC2` show memberships and receive counts;
`mroute6 R1 ff3e::1234 R1:0 R1:1` forwards between interfaces. PIM-SM IPv4:
`pim R1 on 10.0.3.1` and `pim R2 on 10.0.3.1` enable a static RP, while `pim R2 on auto` + `pim-bsr R2 on 100` + `pim-crp R2 on 10.0.3.1 50` elect a dynamic RP; candidate RPs may scope their advertisement with a group prefix, e.g. `pim-crp R2 on 10.0.3.1 50 239.1.0.0/16` (or `default`), and the longest matching prefix wins before priority and BSR hash. Candidate-RP advertisements are unicast to the elected BSR (PIM type 8), which merges them and re-floods Bootstrap. Receivers use
`igmp-join`, the receiver DR sends Join toward the RP, and source-DR data is
Register-encapsulated to the RP and decapsulated down the shared tree; the RP sends Register-Stop once the source path is joined, null Registers keep suppressed state alive, and the last-hop DR switches to the source-specific tree and prunes the shared branch. Source-specific forwarding only accepts data on the RPF interface toward the source.
`pim-status R1` shows the RP role, neighbors, groups/out ports, RP/group masks, selected RP per mask, and Join/Prune/Register/Assert/spt counters; Join state refreshes periodically and
expires after 180 seconds, and Assert uses a 32-bit metric followed by the higher sender address to suppress only the losing forwarder on that ingress interface. Saving a scene persists BSR and candidate-RP configuration, including group masks; on reload, candidate RPs re-advertise to the elected BSR so dynamic RP selection resumes without manual reconfiguration. For IPv6 use `pim6 R1 on 2001:db8:2::2` and `pim6-status`; MLD reports drive Join propagation, Register uses IPv6 PIM encapsulation, and the same Register-Stop/SPT switch, RPF, group-mask, and CRP-Adv behavior applies. QoS: `qos-mark R1 R1:1 46` remarks egress DSCP;
`qos-remark R1 R1:1 46 34` maps a DSCP class; `qos-police R1 R1:1 1000`
limits egress packets per second; `qos-shape R1 R1:1 1000` queues excess and
drains at that rate; `qos-priority R1 R1:1 46` selects the high-priority
queue; `qos-status R1` shows marks, remark maps, police rate, queue depth,
priority classes, and drops, and receivers report the resulting `dscp=`.
Real TCP: `tcp-listen PC2 on 80`
then `tcp-connect PC1 10.0.0.2 80 hello` performs a three-way handshake, sends
the text reliably (RTO retransmission, congestion control), and the service
echoes it back. `tcp-send PC1 more data` appends data on an established
connection. TCP segments use DF; ICMP Fragmentation Needed lowers the path MTU
and re-segments unacked data. With `tcp-plpmtud PC1 on`, large transfers send
binary-search probe segments to grow the validated path MTU up to the local link
MTU, falling back on a black hole; `tcp-status` shows `mss=`, `pmtu=`, and
`plpmtud=on|off`. Link MTUs up to 9000 bytes are supported for jumbo-frame labs.
The older `tcp-lite-*` commands remain as a deprecated legacy
transport and are **not** TCP. DHCP/DNS: on a server host use
`dhcp-server SRV on 10.0.0.100 10.0.0.110 24 10.0.0.1 10.0.0.1`,
`dns-server SRV on`, and `dns-record SRV example.com 10.0.0.1`. A host with an
unconfigured port runs `dhcp-client PC1 0`, then `dns-query PC1 example.com`
uses the DNS server supplied by DHCP. For a server on another subnet, attach a
relay to the client-facing router port: `dhcp-relay R1 R1:0 10.1.0.2`.
DHCPv6: `dhcp6-server SRV on 2001:db8::100 2001:db8::110 64 2001:db8::1`
assigns IA_NA addresses to `dhcp6-client PC1 0`; `dhcp6-status SRV` lists
bindings. For a server on another subnet, attach a relay to the client-facing
router port: `dhcp6-relay R1 R1:0 2001:db8:2::2`. Prefix delegation:
`dhcp6-pd-server PD-SRV on 2001:db8:100:: 56 10` hands IA_PD prefixes to
`dhcp6-pd-client PD-CLI 0`; `dhcp6-pd-status PD-SRV` shows delegated prefixes.
The same relay command forwards IA_PD requests. IPv6 hosts fragment oversized
packets at the source, routers return ICMPv6 Packet Too Big, and hosts cache the
reported path MTU for later packets. DNS
supports multiple A records and CNAMEs (`dns-cname SRV www.example.com example.com`);
`dns-aaaa SRV host.example.com 2001:db8::5` publishes AAAA records (DNS data
plane; IPv6 routing is a separate stack concern). `dns-ttl SRV 300` sets answer TTLs and clients cache until expiry. `wait 300`
advances the clock during idle periods (useful for TTL/timeout tests). NXDOMAIN
responses carry an SOA and are negatively cached for
`dns-negative-ttl SRV 100` seconds. NODATA is distinguished from NXDOMAIN and
cached separately. Queries advertise EDNS0 (1232-byte UDP); if a response is
truncated (`TC`), the client automatically retries over TCP port 53 and prints
`dns: truncated; retrying over TCP`. `dns-resolver PC1 10.0.0.53 10.0.0.54`
configures failover; `dns-retry PC1 50 2` sets 50-unit timeouts with two attempts
per server. Declare authoritative zones with `dns-zone SRV example.com`, set
SOA values with `dns-soa`, and delegate with `dns-ns SRV sub.example.com
ns1.sub.example.com` plus glue A records. Primary/secondary replication uses
`dns-secondary SEC example.com 10.0.0.2` (initial AXFR) and
`dns-notify-target PRI example.com 10.0.0.3`; UPDATE bumps the SOA serial and
sends NOTIFY, which triggers the secondary refresh. Refreshes use IXFR with
AXFR fallback; periodic SOA refresh/retry/expire timers are honored and expired
zones answer SERVFAIL. The resolver follows referrals with
glue and prints `dns: referral <zone> -> <ns-ip>`. If referral glue is absent,
the resolver resolves the NS hostname (out-of-bailiwick) first and then retries
the original query. Wildcards use `*` in the owner (`dns-record SRV *.example.com 10.0.0.9`), apply to A/CNAME/MX, and do not
override exact names. `dns-cache-size PC1 1024` bounds the LRU cache;
`dns-ttl-bounds PC1 50 100` clamps cached TTLs. `dns-axfr PC1 10.0.0.2 example.com`
performs an authoritative zone transfer over TCP and prints the SOA/NS/A/CNAME/MX
records. AXFR is denied by default; allow sources with
`dns-axfr-allow SRV 10.0.0.1 10.0.0.4`, or `any`/`none`. `dns-ixfr PC1 10.0.0.2
example.com 1` requests incremental change records since serial 1; the server
falls back to AXFR when its journal cannot cover the requested serial. Secure transfers with
TSIG on both sides (`dns-tsig SRV key1 secret sha256` and the same on the client)
and optionally require it on the server (`dns-tsig-require SRV on`). Dynamic
updates use `dns-update-allow` for source ACLs and the same TSIG settings:
`dns-update-add PC1 10.0.0.2 example.com host.example.com 10.0.0.9 300` and
`dns-update-del PC1 10.0.0.2 example.com host.example.com A`. Static and UPDATE
records accept a per-RRset TTL, honored by clients and AXFR.
`dns-update-check PC1 10.0.0.2 example.com host.example.com 10.0.0.9` sends a
value-dependent prerequisite and reports `ok`, `prereq` or `nxdomain`. PTR is derived from A records
(`dns-query PC1 10.0.0.2 5.0.0.10.in-addr.arpa PTR`), and MX records use
`dns-mx SRV example.com 10 mail.example.com`.Leases are renewed by unicast at 50% of the lease and rebind by broadcast at
87.5%; if both fail the address expires and the port loses its IP. The server
reclaims expired leases and supports `dhcp-release PC1`; set the server lease
duration with `dhcp-lease-time SRV 3600`.
NAT: on the router, mark the LAN and WAN
ports with `nat R1 on R1:0 R1:1`; inside hosts are translated to the WAN address,
and `nat-port R1 tcp 8080 192.168.1.1 80` forwards a public port to an inside
host. `nat-table R1` shows mappings. TCP, UDP and ICMP echo are supported
(no application gateways). RIP: enable `rip R1 on` and `rip R2 on` on connected
routers, `run` to exchange updates, then `rip-status R1` shows learned routes
with metric and next hop. OSPF: enable `ospf R1 on` on connected routers and
`run`; `ospf-status R1` shows interfaces, DR/BDR, neighbors, LSDB size and SPF
routes. `ospf-auth R1 simple secret` enables 8-byte simple-password auth;
`ospf-auth R1 md5 7 0123456789abcdef` enables MD5 auth with a 16-byte key;
`sha1`/`sha256` use the same syntax with a 1–64 byte key. Both ends must match. `ospf-cost R1 R1:1 5` changes interface cost; 
`ospf-passive R1 R1:0 on` suppresses Hellos and advertises the interface as a
stub. `ospf-area R1 R1:0 0.0.0.1` assigns an interface area; a router with
interfaces in multiple areas becomes an ABR and originates Type 3 summaries.
Backbone connectivity through a transit area uses
`ospf-virtual-link R1 0.0.0.1 10.0.23.3` on both endpoints (the remote router ID
must be reachable through that transit area); `ospf-virtual-link R1 clear`
removes all virtual links.
`ospf-external R2 172.16.0.0/16 20` injects a Type 5 external route;
`ospf-external R2 clear` withdraws it. `ospf-default-originate R1 on 20 type1`
injects a default route; `ospf-redistribute R1 connected|static 30 type2`
redistributes selected local routes into OSPF.
`ospf-area-type R1 0.0.0.1 stub` marks an area stub; its ABR advertises a
default summary and external LSAs are suppressed there. `nssa` allows Type 7
external LSAs inside the area and the ABR translates them to Type 5 outside.
`ospf-summary R1 0.0.0.1 10.10.0.0/23` aggregates matching area networks into
one Type 3 LSA; `not-advertise` suppresses them and `clear` removes the range.
OSPFv3: assign IPv6 addresses, then `ospf6 R1 on` and `ospf6 R2 on`; use
`ospf6-router-id R1 1.1.1.1`, `ospf6-area R1 R1:0 0.0.0.1`,
`ospf6-cost`, and `ospf6-passive` as needed. Protect a link with IPsec AH:
`ospf6-auth R1 R1:1 md5 secret123 100` and the matching command on the peer;
`sha1`/`sha256` and explicit SPIs are also supported, and `none` disables it.
`run`, then `ospf6-status R1` shows IPv6 interfaces, neighbors, LSDB size and
installed routes, plus the active auth algorithm/SPI. Broadcast
segments elect DR/BDR and use Network-LSAs; ABRs with interfaces in multiple
areas originate Type 3 summaries automatically, plus Type 4 ASBR reachability
for external routes. `ospf6-area-type R1 0.0.0.1 stub`
or `nssa` selects area policy; NSSA Type 7 routes are translated by the ABR.
`ospf6-virtual-link R1 0.0.0.1 2.2.2.2 2001:db8:12::2` joins disconnected
backbone areas through a transit area (configure both endpoints).
`ospf6-external R2 2001:db8:99::/64 20` injects an AS-External route;
`ospf6-default-originate R1 on 20 type2` injects an IPv6 default route; and
`ospf6-redistribute R2 static 30 type2` redistributes static/connected routes.
Link reliability tests: `set-link PC1:0 loss 100`
drops everything (ping times out); `set-link PC1:0 clear` restores it.
`set-link PC1:0 mtu 576` limits the link MTU and reduces TCP MSS accordingly;
larger IPv4 datagrams are fragmented on egress and reassembled at the far port.
ACLs: `acl R1 in deny 10.0.0.0/24 10.0.1.0/24 icmp` blocks matching transit
traffic; `acl6 R1 in deny 2001:db8:1::/64 2001:db8:2::/64 icmpv6` does the same
for IPv6. `help <command>` prints one command's usage.

- `state` prints the topology and counters as JSON, including IPv4/IPv6 addresses,
  IPv6 routes, NDP neighbor caches, LLDP neighbors, and VRRP groups.
- `save`/`load` persists ports, IPv4/IPv6 addresses, links, routes, gateways,
  ACLs, NAT, SPAN, LLDP, SNMP, OSPF virtual links, OSPFv3/IPsec AH, VRRP/VRRPv3, MP-BGP
  IPv6, LACP, RA/SLAAC,
  DHCP snooping, IGMP/MLD snooping/groups, mroute/mroute6, PBR, VRF,
  QoS mark/remark/police/shape/priority, port security/storm control, and BGP
  configuration (including aggregates).
- `--json <file>` emits NDJSON (one record per command plus a final `summary`).
- `--log <file>` also writes those JSON records to a file.
- Exit codes: `0` success, `1` runtime/script error, `2` usage error.
- Script errors are reported as `file:line: error: ...`; use `--keep-going` to
  continue past errors.

```sh
./ysn --json examples/03_router.txt --log run.jsonl
```

## 8. Limits and sandbox

Hard caps prevent runaway input: 4096 devices, 65536 ports (1024/device), 65536
links, a 5,000,000-event queue, pcap 2,000,000 frames / 256 MiB, scripts 16 MiB /
1,000,000 lines, scenes 100,000 commands. Lua is sandboxed (no `os`/`io`/
`package`/`debug`; 50M instructions; 4 MiB) and can be disabled with `--no-lua`.

## 9. Hardware modeling (0.2.0)

0.2.0 models link bandwidth, queues, switch/NIC hardware and hardware faults.
Time is in nanoseconds; scene-facing durations stay in seconds unless a suffix
is given (`500ns`, `10us`, `2ms`); `switch-delay` takes a duration (bare = ns).

```
add-device A end
add-device B end
add-device SW switch
add-port A aa:bb:cc:00:90:01 10.90.0.1/24
add-port B aa:bb:cc:00:90:02 10.90.0.2/24
add-port SW aa:bb:cc:00:90:03
add-port SW aa:bb:cc:00:90:04
connect A:0 SW:0 0
connect SW:1 B:0 0
set-link A:0 rate 100g
switch-delay SW 500ns
switch-speedup SW 2
set-nic A rate 10g
port-queue A:0 on 1000 10 mgmt red ecn 200
port-queue A:0 red 0 0 500 0.5
port-queue A:0 prio 1 on 2000 20
port-class A:0 46 1
port-sched A:0 wrr 1 3
switch-buffer SW 4000
fault at 20s A:0 down
fault at 30s A:0 up
fault every 10s A:0 down 2
fault flap SW:1 500ms 500ms
ping A 10.90.0.2
run 1
queue-status A:0
link-stats
fault list
fault-stats A
fault clear
```

Reference of the new commands:

| Command | Effect |
| --- | --- |
| `set-link <dev:idx> rate <bps\|10g\|25g\|100g\|400g>` | link rate; wire serialization uses preamble/header/tag/FCS |
| `set-link <dev:idx> ber <rate>` | bit error rate 0..1e-2 per link; bad frames drop as `fcs` (`clear` resets) |
| `link-stats [<dev:idx>]` | per link and direction: `util=% frames= bytes= drops= busy=` |
| `port-queue <dev:idx> on <bytes> [packets] [mgmt tail-drop\|red\|wred\|red-gentle\|wred-gentle] [ecn <bytes>] [ecn-mode threshold\|red-prob]` | queue 0 (service rate = link rate) |
| `port-queue <dev:idx> prio <q> on ...` | priority queue `q` (0..7) |
| `port-queue <dev:idx> red <q> <min> <max> <max-p>` | RED profile (`clear` resets) |
| `port-queue <dev:idx> wred <q> <dscp> <min> <max> <max-p>` | per-DSCP WRED profile |
| `port-sched <dev:idx> sp \| wrr <w0> [w1 ...]` | strict priority (default) or weighted round robin |
| `port-class <dev:idx> <dscp> <q>` / `pcp <pcp> <q>` / `clear` | traffic classification |
| `queue-status <dev:idx>` | one header plus one line per queue |
| `switch-delay <switch> <duration>` | per-frame forwarding delay (0 = cut-through) |
| `switch-speedup <switch> <ratio>` | fabric capacity as a multiple of line rate (0 = non-blocking) |
| `switch-buffer <switch> <bytes>` | shared byte pool for every queue on the switch (0 = off); exhaustion drops as `qos` |
| `set-nic <device> rate <bps\|10g\|25g\|100g\|400g>` | host NIC cap |
| `set-port <dev:idx> down\|up` | hard port failure |
| `set-device <name> down\|up` | hard device failure |
| `set-port <dev:idx> mtbf <s> [mttr <s>]` | random failure process on one port (fixed seed) |
| `set-device <name> mtbf <s> [mttr <s>]` | random failure process that takes the whole device down |
| `fault at <time> <dev:idx\|device> down\|up`, `fault list`, `fault clear` | scheduled faults |
| `fault every <period> <dev:idx\|device> down\|up [<count>]` | repeating fault (count omitted = until `fault clear`) |
| `fault flap <dev:idx> <down> <up>` | port bounces up/down for ever (cancelled by `fault clear`) |
| `fault-stats <device>` | injected / random / recovered counters |
| `pfc <dev:idx> on\|off` | enable 802.1Qbb priority flow control on the port |
| `pfc <dev:idx> xoff <bytes>` / `xon <bytes>` | queue thresholds that send XOFF / XON |
| `pfc <dev:idx> pause <duration>` | advertised pause time (quanta = duration x rate / 512) |
| `pfc <dev:idx> status` | `enabled/xoff/xon/pause/sent/received` |

RED/WRED draws use a per-queue seed derived from the port MAC and queue index,
so identical scenes always produce identical drops. `queue-status` reports
`drops` (total, including tail-drop) and `red-drops` (AQM drops) separately,
`ecn=` counts CE markings, and each queue line ends with `served=` (frames
dequeued) plus `avg-delay=` (mean queueing delay in ns). A switch that has a
buffer pool prints `pool=<used>/<size>` on the status header.

Gentle RED (`red-gentle` / `wred-gentle`) keeps the drop probability at `max-p`
once the average reaches `max`, where the standard curve goes to 1.0.
`set-link … ber` injects bit errors: each frame fails with probability
`1 - (1-ber)^bits` and is counted as an `fcs` drop. A port that is down counts
`port-down` drops, a port of a failed device counts `device-down` drops.
`state` reports the link counters (`linkBusyNs`, `linkFrames`, `linkBytes`,
`linkDrops`) and, for a pooled switch, `bufferUsed` / `bufferBytes`.

## 10. Troubleshooting

- `error: unknown device 'X'` — check `add-device` names and `state`.
- `error: port index out of range` — use the port index shown by `stats <dev>`.
- `ping timeout` — the target is unreachable; check `set-gateway`, routes, VLANs,
  and whether STP has converged (`stp-status`).
- `no entry` from `lookup` — ARP has not resolved yet; `run` after `arp`/`ping`.

## 11. License

yanas net is free software under the GNU General Public License v3.0 or later.
See `LICENSE`, `COPYRIGHT`, and `SOURCE-CODE.md`.
