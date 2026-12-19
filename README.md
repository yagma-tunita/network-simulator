# yanas net DCN

<img src="docs/logo.svg" alt="yanas net DCN" width="72" align="left">

**yanas net** is an engineering-grade deterministic C++17 network simulator for
Layer-2/Layer-3 analysis, validation and engineering scenarios: IPv4 subnets,
Ethernet frames, ARP, VLAN/802.1Q, MAC-learning switches, spanning tree (STP and
RSTP with 802.1w proposal/agreement), static routing, and ICMP. It is a **terminal-only,
scriptable engineering tool**: an interactive CLI plus `.txt`/`.lua`/`.yn` inputs
and bundled Lua, all on a deterministic engine. (Former GUI/web front ends and the live bridge experiment
are archived under `legacy/`.)
It is free software under the GNU GPL v3.0 or later.

> **0.2.0 development branch.** This branch is the working tree for the next
> simulator-foundation release. The 0.1.0 beta release remains available at
> `release/0.1.0` and tag `v0.1.0-beta`.

**Download:** [yanas net 0.1.0 beta — Windows setup, portable packages, source,
and checksums](https://github.com/yagma-tunita/yanas-net-dcn/releases/latest)

### Version branches

| Branch | Purpose | Status |
| --- | --- | --- |
| `main` | 0.1.0 beta stable line | frozen until the 0.2.0 release |
| `release/0.1.0` | 0.1.0 beta maintenance branch | matches `v0.1.0-beta` |
| `0.2.0` | next-release simulator foundation work | active development |

`yanas net` is an **offline local tool**: it requires no internet access and
contacts no external services. Install it, run it, and keep all scenes, captures,
and outputs on the local machine.

The engine runs on a logical clock, wire formats are byte-accurate, and the
sources are dependency-free and comment-free (all documentation is here and in
`DEVELOPMENT_LOG.md`). Version: `VERSION` (currently 0.2.0 development).

---

## Table of contents

1. [Overview](#overview)
2. [Features](#features)
3. [Architecture](#architecture)
4. [Frame flow](#frame-flow)
5. [Project structure](#project-structure)
6. [Core module reference](#core-module-reference)
7. [Device module reference](#device-module-reference)
8. [Engine module reference](#engine-module-reference)
9. [Wire formats](#wire-formats)
10. [Building](#building)
11. [Hardware modeling (0.2.0)](#hardware-modeling-020)
12. [Quick start](#quick-start)
13. [Behavior details](#behavior-details)
14. [Design notes](#design-notes)
15. [Status and roadmap](#status-and-roadmap)

---

## Overview

The simulator models a small network out of discrete objects:

- **Values** (`Ipv4`, `Ipv4Subnet`, `Mac`) describe addresses.
- **Protocol messages** (`EthernetFrame`, `ARP`, `IpPacket`) describe what is
  sent, each with a byte codec.
- **Interfaces** (`Port`) attach a device to a wire.
- **Links** (`Link`) connect exactly two ports and move frames between them.
- **Devices** (`Device` base; `EndDevice`, `Switch`, `Router`) decide what to do
  with a received frame.
- **ArpAgent** is a shared component used by hosts and routers for ARP caching
  and request/reply handling.

The design favors clarity and determinism over raw performance. Source files are
comment-free; all documentation lives in this README and `DEVELOPMENT_LOG.md`.

## Features

- IPv4 addresses with strict parsing/validation and big-endian conversion.
- CIDR subnets: prefix→mask, broadcast, membership test, `a.b.c.d/prefix` parsing.
- MAC addresses: parse/format, ordering, zero and broadcast addresses.
- Ethernet frames with EtherType and an opaque byte payload.
- ARP request/reply with a standard 28-byte wire format and factory helpers.
- IPv4 packets with a 20-byte header, TTL handling, header checksum, and a byte codec.
- IPv4 fragmentation and reassembly: egress links emit MTU-sized fragments and
  ingress ports reassemble them with bounded, timeout-pruned buffers. DF
  datagrams that exceed a router egress MTU trigger ICMP Fragmentation Needed.
- IPv6 fragmentation and reassembly: hosts emit RFC 8200 fragment headers for
  oversized packets, routers forward fragments and return ICMPv6 Packet Too
  Big, and end hosts reassemble them while caching the reported path MTU.
- IPv6 host addressing, Neighbor Discovery (NS/NA), ICMPv6 `ping6`, connected
  and static IPv6 routes, router forwarding with 128-bit longest-prefix
  matching and NDP next-hop resolution, ICMPv6 errors, `ping6`/`traceroute6`,
  `ping6` timeouts, `nd6-table`, and IPv6 ACLs.
- IPv6 SLAAC: routers advertise prefixes (`ra`, periodic + solicited) and hosts
  form EUI-64 addresses plus a default gateway (`slaac`).
- Ports and point-to-point links with automatic back-reference wiring.
- Host behavior: ARP resolution and an ARP cache.
- Switch behavior: MAC learning, flooding, unicast forwarding, MAC-table aging,
  and ingress port mirroring (`span`).
- Router behavior: longest-prefix routing table, TTL handling, next-hop ARP,
  MAC-header rewrite, and automatic connected routes per configured port.
- Policy-based routing (`pbr`): ordered source/destination/protocol match rules
  override the destination route table with an explicit next hop.
- VRF (`vrf`, `vrf-route`): interface-to-VRF assignment with separate
  connected/static route tables and VRF-scoped egress lookup.
- Shared ARP agent for hosts and routers (time-based cache aging + request/reply).
- VLAN: port-based isolation on access ports plus 802.1Q trunk tagging across
  switches, carried in a real TPID/TCI header on the frame.
- Spanning Tree (STP): 802.1D-style root election and Blocking/Learning/Forwarding
  port states with forward delay, enabled per switch.
- STP reconvergence on link up/down (with MAC flush) and per-port rx/tx/drop counters.
- STP Hello/Max-Age keepalives and 802.1w RSTP (`set-stp-mode`) with
  proposal/agreement handshakes, synchronization, and rapid re-convergence.
- STP edge hardening: per-port `set-stp-portfast` immediate forwarding and
  `set-stp-bpdu-guard` err-disable on received BPDUs, with `recover`.
- LLDP neighbor discovery (`lldp on|off`, `lldp-table`): hosts, switches, and
  routers exchange chassis/port/TTL TLVs over `01:80:c2:00:00:0e`; entries age
  out after their advertised TTL.
- SNMPv2c agent (`snmp`, `snmp-get`, `snmp-set`, `snmp-trap`): community
  check, sysDescr/sysName/sysContact/sysLocation/sysUpTime, interface table,
  octet counters, writable system MIB objects, and SNMPv2-Trap PDUs over
  UDP 161/162. SNMPv3 USM (`snmp-v3`, `snmp-get3`, `snmp-set3`, `snmp-set3p`)
  adds engine discovery, noAuthNoPriv, HMAC-MD5-96/HMAC-SHA-96 authentication,
  and authPriv with AES-128-CFB privacy using localized privacy keys.
- Switch port security (`port-security`): per-port learned-MAC limits with
  drop or shutdown violations; `port-security-status` reports violations and
  secure MACs.
- Broadcast/multicast storm control (`storm-control`): per-port token buckets
  with drop counters.
- LACP link aggregation (`lacp`, `lacp-status`): actor/partner negotiation,
  synchronized member selection with per-flow hashing, single-copy flooding,
  and failover when a member link drops.
- DHCP snooping and ARP inspection (`dhcp-snooping`, `arp-inspection`):
  trusted-server enforcement, lease bindings, and unbound ARP drop on
  untrusted ports.
- Frame capture to `.pcap`, JSON topology `save` / `load`, and a bounded `run`.
- ICMP: echo (ping) with RTT + timeout, Time Exceeded, and Destination Unreachable.
- Hosts queue outbound traffic behind automatic ARP resolution and keep a gateway.
- Event-driven, delayed frame delivery with an optional event trace.
- Engine-owned logical time for deterministic, single-threaded simulation.
- Makefile (optional Lua via `LUA=1`/pkg-config) and CMake builds.
- Lua scenario scripting (real Lua 5.4; direct `topo` API plus `exec` / `run` / `log`).
- Editing/automation: `remove-device`/`remove-port`/`disconnect`/`rename-device`/
  `set-ip`, `state` JSON snapshots, and Ctrl-C to interrupt a long run.
- Diagnostics and visualization: `devices`/`links`/`ports`/`routes`/`arp-table`/
  `mac-table`/`drop-stats`, `traceroute`, and `export dot|svg` (diagram without a GUI).
- UDP datagrams with a configurable per-host echo service (`udp-echo`/`udp-send`).
- QoS DSCP marking, remark maps, policing, shaping, and strict-priority queues
  (`qos-mark`, `qos-remark`, `qos-police`, `qos-shape`, `qos-priority`,
  `qos-status`), carried in the IPv4 TOS byte and visible to receivers.
- IPv4 multicast host groups (`igmp-join`/`igmp-leave`, `multicast-send`) with
  IGMPv2 snooping switches that prune multicast flooding to member ports.
- Static multicast routing (`mroute`): routers forward joined multicast groups
  from an input interface to explicit output interfaces.
- PIM-SM (`pim`, `pim-status`, `pim6`, `pim6-status`): IPv4/IPv6 static-RP
  shared trees with Hello neighbor discovery, IGMP/MLD-triggered Join/Prune
  propagation, Register encapsulation/Register-Stop with null-Register
  suppression, source-specific Join/Prune state with RPF ingress checks,
  last-hop SPT switch with shared-tree prune, Bootstrap/BSR-assisted dynamic
  RP selection with group-to-RP prefix masks and candidate-RP advertisements,
  Hello-based DR election and neighbor holdtime expiry, per-interface Assert
  metric/preference winner/loser suppression, periodic Join refresh and
  state expiry, decapsulation to downstream receivers, and status counters.
  BSR and candidate-RP configuration survives save/load, and a reloaded scene
  re-advertises local candidate RPs to the elected BSR so dynamic RP selection
  resumes without manual reconfiguration.
- IPv6 multicast: `join-group6`/`leave-group6` with MLDv1/v2 reports, MLDv2
  snooping switches (`mld-snooping`/`mld-status`), IPv6 multicast sends
  (`multicast6-send`), and static IPv6 multicast routes (`mroute6`).
- Real TCP service and client (`tcp-listen`/`tcp-connect`): three-way handshake,
  sequence/ACK, out-of-order reassembly, RTT-based RTO with oldest-unacked
  retransmission, RST (including resets for unmatched segments), basic
  zero-window probing, tunable keepalive (`tcp-keepalive`), simultaneous
  open/close, PAWS for timestamps, FIN/TIME_WAIT, slow-start/congestion-avoidance,
  MSS negotiation, window scaling, SACK (including DSACK and SACK-based recovery
  with cwnd undo) and TCP timestamps (RTT sampling), with delayed ACK, Nagle and
  validated RST handling. Congestion control is selectable (Reno/CUBIC-style)
  via `tcp-congestion`; Tail Loss Probe (`tcp-tlp`), PRR-style recovery pacing
  (`tcp-prr`), RACK-style SACK loss detection (`tcp-rack`) and optional
  token-paced transmission (`tcp-pacing`) improve recovery; ephemeral local
  ports are collision-checked and configurable (`tcp-port-range`). ECN
  negotiation, CE echo and router CE marking (`ecn-mark`) are supported; TCP
  MSS follows the configured link MTU. TCP segments set DF, data sizing accounts
  for timestamp options, and ICMP Fragmentation Needed lowers the path MTU and
  re-segments unacked data. `tcp-plpmtud` enables packetization-layer PMTUD:
  binary-search probe segments grow the validated path MTU up to the local link
  MTU, with black-hole rollback and base-MSS fallback. `tcp-send` appends data to
  an established connection. `tcp-status` reports `mss=`, `pmtu=`, and
  `plpmtud=on|off`.
  Listener backlog is bounded with
  stateless SYN cookies; each host is capped at 256 concurrent connections with
  dropped/reset counters and `tcp-status`.
  `tcp-lite-*` remains as a deprecated legacy lightweight transport and is **not** TCP.
- DHCP server/client with relay (`dhcp-server`/`dhcp-client`/`dhcp-relay`),
  configurable pool, gateway, DNS option and lease time; leases renew at 50%,
  rebind at 87.5%, expire/reclaim server-side, and can be released with
  `dhcp-release`. IPv6 DHCP server/client (`dhcp6-server`/`dhcp6-client`) assigns
  IA_NA addresses over UDP 546/547 with lease bindings and DNS option support;
  `dhcp6-relay` forwards Relay-Forward/Relay-Reply messages across subnets;
  DHCPv6 prefix delegation (`dhcp6-pd-server`/`dhcp6-pd-client`) leases IA_PD
  prefixes from a configurable base with per-client bindings and persistence,
  including delegated-prefix operation through a DHCPv6 relay.
  DNS server/client
  (`dns-server`/`dns-record`/`dns-cname`/`dns-query`) with A, AAAA, multiple-A,
  CNAME, PTR (reverse index), MX, NXDOMAIN/NODATA, configurable TTL (`dns-ttl`)
  and a TTL-honoring client cache with positive and negative caching (SOA TTL,
  `dns-negative-ttl`), bounded LRU (`dns-cache-size`) and TTL clamps
  (`dns-ttl-bounds`). Resolvers support retry/failover (`dns-resolver`,
  `dns-retry`), strict response validation, EDNS0, automatic DNS-over-TCP
  fallback, authoritative zones with SOA/NS records, delegation referral
  following (including no-glue NS resolution), wildcard A/CNAME/MX records, and
  authoritative AXFR over TCP (`dns-axfr`) with source ACLs
  (`dns-axfr-allow`) and TSIG authentication (`dns-tsig`,
  `dns-tsig-require`, HMAC-MD5/SHA-1/SHA-256); dynamic DNS UPDATE with
  source ACLs and TSIG (`dns-update-add`/`dns-update-del`), with per-RRset TTLs
  and value-dependent prerequisites (`dns-update-check`). Primary/secondary
  zones, SOA serial bumps and NOTIFY-driven AXFR refresh are supported, with
  SOA refresh/retry/expire timers and SERVFAIL for expired secondary data.
  Secondary refresh uses IXFR with automatic AXFR fallback; `dns-ixfr` provides
  incremental transfer diagnostics. DHCP can configure the host DNS server.
- Source NAT/PAT and inbound port forwarding on routers (`nat`, `nat-port`,
  `nat-table`): rewrites TCP/UDP/ICMP, recomputes TCP checksums, and supports
  address overloading plus DNAT to inside hosts.
- RIP v2 dynamic routing (`rip`, `rip-status`): multicast updates over UDP 520,
  route tags and next-hop entries, split horizon with poison reverse, triggered
  updates, infinity metric, learned-route timers, and longest-prefix/metric
  route selection.
- OSPFv2 (`ospf`, `ospf-status`): RFC 2328 packets, Hello / neighbor state
  machine, DR/BDR election, per-area LSDB aging/refresh with DD/LSR/LSU/LSAck
  exchange and retransmission, Dijkstra SPF routes, ABR Type 3 summaries,
  Type 4 ASBR summaries, Type 5 external routes (`ospf-external`), default
  origination (`ospf-default-originate`), connected/static redistribution
  (`ospf-redistribute`), area range summaries (`ospf-summary`), stub and
  NSSA areas (`ospf-area-type`) with Type 7 translation, backbone virtual
  links through a transit area (`ospf-virtual-link`), interface cost/passive
  policy, and simple-password, MD5, SHA-1 or SHA-256 authentication (`ospf-auth`).
- OSPFv3 (`ospf6`, `ospf6-status`): IPv6 link-state routing with Hello /
  adjacency formation, DR/BDR election and Network-LSAs, Database Description,
  LSR/LSU/LSAck exchange, Router/Intra-Area-Prefix/Link LSAs, SPF route
  installation, per-interface areas/cost/passive policy, ABR Inter-Area-Prefix
  summaries and Type 4 ASBR reachability, stub/NSSA areas with Type 7
  translation, backbone virtual links, and AS-External routes with
  default-originate and connected/static redistribution (`ospf6-area`,
  `ospf6-area-type`, `ospf6-virtual-link`, `ospf6-cost`, `ospf6-passive`,
  `ospf6-router-id`, `ospf6-external`, `ospf6-default-originate`,
  `ospf6-redistribute`) with IPv6 pseudo-header checksums, LSA aging/refresh,
  MaxAge withdrawal, and IPsec AH authentication
  (`ospf6-auth`: md5/sha1/sha256 with SPI and replay sequence).
- BGP over TCP: configured eBGP neighbors establish active/passive sessions on
  TCP 179, exchange OPEN/KEEPALIVE and UPDATE messages, install selected
  prefixes into the forwarding table, run 30-second keepalive / 90-second hold
  timers, and reconnect after session failure. Withdrawals and peer-down events
  remove paths; selected eBGP paths are re-advertised to other eBGP peers with
  the local AS prepended and AS-path loop rejection. iBGP peers exchange routes
  through route reflectors (`bgp-reflector`, `bgp-rr-client`) with
  ORIGINATOR_ID/CLUSTER_LIST loop prevention. Per-neighbor
  local-preference, outbound MED, prefix filters,
  inbound AS-path filters, outbound AS-path prepend, outbound community
  attachment (ASN:VALUE plus `internet`/`no-export`/`no-advertise`/
  `no-export-subconfed` semantics), route targets, inbound community/extended
  filters, per-neighbor prefix limits, administrative neighbor shutdown, and
  aggregate-address advertisement with summary-only suppression are supported.
- VRRP first-hop redundancy (`vrrp`, `vrrp-status`): priority election,
  1-second advertisements, master-down takeover, virtual MAC/ARP ownership,
  gratuitous ARP, per-interface groups, and `save`/`load` persistence.
- VRRPv3 for IPv6 (`vrrp6`, `vrrp6-status`): priority election, multicast
  advertisements, virtual MAC/ND ownership, gratuitous neighbor advertisements,
  failover, and scene persistence.
- Link impairment (`set-link ... loss/dup/jitter/mtu/clear`) for reliability
  testing and MTU-driven fragmentation.
- Per-router ACLs (in/out, allow/deny by source/destination prefix and protocol).
- Terminal topology `map` and a tree generator (`generate tree`) for scale tests.

## Architecture

The project is layered; each layer depends only on lower layers.

```
+--------------------------------------------------------------+
| device layer   Device (abstract; portList, virtual OnFrame)  |
|                ├─ EndDevice   (host: ARP)                    |
|                ├─ Switch      (L2: learning + forwarding)    |
|                └─ Router      (L3: routing + forwarding)     |
|                ArpAgent      (shared ARP: cache + handling)  |
+--------------------------------------------------------------+
| interface      Port  (mac, ip/subnet, link*, owner*)         |
+--------------------------------------------------------------+
| link layer     Link  (point-to-point, two ports)             |
+--------------------------------------------------------------+
| core layer     Ipv4  Ipv4Subnet  Mac                         |
|                EthernetFrame  ARP  IpPacket                  |
|                ByteIO (big-endian codec)  Aging (map aging)   |
+--------------------------------------------------------------+
| engine layer   Clock (time iface)  Engine (queue + time)     |
+--------------------------------------------------------------+
```

Object relationships:

- A `Device` owns one or more `Port` objects (`std::vector<Port*> portList`).
- Each `Port` points to at most one `Link` (`Port::link`) and back to its owning
  device (`Port::owner`, a `Device*`).
- A `Link` connects exactly two `Port`s (`Link::A`, `Link::B`).
- Header files use forward declarations for types only referenced by pointer, so
  the `Port` / `Link` / `Device` relationship is not a circular-include problem.

## Frame flow

Transmission is an event-driven, delayed pipeline. Frames travel as `FramePtr`
(`std::shared_ptr<const EthernetFrame>`), so forwarding and flooding share one
immutable frame instead of copying payloads.

```
1. A device builds a frame: make_shared<const EthernetFrame>(...).
2. device -> port->Send(FramePtr)
3. Port::Send       -> link->Transmit(this, FramePtr)
4. Link::Transmit   -> scheduler->ScheduleAfter(delay, FrameDelivery{peer, FramePtr})
                       (no scheduler set -> synchronous fallback: peer->Receive)
5. Engine advances the clock to the event time, then FrameDelivery::Execute
6. Port::Receive    -> owner->OnFrame(this, FramePtr)   (virtual dispatch)
7. Device::OnFrame  -> inspect frame->type and handle (ARP, IPv4)
```

Because `Port::Receive` calls `owner->OnFrame`, and `owner` is a `Device*`, a
single `Port` implementation can serve a host, a switch, or a router. The port
does no protocol logic; it only moves frames between the device and the link.

## Project structure

```
Internet/
├── .vscode/                 # VS Code IntelliSense configuration
├── app/
│   └── main.cpp             # CLI: interactive + file-driven simulation
├── core/                    # protocol data types
│   ├── ByteIO.hpp           # big-endian read/write helpers (header-only)
│   ├── Aging.hpp            # generic map-entry aging helper (header-only)
│   ├── Ipv4.hpp / .cpp
│   ├── Ipv4Subnet.hpp / .cpp
│   ├── Mac.hpp / .cpp
│   ├── EthernetFrame.hpp / .cpp
│   ├── ARP.hpp / .cpp
│   ├── IpPacket.hpp / .cpp
│   ├── UdpDatagram.hpp / .cpp
│   ├── TcpSegment.hpp / .cpp
│   ├── DhcpMessage.hpp / .cpp
│   ├── DnsMessage.hpp / .cpp
│   └── Lldp.hpp / .cpp     # LLDP TLV codec
├── device/                  # networked devices and interfaces
│   ├── Device.hpp / .cpp    # abstract base
│   ├── ArpAgent.hpp / .cpp  # shared ARP cache + request/reply
│   ├── EndDevice.hpp / .cpp # host core (IP/IPv6/TCP/DHCP)
│   ├── end/
│   │   └── EndDeviceDns.cpp # DNS client/server, zones, cache, AXFR/IXFR
│   ├── Switch.hpp / .cpp    # Layer-2 switch (+ STP)
│   ├── StpBpdu.hpp / .cpp   # 802.1D Configuration BPDU codec
│   ├── Router.hpp / .cpp    # Layer-3 router
│   ├── router/
│   │   ├── RouterOspf.cpp   # OSPF state/LSDB/SPF/ABR
│   │   ├── RouterOspf6.cpp  # OSPFv3 IPv6 LSDB/SPF/summaries
│   │   ├── RouterDhcp.cpp   # DHCP relay
│   │   └── RouterBgp.cpp    # BGP sessions/transport
│   ├── FrameDelivery.hpp / .cpp # frame-delivery event
│   └── Port.hpp / .cpp
├── engine/                  # simulation engine
│   ├── Clock.hpp            # time source interface (header-only)
│   ├── Event.hpp / .cpp     # event base
│   ├── EventQueue.hpp / .cpp# ordered event queue
│   ├── Scheduler.hpp        # narrow scheduling interface
│   └── Engine.hpp / .cpp    # runtime: event queue + time
├── link/                    # link layer
│   └── Link.hpp / .cpp      # point-to-point wire (event-driven, delayed)
├── topo/                    # topology assembly + commands
│   ├── Topology.hpp / .cpp  # model + builder (owns devices/ports/links)
│   ├── TopoCommand.hpp / .cpp   # command parser/interpreter
│   └── CommandRunner.hpp / .cpp # shared line runner (CLI + Lua)
├── netstack/                # real TCP stack (state machine, reliability)
│   └── TcpConnection.hpp / .cpp
├── script/                  # bundled Lua bridge (static)
│   └── LuaScript.hpp / .cpp # Lua 5.4 direct topology API + exec/run/log
├── tests/                   # unit, fuzz, and scenario tests
│   ├── unit/unit_tests.cpp  # codec/addressing unit tests
│   ├── fuzz_parsers.cpp     # deterministic parser fuzzing
│   ├── run_tests.sh         # scenario runner
│   └── *.txt / *.want
├── examples/                # runnable example scenes and scripts
├── docs/                    # man page + user guide
├── legacy/                  # archived GUI/web front ends (not built)
├── Makefile                 # POSIX build system (make -> ysn)
├── win/
│   └── build.ps1            # PowerShell Windows build (MinGW, no cmd/make)
├── CMakeLists.txt           # alternative CMake build
├── .github/workflows/ci.yml # CI (gcc/clang + check + macOS + Windows)
├── .clang-tidy              # static-analysis config
├── COPYRIGHT                # GPLv3 copyright notice
├── LICENSE                  # GNU General Public License v3.0
├── SOURCE-CODE.md           # GPL source-availability statement
├── THIRD_PARTY_NOTICES.md   # Lua (MIT) notice
├── CONTRIBUTING.md
├── SECURITY.md
├── .gitignore
├── README.md
└── DEVELOPMENT_LOG.md
```

## Core module reference

### `Ipv4` — `core/Ipv4.hpp`

A 32-bit IPv4 address stored as `uint32_t value`; the most significant byte is
the first octet (192.168.1.2 → `0xC0A80102`).

| Member | Description |
|--------|-------------|
| `uint32_t value` | packed address |
| `Ipv4()` | `0.0.0.0` |
| `Ipv4(uint32_t)` | from raw value |
| `Ipv4(const std::string&)` | parse, throws `std::invalid_argument` on error |
| `Ipv4(uint8_t a, b, c, d)` | from four octets (cast to 32-bit before shifting) |
| `static bool TryParse(const std::string&, Ipv4&)` | non-throwing parse |
| `std::string ToString() const` | dotted decimal |
| `bool operator== / operator<` | comparison (ordering enables `std::map` keys) |
| `Ipv4 operator&(const Ipv4&) const` | bitwise AND (used for subnetting) |
| `static Ipv4 Any()` / `Broadcast()` | `0.0.0.0` / `255.255.255.255` |

Parsing rules: digits only, 1–3 digits per octet, value 0–255, exactly four
octets. `TryParse` never throws; the string constructor calls it and throws on
failure.

### `Ipv4Subnet` — `core/Ipv4Subnet.hpp`

A subnet in canonical form: a **network address** plus a **prefix length**.

| Member | Description |
|--------|-------------|
| `Ipv4 network` | network address (host bits zero) |
| `uint8_t prefix` | 0–32 |
| `Ipv4 Mask() const` | prefix → mask (`/24` → `255.255.255.0`) |
| `Ipv4 Broadcast() const` | `network | ~mask` |
| `bool Contains(const Ipv4&) const` | `(ip & Mask()) == network` |
| `static bool TryParse(const std::string&, Ipv4Subnet&)` | parses `a.b.c.d/prefix` |
| `std::string ToString() const` | `a.b.c.d/prefix` |
| `Ipv4Subnet(const Ipv4&, uint8_t prefix)` | validates prefix and normalizes network |

`Mask()` special-cases `prefix == 0` (a shift by 32 is undefined behavior). The
constructor clears host bits so `Contains` is always meaningful.

### `Mac` — `core/Mac.hpp`

A 48-bit MAC address stored as `uint8_t bytes[6]`.

| Member | Description |
|--------|-------------|
| `uint8_t bytes[6]` | raw octets |
| `static bool TryParse(const std::string&, Mac&)` | accepts `aa:bb:cc:dd:ee:ff`, `-`, or continuous hex |
| `std::string ToString() const` | lowercase, colon-separated |
| `bool operator== / != / <` | byte-wise lexicographic ordering |
| `bool IsGroup() const` | I/G bit test: first octet LSB (group/multicast) |
| `static Mac Zero()` / `Broadcast()` | `00:00:00:00:00:00` / `ff:ff:ff:ff:ff:ff` |

The least-significant bit of the first octet is the I/G bit (1 = group address);
switches use it to decide learning and flooding.

### `EthernetFrame` — `core/EthernetFrame.hpp`

A Layer-2 frame. The payload is opaque bytes so any protocol can ride inside.

| Member | Description |
|--------|-------------|
| `Mac dst`, `Mac src` | destination / source MAC |
| `uint16_t type` | inner EtherType (0x0800 / 0x0806) |
| `std::vector<uint8_t> payload` | carried bytes |
| `bool hasVlanTag`, `uint16_t vlanId`, `uint8_t vlanPcp`, `bool vlanDei` | optional 802.1Q tag (VID / PCP / DEI) |
| `WithVlan(vid, pcp, dei)` / `WithoutVlan()` | return a copy with the tag set / cleared |
| `std::vector<uint8_t> ToBytes() const` | real wire bytes (inserts TPID `0x8100` + TCI when tagged) |
| `static bool TryFromBytes(...)` | parse wire bytes, recognizing the 802.1Q header |
| `static constexpr uint16_t kVlanTpid = 0x8100` | 802.1Q TPID |
| `static constexpr uint16_t kIPv4 = 0x0800` | IPv4 EtherType |
| `static constexpr uint16_t kARP  = 0x0806` | ARP EtherType |
| `bool IsBroadcast() const` | `dst == Mac::Broadcast()` |
| `bool operator== const` | compares all fields incl. tag + payload |
| `std::string ToString() const` | debug form (shows `vlan=<id>` when tagged) |

`FramePtr = std::shared_ptr<const EthernetFrame>` is the shared, immutable handle
passed across the pipeline; forwarding and flooding share one frame.

A tagged frame serializes as `[dst][src][0x8100][TCI][inner EtherType][payload]`
— the real 802.1Q layout; an untagged frame is `[dst][src][EtherType][payload]`.

### VLAN / 802.1Q

- Access port: untagged; a frame's VLAN is the port's PVID (`set-vlan`).
- Trunk port: tagged; egress frames carry an 802.1Q header and the ingress VLAN is
  read from the tag (untagged ingress maps to the native VLAN, `set-trunk <port> [vid]`).
- The switch forwards only within the ingress VLAN and rewrites the tag on egress
  (push on a trunk, pop on an access port). Ports left at VID 0 share one L2 segment.

### Spanning Tree (STP)

- Per-switch, opt-in via `set-stp <switch> on` (off by default so non-STP scenes
  are unchanged).
- Classic 802.1D idea: bridges exchange Configuration BPDUs (`StpBpdu`, a 35-byte
  codec) carrying root ID, root path cost, and sender bridge/port ID. The lowest
  bridge ID wins the root election; every other bridge picks a root port, and the
  ports that would close a loop become Blocking (they neither forward nor learn).
- Bridge ID = `<priority>:<mac>`; priority defaults to 32768
  (`set-bridge <switch> <prio>`); the bridge MAC is the lowest port MAC.
- `stp-status <switch>` prints the root/cost plus each port's forwarding/blocking
  state.
- Ports step Blocking -> Listening -> Learning -> Forwarding through the forward
  delay (per-port timers); `stp-status` shows the live state.
- Link failure/recovery: `set-link <dev:idx> down|up` disables the wire, clears the
  affected BPDU state, flushes the MAC table, and re-runs the election, so the tree
  re-converges over the alternate path.
- Periodic Hello BPDUs refresh the topology; Max-Age expires stale neighbor info.
- `set-stp-mode <switch> rstp` enables IEEE 802.1w RSTP: version-2 BPDUs carry
  port-role/proposal/agreement/topology-change flags, superior proposals
  synchronize other ports, designated ports move to forwarding on agreement,
  and topology changes flush the MAC table (with a short fallback when no RSTP
  peer answers). Existing forwarding ports are left alone so steady-state
  topologies do not churn.
- BPDUs ride a private EtherType (`0x8E01`) instead of the real LLC/SNAP
  encapsulation.

### `ARP` — `core/ARP.hpp`

An ARP message with a standard 28-byte wire format.

| Member | Description |
|--------|-------------|
| `uint16_t op` | `kRequest = 1`, `kReply = 2` |
| `Mac senderMac`, `Ipv4 senderIp` | requester / responder |
| `Mac targetMac`, `Ipv4 targetIp` | query target |
| `std::vector<uint8_t> ToBytes() const` | serialize (28 bytes) |
| `static bool TryFromBytes(const std::vector<uint8_t>&, ARP&)` | deserialize (validates header) |
| `static ARP MakeRequest(Ipv4 senderIp, Mac senderMac, Ipv4 targetIp)` | target MAC = zero |
| `static ARP MakeReply(Ipv4 senderIp, Mac senderMac, Ipv4 targetIp, Mac targetMac)` | — |
| `bool IsRequest() const` / `IsReply() const` | op checks |
| `std::string ToString() const`, `operator==` | debug / compare |

### `IpPacket` — `core/IpPacket.hpp`

An IPv4 packet with a simplified (but standard-shaped) 20-byte header.

| Member | Description |
|--------|-------------|
| `uint8_t ttl` | time to live (default `kDefaultTtl = 64`) |
| `uint8_t protocol` | upper-layer protocol (TCP 6 / UDP 17 / ICMP 1) |
| `uint8_t ecn` | ECN codepoint (Not-ECT/ECT(0)/ECT(1)/CE) |
| `uint16_t identification` | IPv4 datagram ID (used for fragments) |
| `bool dontFragment` | DF flag |
| `bool moreFragments` | MF flag |
| `uint16_t fragmentOffset` | fragment offset in 8-byte units |
| `bool IsFragment() const` | true when MF is set or the offset is non-zero |
| `Ipv4 srcIp`, `Ipv4 dstIp` | addresses |
| `std::vector<uint8_t> payload` | carried bytes |
| `static constexpr uint8_t  kDefaultTtl = 64` | default TTL |
| `static constexpr size_t   kHeaderSize = 20` | header size in bytes |
| `std::vector<uint8_t> ToBytes() const` | 20-byte header + payload |
| `static bool TryFromBytes(const std::vector<uint8_t>&, IpPacket&)` | validates length, version, and header checksum |
| `void DecTtl()` | decrement TTL, guarding underflow at 0 |
| `bool operator== const`, `std::string ToString() const` | compare / debug |

The DSCP and ECN fields are carried; IP options are not modeled. Identification,
DF/MF and fragment offset are carried so links can fragment datagrams and ports
can reassemble them. Routers drop DF datagrams that exceed the egress link MTU and
return ICMP Fragmentation Needed with the next-hop MTU.
Version/IHL are fixed to `0x45` (IPv4, 20-byte header). This is sufficient for
routing logic and keeps the codec simple. `ToBytes` generates the header
checksum and throws `std::length_error` if the payload would overflow the 16-bit
total length; `TryFromBytes` validates the total-length field before slicing the
payload.

### `ByteIO` — `core/ByteIO.hpp`

Header-only big-endian (network byte order) helpers shared by `ARP` and
`IpPacket`:

```
AppendU8(buf, v)      AppendU16(buf, v)     AppendIpv4(buf, ip)   AppendMac(buf, mac)
ReadU8(buf, off)      ReadU16(buf, off)     ReadIpv4(buf, off)    ReadMac(buf, off)
```

`Read*` functions assume the caller has already validated the buffer length.

### `Aging` — `core/Aging.hpp`

Header-only generic aging helper shared by the switch MAC table and the ARP
cache:

```
template <class Table>
void AgeOutEntries(Table& table, uint64_t now, uint64_t timeout);
```

Erases entries whose `now - entry.lastSeen > timeout`. The mapped value is
expected to have a `uint64_t lastSeen` member; `now` is passed in by the caller
(no dependency on the engine).

## Device module reference

### `Device` — `device/Device.hpp` (abstract base)

| Member | Description |
|--------|-------------|
| `std::vector<Port*> portList` | owned interfaces |
| `virtual void AddPort(Port*)` | register a port (Router overrides to add connected routes) |
| `virtual void OnFrame(Port*, FramePtr) = 0` | per-device handling |
| `virtual ~Device() = default` | polymorphic destruction |
| (copy deleted) | non-copyable polymorphic base (prevents slicing) |

### `ArpAgent` — `device/ArpAgent.hpp` (shared ARP)

Used by both `EndDevice` and `Router`; owns a time-aged cache and request/reply
handling.

| Member | Description |
|--------|-------------|
| `struct Entry { Mac mac; uint64_t lastSeen; }` | one cache entry |
| `static constexpr uint64_t kTimeout = 300` | cache timeout (clock units) |
| `std::map<Ipv4, Entry> cache` | IP → (MAC, lastSeen) |
| `bool Lookup(Ipv4, Mac&)` | query; refreshes `lastSeen`, drops expired entries |
| `void HandleArp(Port*, const EthernetFrame&)` | age, answer requests, learn replies |
| `void SendArpRequest(Ipv4 targetIp, Port* outPort)` | broadcast a request out of a port |
| `void Learn(Ipv4, const Mac&)` | upsert a mapping and refresh `lastSeen` |
| `void AgeOut(uint64_t now)` | evict stale entries (via `AgeOutEntries`) |

### `EndDevice` — `device/EndDevice.hpp` (host)

| Member | Description |
|--------|-------------|
| `ArpAgent arp` | ARP cache + handling |
| `void OnFrame(Port*, FramePtr) override` | filter, then dispatch ARP |
| `void SendArpRequest(Ipv4 targetIp)` | pick egress port, then ARP request |
| `bool Lookup(Ipv4, Mac&)` | query the ARP cache |

### `Router` — `device/Router.hpp` (Layer-3 router)

| Member | Description |
|--------|-------------|
| `struct Route { Ipv4Subnet dst; Ipv4 nextHop; bool direct; }` | one route |
| `ArpAgent arp` | next-hop ARP resolution |
| `std::vector<Route> routeTable` | routing table |
| `void AddPort(Port*) override` | add port; auto-add a direct route when it has an IP |
| `void OnFrame(Port*, FramePtr) override` | ARP + IPv4 forwarding |
| `void AddRoute(Ipv4Subnet, Ipv4 nextHop, bool direct)` / `AddRoute(const Route&)` | add routes |
| `const Route* FindRoute(Ipv4) const` | longest-prefix match |
| `bool IsMyIp(Ipv4) const` | whether an IP belongs to a local port |
| `Port* PortForNextHop(Ipv4)` | egress port whose subnet contains an IP |

### `Switch` — `device/Switch.hpp` (Layer-2 switch)

| Member | Description |
|--------|-------------|
| `struct Entry { Port* port; uint64_t lastSeen; }` | one MAC-table entry |
| `static constexpr uint64_t kAgingTimeout = 300` | aging threshold (clock units) |
| `std::map<std::pair<uint16_t, Mac>, Entry> macTable` | (VLAN, MAC) → port + timestamp |
| `void OnFrame(Port*, FramePtr) override` | STP / learn / flood / forward with port-state gating |
| `void Emit(Port*, uint16_t vid, FramePtr)` | per-port egress: 802.1Q push/pop + STP gate |
| `void Flood(Port* except, uint16_t vlan, FramePtr)` | send within a VLAN except the ingress |
| `void AgeOut(uint64_t now)` | evict stale entries |
| `SetStpEnabled` / `SetBridgePriority` | enable 802.1D STP / set bridge priority |
| `RecomputeStp` / `HandleBpdu` / `SendBpdu` | root election, port roles, BPDU exchange |
| `stpRootMac`, `stpRootCost`, `stpRootPort` | current root view |
| `void PrintStp() const` | dump root + per-port forwarding/blocking |

### `Port` — `device/Port.hpp` (interface)

| Member | Description |
|--------|-------------|
| `Mac mac` | interface MAC |
| `bool hasIp` | whether an L3 address is configured |
| `Ipv4 ip`, `Ipv4Subnet subnet` | L3 address / subnet (when `hasIp`) |
| `bool hasIp6`, `Ipv6 ip6` | optional IPv6 host address |
| `Link* link` | attached link (nullptr if unconnected) |
| `Device* owner` | owning device |
| `void Send(FramePtr)` | hand a frame to the link |
| `void Receive(FramePtr)` | hand a received frame to the device |
| `void SetIp(Ipv4, uint8_t prefix)` | configure L3 address + subnet |
| `void Attach(Link*)` | bind to a link |
| `Port(Mac, Device*, Ipv4, uint8_t prefix, Link*)` | full constructor |

Switch ports typically have `hasIp == false`; host/router ports carry an address.

### `Link` — `link/Link.hpp` (point-to-point wire)

| Member | Description |
|--------|-------------|
| `Port* A`, `Port* B` | the two endpoints |
| `Link(Port*, Port*)` | connect, and make both ports point back at this link |
| `void Transmit(Port* from, FramePtr)` | schedule a delayed delivery to the other endpoint |
| `Port* Other(Port* from) const` | the endpoint opposite `from` (or nullptr) |
| `bool IsConnected() const` | both endpoints present |

## Engine module reference

### `Clock` — `engine/Clock.hpp`

A minimal time source: `virtual uint64_t Now() const = 0`. The `Engine` owns the
simulated time and implements `Clock`. Devices are given a `Clock*` via
`Device::SetClock` (and `ArpAgent` via its own `SetClock`), so no global clock is
used; each simulation is self-contained and deterministic.

### `Event` / `EventQueue` / `Scheduler` — `engine/`

- `Event` — abstract event with `time`, `seq`, `Execute(Engine&)`, `Name()`.
- `EventQueue` — `priority_queue<unique_ptr<Event>>` ordered by `(time, seq)`;
  `Push` / `Pop` / `Top` / `Clear` / `Empty` / `Size`.
- `Scheduler` — narrow interface (`ScheduleAfter`) so `Link` can schedule delayed
  deliveries without depending on the whole engine.

### `Engine` — `engine/Engine.hpp`

Owns the event queue and the simulated clock; implements `Scheduler` and `Clock`;
advances the clock as it processes events (single-threaded, deterministic).
Scenario-level parallelism runs one independent engine per thread, never threads
inside one event loop.

## Wire formats

### ARP (28 bytes, big-endian)

| Offset | Size | Field |
|-------:|-----:|-------|
| 0  | 2 | hardware type = `0x0001` (Ethernet) |
| 2  | 2 | protocol type = `0x0800` (IPv4) |
| 4  | 1 | hardware length = `6` |
| 5  | 1 | protocol length = `4` |
| 6  | 2 | operation (`1` request / `2` reply) |
| 8  | 6 | sender MAC |
| 14 | 4 | sender IP |
| 18 | 6 | target MAC |
| 24 | 4 | target IP |

### IPv4 packet header (20 bytes, big-endian)

| Offset | Size | Field |
|-------:|-----:|-------|
| 0  | 1 | version/IHL = `0x45` |
| 1  | 1 | TOS = DSCP/ECN |
| 2  | 2 | total length (header + payload) |
| 4  | 2 | identification |
| 6  | 2 | DF/MF flags + fragment offset |
| 8  | 1 | TTL |
| 9  | 1 | protocol |
| 10 | 2 | header checksum (generated/verified) |
| 12 | 4 | source IP |
| 16 | 4 | destination IP |
| 20 | … | payload |

## Building

Build with the Makefile:

```sh
make            # -> ./ysn  (-Wall -Wextra -Werror)
make clean
```

The full quality gate runs the unit tests, parser fuzzing, and the scenario suite
under AddressSanitizer + UndefinedBehaviorSanitizer:

```sh
make test       # -Werror + ASan/UBSan unit + fuzz + scenario suite
make san        # unit + fuzz only, with leak detection
```

`make check` also runs a coverage gate, a bounded-memory soak, and a throughput
floor. Set `WERROR=0` to build without `-Werror`.

Lua 5.4 is bundled under `third_party/lua/` and linked statically into `ysn`
(and the Windows CLI) — no external Lua installation is required. Only a safe
subset is compiled (no `os`, `io`, `package`, or `debug`). See
`THIRD_PARTY_NOTICES.md`.

`make tidy` runs clang-tidy using `.clang-tidy` (advisory; requires clang-tidy).

`make dist` builds the binary and packages `ysn`, `win/`, `docs/`,
and licensing into `dist/yanas-net-<version>.tar.gz`. `make install
PREFIX=/usr/local` installs `ysn` and `docs/ysn.1`.

Native Windows build (PowerShell + MinGW-w64; Lua is bundled):

```powershell
powershell -ExecutionPolicy Bypass -File win\build.ps1   # -> ysn.exe
```

Both executables embed Lua 5.4 statically and carry an icon, version resource, and
DPI-aware manifest. See Packaging below.

Docker/CI:

```sh
docker build -t yanas-net .
docker run --rm -it -v "$PWD:/work" yanas-net
docker run --rm -v "$PWD:/work" yanas-net examples/01_two_hosts.txt
```

A composite GitHub Action is available at `.github/actions/ysn`; see
`docs/DOCKER.md`. Release images are published to GHCR on `v*` tags.

Positioning and comparisons: `docs/WHY.md`. Support options: `SUPPORT.md`.

Or with CMake presets (CTest runs unit tests; scenario suite on Unix):

```sh
cmake --preset default
cmake --build --preset default
ctest --preset default --output-on-failure
```

Use `--preset ninja` on systems with Ninja, or `--preset mingw` on Windows MinGW.

Or directly with `g++`:

```sh
g++ -std=c++17 -Wall -Wextra -Werror core/*.cpp device/*.cpp link/*.cpp \
    engine/*.cpp topo/*.cpp app/main.cpp -o ysn
```

Headers use relative includes (`"../core/..."`), so no `-I` flags are needed.

All build products are written under `build/`: object and dependency files in
`build/obj/<layer>/`, the Lua archive in `build/lua/`, and sanitizer/coverage
binaries in `build/` (coverage uses `build/cov/`). Source directories are never
used as object output, and tests do not delete `build/` automatically.

## Packaging and signing

```sh
bash packaging/build-release.sh             # Linux/macOS beta tarball + checksums
powershell -File packaging\build-win.ps1   # Windows beta ZIP + checksums
powershell -File packaging\build-installer.ps1  # Windows setup.exe (license, dir, PATH)
powershell -File packaging\build-iso.ps1        # offline data ISO
```

- `packaging/build-release.sh` writes
  `dist/yanas-net-0.1.0-beta-<platform>.tar.gz`, a matching source archive,
  and `SHA256SUMS-<platform>.txt`.
- `packaging/build-win.ps1` writes
  `dist/yanas-net-0.1.0-beta-cli-win64.zip`, the source ZIP, and
  `dist/SHA256SUMS-win64.txt`.
- `packaging/build-installer.ps1` writes
  `dist/yanas-net-0.1.0-beta-setup.exe`: a per-user Windows installer with
  license acceptance, install-folder selection, optional user-PATH update, and
  an uninstall entry.
- `packaging/build-iso.ps1` writes `dist/yanas-net-0.1.0-beta.iso`, a
  non-bootable offline data ISO containing the installer, portable ZIP, source
  archives, docs, and checksums.
- `.github/workflows/release.yml` builds all three platforms for `v*` tags and
  publishes a prerelease with checksums and `RELEASE_NOTES.md`.
- `packaging/verify-release.sh` verifies checksums and Linux/macOS archive
  contents; `packaging/verify-release.ps1` does the same for Windows;
  `docs/RELEASE.md` has the complete checklist.
- `packaging/sign.ps1 -Pfx cert.pfx -Password ...` code-signs `ysn.exe` with
  `signtool` (bring your certificate; timestamped SHA-256).

## Code signing status

The 0.1.0 beta Windows binaries are unsigned. No code-signing certificate has
been obtained; signing is deferred until 1.0.0. See
[`CODE_SIGNING.md`](CODE_SIGNING.md) for the current verification status.

## Command-line interface

```sh
./ysn                     # interactive prompt (try `demo`)
./ysn scene.yn            # load a scene and exit
./ysn -i scene.yn         # load a scene, then stay interactive
./ysn script.txt          # run a line-command script
./ysn script.lua          # run a Lua script (bundled, sandboxed)
./ysn --help              # options, file types, examples
```

Project scaffolding: `ysn init [dir] [--template basic|ospf6|multicast] [--force]`
creates `lab.txt`, `README.md`, `.gitignore`, and `.ysn-project`.

Options: `-h/--help`, `--version`, `--features`, `-q/--quiet`,
`--keep-going`, `--no-lua`, `-i/--interactive`, `--json`, `--log <file>`,
`--digest`, `--expect-digest <hex>`, `--report`, `--check`, `--strict`, `--trace <file>`, `--jobs <n>`, `-f/--file <path>`. Files are chosen by extension: `.yn`/`.json` scene,
`.lua` script, otherwise a `.txt` line-command script.

`--jobs N file1 file2...` runs independent scenarios in parallel child processes
and prints results in input order; a failing scenario makes the batch fail.
`--trace` writes a deterministic JSONL event trace (time, seq, event name).
`--check` lints duplicate IPs/MACs, dead ports, unreachable next hops, protocol
state, and disconnections (`--strict` treats warnings as failures);
`--report` prints topology/protocol/state plus the digest; `--digest` prints a
deterministic SHA-256 of the final simulation state;
`--expect-digest` exits non-zero on mismatch. `tests/golden/corpus.txt` and
`tests/golden/traces.txt` are the cross-platform state/trace golden corpora
(`make golden`).

Exit codes: `0` success, `1` runtime/script error, `2` usage error. Script
errors are reported as `file:line: error: ...` and stop at the first error unless
`--keep-going` is given. Lua scripts run in a restricted sandbox (see Lua
scripting); `--no-lua` disables them entirely. A man page is in `docs/ysn.1`
(`make install` installs the binary and the man page).

`new` resets the scene; `demo` builds a sample 2-host + switch scene and pings it,
so a first run shows a result immediately. `guide two-host|switch|vlan|ospf6|bgp|nat|vrrp`
builds a ready-to-run lab (use `guide list`). `doctor` prints a quick health
check and `version` prints the running version. On Windows the same CLI is
`ysn.exe`. Editing commands (`remove-device`, `remove-port`, `disconnect`,
`rename-device`, `set-ip`) and `state` (a JSON snapshot) support automation;
Ctrl-C interrupts a running `run`.

Interactive use adds history (`↑`/`↓`), Tab completion (commands and device
names), Home/End, and Ctrl-A/E/U/K, saved to `~/.yanas_history` (Windows uses
plain line input). Comfort aliases: `?`/`h` = `help`, `ls` = `devices`,
`ll` = `links`, `q` = `quit`, and `show <command>` runs the command (for
example `show routes R1`, `show arp PC1`, `show ipv6 route R1`, or
`show status`). `cls` = `clear`, `hist` = `history`. Tab completion covers commands, devices/ports, `help`, `guide`, `show` targets, and `export`.
`help <prefix>` lists matching commands, `help topics` groups
commands by area, `draw [root]` prints an ASCII topology tree, unknown
commands suggest the closest name, and errors add
context hints (`devices`/`map`/`ports`/`routes`). `history [n]` shows recent
commands and `clear` clears the terminal; `search <keyword>` finds commands by usage text, and `cheatsheet`
(aliases `quickstart`/`cheat`) prints a compact terminal quick reference.
`--json` emits NDJSON (one record per command plus a final
`summary` carrying the `state`); `--log <file>` also appends those records. Both
require a file argument.

### Limits

Hard caps protect against runaway input: 4096 devices; 65536 ports (1024 per
device); 65536 links; a 5,000,000-event queue (the run halts); pcap 2,000,000
frames / 256 MiB; scripts 16 MiB / 1,000,000 lines; scenes 100,000 commands; Lua
4 MiB / 50M instructions.

Each line is one command (`#` starts a comment):

```
add-device <name> end|switch|router
add-port   <device> <mac> [<ip>/<prefix>]     # no ip = L2 (switch) port
connect    <dev:idx> <dev:idx> [delay]         # e.g. connect PC1:0 SW1:0
add-route  <router> <dst/p> <next-hop-ip>      # static routes (connected auto)
pbr        <router> <src/p> <dst/p> <proto|any> <next-hop> | clear
pbr-status <router>                            # ordered policy rules
vrf        <router> create <name> | <dev:idx> <name|default>
vrf-route  <router> <vrf> <dst/p> <next-hop>
vrf-status <router>
set-vlan   <dev:idx> <vid>                     # access port in VLAN <vid>
set-trunk  <dev:idx> [native-vid]              # 802.1Q trunk (tagged); native default 1
set-stp    <switch> on|off                     # enable/disable spanning tree
set-stp-mode <switch> stp|rstp                 # 802.1D STP or 802.1w RSTP
set-stp-portfast <switch> <dev:idx> on|off     # edge port immediate forwarding
set-stp-bpdu-guard <switch> <dev:idx> on|off|recover  # err-disable on BPDU
set-bridge <switch> <priority>                 # bridge priority (default 32768)
stp-status <switch>                            # print root + per-port state
span       <switch> <src-dev:idx> <dst-dev:idx> | off  # ingress port mirroring
lldp       <device> on|off                     # LLDP advertisement + discovery
lldp-table <device>                            # learned LLDP neighbors
snmp       <device> on <community>|off         # SNMPv2c agent
snmp-status <device>
snmp-name  <device> <text...>
snmp-contact <device> <text...>
snmp-location <device> <text...>
snmp-get   <host> <agent-ip> <community> <oid> # query an agent
snmp-set   <host> <agent-ip> <community> <oid> <value...>
snmp-trap  <host> <manager-ip> <community> <trap-oid>
snmp-v3    <device> on <user> <none|md5|sha1> [password] [priv] | off
snmp-v3-status <device>
snmp-get3  <host> <agent-ip> <user> <none|md5|sha1> <password|-> <oid> [priv]
snmp-set3  <host> <agent-ip> <user> <none|md5|sha1> <password|-> <oid> <value...>
snmp-set3p <host> <agent-ip> <user> <md5|sha1> <password> <oid> <value...>
vrrp       <router> <dev:idx> <vrid> <vip> [priority] | <dev:idx> off | clear
vrrp-status <router>                           # groups, state, master
vrrp6      <router> <dev:idx> <vrid> <virtual-ip6> [priority] | <dev:idx> off | clear
vrrp6-status <router>
port-security <switch> <dev:idx> max <count> [shutdown|drop] | off | clear
storm-control <switch> <dev:idx> broadcast|multicast <pps> | off | clear
port-security-status <switch>                  # security/storm counters
dhcp-snooping <switch> on|off | dhcp-snooping <switch> trust <dev:idx> on|off
arp-inspection <switch> on|off
dhcp-snooping-status <switch>                  # trust + DHCP bindings
lacp       <switch> <dev:idx> <key> [active|passive] | off | clear
lacp-status <switch>                           # member sync/partner state
set-link   <dev:idx> down|up|loss|dup|jitter|mtu|clear
stats      <device>                            # per-port rx/tx/drop counters
drop-stats <device>                            # per-port drop-reason breakdown
devices | links                                # list devices / links
ports      <device>                            # port table (MAC/IP/VLAN/STP/counters)
routes     <router>                            # routing table
arp-table  <device>                            # ARP cache
mac-table  <switch>                            # MAC table
traceroute <device> <target-ip> [max-hops]     # ICMP traceroute
traceroute6 <device> <ipv6> [max-hops]         # ICMPv6 traceroute
export     dot|svg <file>                      # export topology diagram
udp-echo   <device> on|off [port]              # UDP echo service
udp-send   <device> <ip> <dport> [df] [dscp <n>] <text...>  # send a UDP datagram
udp-sink   <device> on|off [port]              # UDP counters-only sink
udp-sink-status <device>
udp-flow   <device> <dst> <dport> <count> <size> <interval>
udp-flow-stop <device>
udp-flow-status <device>
multicast-send <device> <group> <dport> <text...> # send IPv4 multicast
igmp-join  <device> <group>                    # join a multicast group
igmp-leave <device> <group>                    # leave a multicast group
igmp-snooping <switch> on|off                  # prune multicast flooding
igmp-status <switch>                           # group-to-port memberships
join-group6 <device> <group6> [port-index]     # join an IPv6 multicast group
leave-group6 <device> <group6>                 # leave an IPv6 multicast group
multicast6-send <device> <group6> <dport> <text...>
mld-snooping <switch> on|off                   # prune IPv6 multicast flooding
mld-status <switch>                            # IPv6 group-to-port memberships
mld6-status <device>                           # joined groups and received count
mroute     <router> <group> <in-dev:idx> <out-dev:idx...> | clear
mroute-status <router>
mroute6    <router> <group6> <in-dev:idx> <out-dev:idx...> | clear
mroute6-status <router>
pim        <router> on <rp-ip> | off          # PIM-SM static RP
pim-status <router>                           # groups, neighbors, counters
pim6       <router> on <rp-ip6> | off         # PIM-SM IPv6 static RP
pim6-status <router>                          # IPv6 groups, neighbors, counters
pim-bsr    <router> on|off <priority>         # candidate BSR
pim-crp    <router> on <rp-ip> <priority> [group/prefix|default] | clear
pim6-bsr   <router> on|off <priority>
pim6-crp   <router> on <rp-ip6> <priority> [group6/prefix|default] | clear
tcp-listen <device> on|off [port]              # real TCP echo service
tcp-connect <device> <ip> <port> [text...]     # real TCP client
tcp-send   <device> <text...>                  # send on an established connection
tcp-keepalive <device> on [idle interval count]|off
tcp-status <device>                            # connections, RTO/mss/pmtu/counters
tcp-backlog <device> <1-1024>                  # half-open SYN backlog
tcp-congestion <device> reno|cubic             # select congestion control
tcp-tlp <device> on|off                        # Tail Loss Probe
tcp-prr <device> on|off                        # proportional recovery pacing
tcp-rack <device> on|off                       # RACK-style loss detection
tcp-pacing <device> on|off                     # paced transmission
tcp-plpmtud <device> on|off                    # RFC 8899-style PMTU probing
tcp-port-range <device> <min> <max>            # ephemeral local ports
ecn-mark <router> <dev:idx> on|off             # mark ECT data as CE
qos-mark <router> <dev:idx> <dscp|off>         # egress DSCP mark
qos-remark <router> <dev:idx> <from-dscp> <to-dscp> | clear
qos-police <router> <dev:idx> <pps|off>        # egress rate limit
qos-shape <router> <dev:idx> <pps|off>         # egress shaping queue
port-queue <dev:idx> on <pps> <packets> [bytes] [ecn-bytes] | off # per-port FIFO queue
queue-status <dev:idx>                         # queue depth, max depth, drops
qos-priority <router> <dev:idx> <dscp|clear>   # high-priority DSCP classes
qos-status <router>                            # marks, maps, policy, queues
dhcp-server <device> on <start> <end> <prefix> <gateway> [dns] | off
dhcp-client <device> [port-index]              # acquire a lease
dhcp-lease-time <device> <seconds>             # server lease duration
dhcp-release <device>                          # release the current lease
dhcp-relay  <router> <dev:idx> <server-ip>|off # relay DHCP across subnets
dhcp6-relay <router> <dev:idx> <server6>|off  # relay DHCPv6 across subnets
dhcp6-server <device> on <start6> <end6> <prefix> [dns6] | off
dhcp6-client <device> [port-index]
dhcp6-lease-time <device> <seconds>
dhcp6-status <device>
dhcp6-pd-server <device> on <base6> <length> [count] | off
dhcp6-pd-client <device> [port-index]
dhcp6-pd-status <device>
dns-server  <device> on|off                    # DNS A/CNAME/PTR/MX server
dns-ttl     <device> <seconds>                 # answer TTL (0 disables caching)
dns-negative-ttl <device> <seconds>            # NXDOMAIN/SOA negative TTL
dns-cache-size <device> <entries>              # bounded LRU capacity
dns-ttl-bounds <device> <min> <max>            # cache TTL clamps
dns-record  <device> <name> <ip> [ttl]          # add a static A record
dns-aaaa    <device> <name> <ipv6> [ttl]       # add a static AAAA record
dns-cname   <device> <alias> <target> [ttl]    # add a CNAME
dns-mx      <device> <name> <preference> <exchange> [ttl]
dns-zone    <device> <zone>                    # authoritative zone
dns-secondary <device> <zone> <primary-ip>     # secondary zone + initial AXFR
dns-notify-target <device> <zone> <ip> [ip...] # NOTIFY destinations
dns-notify  <device> <zone>                    # send NOTIFY manually
dns-ns      <device> <owner> <nameserver>      # NS/delegation
dns-soa     <device> <zone> <mname> <rname> [ttl serial refresh retry expire minimum]
dns-query   <device> [server-ip] <name> [A|AAAA|NS|SOA|PTR|MX]
dns-axfr    <device> <server-ip> <zone>        # zone transfer over TCP
dns-ixfr    <device> <server-ip> <zone> <serial> # incremental transfer diagnostic
dns-axfr-allow <device> <ip> [ip...] | any|none # AXFR source ACL
dns-tsig    <device> <key-name> <secret> [md5|sha1|sha256]
dns-tsig-require <device> on|off               # require TSIG for AXFR
dns-update-allow <device> <ip> [ip...] | any|none
dns-update-add <device> <server-ip> <zone> <name> <ip> [ttl]
dns-update-del <device> <server-ip> <zone> <name> [A|ANY]
dns-update-check <device> <server-ip> <zone> <name> <ip>
dns-resolver <device> <ip> [ip...] | off       # resolver list/failover
dns-retry   <device> <timeout> <attempts>      # per-server retry policy
nat        <router> on <inside-dev:idx> <outside-dev:idx> | off
nat-port   <router> tcp|udp <public-port> <inside-ip> <inside-port>
nat-table  <router>
rip        <router> on|off                     # RIP v2 dynamic routing
rip-status <router>                            # routes with metric/next hop
ospf       <router> on|off                     # OSPFv2 (single/multi-area)
ospf-router-id <router> <id>                   # explicit OSPF router ID
ospf-status <router>                           # interfaces, neighbors, LSDB, routes
ospf-auth  <router> none|simple <password>|md5|sha1|sha256 <key-id> <key>
ospf-cost  <router> <dev:idx> <1-65535>          # interface cost
ospf-passive <router> <dev:idx> on|off           # suppress Hellos
ospf-area  <router> <dev:idx> <area-id>          # per-interface OSPF area
ospf-area-type <router> <area-id> stub|nssa|normal    # area policy
ospf-virtual-link <router> <transit-area> <router-id> [clear]  # backbone virtual link
ospf-summary <router> <area-id> <prefix> [not-advertise] | clear
ospf-external <router> <ip/prefix> [metric]|clear  # Type 5 external route
ospf-default-originate <router> on|off [metric] [type1|type2]
ospf-redistribute <router> connected|static|off [metric] [type1|type2]
ospf6      <router> on|off                     # OSPFv3 (IPv6 intra/inter-area)
ospf6-router-id <router> <id>                  # explicit OSPFv3 router ID
ospf6-status <router>                          # interfaces, neighbors, LSDB, routes
ospf6-cost <router> <dev:idx> <1-65535>        # interface cost
ospf6-passive <router> <dev:idx> on|off        # suppress Hellos
ospf6-auth <router> <dev:idx> <none|md5|sha1|sha256> [password] [spi]
ospf6-area <router> <dev:idx> <area-id>        # per-interface OSPFv3 area
ospf6-area-type <router> <area-id> stub|nssa|normal
ospf6-virtual-link <router> <transit-area> <remote-router-id> <remote-ipv6> | clear
ospf6-external <router> <ipv6/prefix> [metric] [type1|type2] | clear  # AS-External route
ospf6-default-originate <router> on|off [metric] [type1|type2]
ospf6-redistribute <router> connected|static|off [metric] [type1|type2]
bgp        <router> on|off                     # BGP control-plane config
bgp-as     <router> <asn>                      # local AS
bgp-router-id <router> <ip>                    # BGP router ID
bgp-neighbor <router> <ip> <remote-as>         # configured BGP neighbor
bgp-network <router> <prefix>                  # local advertised network
bgp-network6 <router> <ipv6/prefix>            # local advertised IPv6 network
bgp-aggregate <router> <prefix> [summary-only] | clear  # aggregate advertisement
bgp-local-pref <router> <neighbor> <value>     # inbound local preference
bgp-med    <router> <prefix> <value>           # outbound MED
bgp-prepend <router> <prefix> <count>          # outbound AS-path prepend
bgp-filter <router> <neighbor> in|out allow|deny <prefix>  # ordered prefix filter
bgp-as-filter <router> <neighbor> allow|deny <asn>         # inbound AS-path filter
bgp-community <router> <prefix> <ASN:VALUE|well-known|clear>  # outbound communities
bgp-community-filter <router> <neighbor> allow|deny <ASN:VALUE|well-known>
bgp-route-target <router> <prefix> <ASN:VALUE|clear>          # outbound extended community
bgp-route-target-filter <router> <neighbor> allow|deny <ASN:VALUE>
bgp-max-prefix <router> <neighbor> <max>       # per-peer prefix limit
bgp-shutdown <router> <neighbor> on|off        # administrative shutdown
bgp-reflector <router> on|off                  # route-reflector role
bgp-rr-client <router> <neighbor> on|off       # mark an iBGP route-reflector client
bgp-path   <router> <peer> <prefix> <next-hop> <asn...>  # offline path injection
bgp-status <router>                            # neighbors, paths, selected RIB
tcp-lite-echo   <device> on|off [port]          # deprecated (NOT TCP)
tcp-lite-echo-client <device> <ip> <port> <text...>
acl        <router> in|out allow|deny <src/p> <dst/p> <proto|any>
acl6       <router> in|out allow|deny <src6/p> <dst6/p> <proto|any>
map                                            # ASCII topology map
generate   tree <depth> <fanout>               # build a large tree topology
remove-device <name>                           # delete a device (and its links)
remove-port   <dev:idx>                        # delete a port (and its link)
disconnect    <dev:idx>                        # remove the link on a port
rename-device <old> <new>                      # rename a device
set-ip     <dev:idx> <ip>/<prefix>             # change a port's IP/subnet
set-ip6    <dev:idx> <ipv6>[/prefix]           # enable a port's IPv6 address
state                                          # print a JSON snapshot
set-gateway <device> <gw-ip>                   # default gateway for a host
set-gateway6 <device> <gw-ipv6>                # IPv6 default gateway
add-route6 <router> <dst6/prefix> <next-hop-ip6>  # static IPv6 route
routes6    <router>                            # IPv6 routing table
arp        <device> <target-ip>                # inject an ARP request
nd6-table  <device>                            # IPv6 neighbor cache
ping       <device> <target-ip> [ttl]          # ICMP echo (auto-ARP, RTT)
ping6      <device> <ipv6>                     # ICMPv6 echo with NDP
ra         <router> <dev:idx> on|off           # IPv6 router advertisements
ra-status  <router>                            # advertised prefixes
slaac      <device> <dev:idx> on|off           # SLAAC client
run [duration] | wait [duration] | step [n] | trace on|off       # bounded run / idle wait / step / trace
pcap       <file> | pcap off                    # capture frames to a .pcap file
save       <file.yn> [redact]                   # export scene (.yn, JSON)
load       <file.yn>                            # build scene from .yn
lookup     <device> <ip>                       # print the device's ARP entry
bench      [n]                                 # measure event throughput
```

Example scene file:

```
add-device PC1 end
add-device PC2 end
add-port PC1 aa:aa:aa:aa:aa:01 192.168.1.1/24
add-port PC2 aa:aa:aa:aa:aa:02 192.168.1.2/24
connect PC1:0 PC2:0
arp PC1 192.168.1.2
```

In file mode the script controls time: call `run` (or `run <duration>`) where you
want the engine to advance. There is no implicit final drain.

## Lua scripting

Lua is bundled (statically linked), so `.lua` files run with no external Lua
installation. A `.lua` file is executed as a scenario and gets direct access to
the live topology plus the command escape hatch:

| API | Meaning |
|-----|---------|
| `topo.add_device(name, kind)` | add an `end`/`switch`/`router` |
| `topo.add_port(device, mac [, ip/prefix])` | add a port, return its index |
| `topo.connect(a, b [, delay])` | connect two `dev:port` endpoints |
| `topo.add_route(router, dst, nextHop)` | install a static route |
| `topo.add_route6(router, dst, nextHop)` | install a static IPv6 route |
| `topo.set_ip6(device, index, ipv6/prefix)` | assign an IPv6 address |
| `topo.set_gateway(device, ip)` | set an IPv4 default gateway |
| `topo.set_gateway6(device, ip)` | set an IPv6 default gateway |
| `topo.ospf6(router, on)` | enable/disable OSPFv3 |
| `topo.ospf6_router_id(router, id)` | set an OSPFv3 router ID |
| `topo.devices()` | array of device names |
| `topo.device(name)` | table with `kind` and per-port `mac/ip/prefix/...` |
| `topo.routes(router)` | array of `{dst, next, direct, bgp, ...}` |
| `topo.bgp(router)` | AS, router ID, path/RIB counts, selected prefixes |
| `topo.now()` | current logical time |
| `run([seconds])` | drain events, or advance by a bounded duration |
| `exec(line)` | run one remaining flat CLI command |
| `log(...)` / `print(...)` | print its arguments |

Direct API example (`tests/lua_api.lua`):

```lua
topo.add_device("PC1", "end")
topo.add_device("PC2", "end")
topo.add_port("PC1", "aa:aa:aa:aa:aa:01", "10.0.0.1/24")
topo.add_port("PC2", "aa:aa:aa:aa:aa:02", "10.0.0.2/24")
topo.connect("PC1:0", "PC2:0")

local d = topo.device("PC1")
assert(d.ports[1].ip == "10.0.0.1")

exec("ping PC1 10.0.0.2")
run(50)
log("lua api done")
```

High-level lab helpers are available too:

```lua
lab.list()
lab.two_hosts()
exec("ping PC1 10.0.0.2")
run(50)

exec("new")
lab.ospf6()
run(300)
exec("ping6 PC1 2001:db8:2::2")
run(500)
```

`lab.two_hosts`, `lab.switch_lan`, `lab.vlan`, `lab.ospf6`, `lab.bgp`, `lab.nat`, and `lab.vrrp`
build ready-to-run scenes; `lab.reset()` clears the current scene.

Lua adds loops, variables, tables, and conditionals on top of the topology,
which is what makes large or parameterized scenarios practical.

Lua runs in a restricted sandbox by default: only the base library (minus
`dofile`, `load`, `loadfile`, `require`), plus `string`, `table`, `math`, `utf8`,
and `coroutine` are available. `os`, `io`, `package`, and `debug` are not loaded,
so scripts cannot spawn processes, open files directly, or load native modules. A
per-run instruction budget (50M instructions) and a 4 MiB script-size limit stop
runaway scripts. `--no-lua` disables Lua entirely.

## Hardware modeling (0.2.0)

The 0.2.0 line turns the simulator into a hardware-faithful model: a link has a
bandwidth, a port has byte-served queues with buffers and drop policies, a
switch and a NIC have their own attributes, and hardware can fail.

### Time base

The engine tick is **one nanosecond**. Scenario-facing time arguments keep
their previous meaning: `run`/`wait` durations, `connect ... [delay]` and
`set-link ... jitter` bare numbers are **seconds** (so existing scenes are
unchanged); every one of them also accepts an explicit suffix (`500ns`, `10us`,
`2ms`, `30s`). `switch-delay` takes a duration (bare number = nanoseconds).
`state`, `--trace` and `ping`/`queue-status` counters report raw nanoseconds.

### Links

`set-link <dev:idx> rate <bps|10g|25g|100g|400g>` sets the link rate (default
10 Gbps, `0` disables serialization). A frame occupies the wire for its wire
length (8 preamble/SFD + 14 header + payload + 4 tag + 4 FCS) divided by the
rate; 1500 B takes 1220 ns at 10G and 122 ns at 100G. Each direction keeps its
own busy axis (full duplex), so back-to-back frames queue behind one another.

`set-link <dev:idx> ber <rate>` adds a bit error rate (0..1e-2): a frame fails
with probability `1 - (1-ber)^bits` and is counted as an `fcs` drop
(`set-link … clear` resets it together with the other impairments).

### Port queues

`port-queue <dev:idx> on <bytes> [packets] [mgmt tail-drop|red|wred]
[ecn <bytes>] [ecn-mode threshold|red-prob]` enables the egress queue with a
byte (and optional packet) capacity; the service rate is the link rate.
`port-queue <dev:idx> prio <q> on ...` configures priority queue `q` (up to 8).
`port-queue <dev:idx> red <q> <min> <max> <max-p>` and
`port-queue <dev:idx> wred <q> <dscp> <min> <max> <max-p>` configure the
RED/WRED profiles (WRED picks the profile matching the frame DSCP).
`port-sched <dev:idx> sp | wrr <w0> [w1 ...]` selects strict-priority (default)
or weighted round-robin scheduling, and `port-class <dev:idx> <dscp> <q>` /
`port-class <dev:idx> pcp <pcp> <q>` map traffic onto queues. `queue-status
<dev:idx>` reports one line per queue with depth, bytes, ECN marks, drops,
RED drops and queuing delay.

The random draws of RED/WRED use a fixed per-queue seed derived from the port
MAC and queue index, so every run is reproducible. `mgmt red-gentle` /
`wred-gentle` keep the drop probability at `max-p` once the average reaches
`max` (the standard curve goes to 1.0 there). `queue-status` ends each queue
line with `served=` (frames dequeued) and `avg-delay=` (mean queueing delay in
ns).

### Link and queue metrics

`link-stats [<dev:idx>]` prints, for every link and direction,
`util=% frames= bytes= drops= busy=` — utilisation is wire busy time over
elapsed time, so a saturated link reads close to 100 %. The same counters
appear in the `state` JSON as `linkBusyNs`, `linkFrames`, `linkBytes` and
`linkDrops` per port.

### Switch and NIC hardware

`switch-delay <switch> <duration>` adds a per-frame forwarding delay (0 =
cut-through), `switch-speedup <switch> <ratio>` caps the internal fabric
aggregate capacity at `ratio` times the line rate (0 = non-blocking),
`switch-buffer <switch> <bytes>` gives the switch a byte pool shared by every
queue on it (0 = off; a frame the pool cannot cover is dropped as `qos`, and
`queue-status` then shows `pool=<used>/<size>`), and
`set-nic <device> rate <bps|10g|25g|100g|400g>` caps a host NIC; the effective
serialization is the larger of the link and NIC serialization.

### Fault model

- `set-port <dev:idx> down|up` fails or restores a single port and
  `set-device <name> down|up` fails a whole device; frames on a failed port
  count as `port-down`/`device-down` drops and the owner is notified like a
  link flap (STP, LACP, MAC table react).
- `fault at <time> <dev:idx|device> down|up` schedules a failure or recovery on
  the logical clock; `fault list` shows the schedule and `fault clear` cancels
  it. `fault every <period> <dev:idx|device> down|up [<count>]` repeats the
  action every period (count omitted = until `fault clear`) and
  `fault flap <dev:idx> <down> <up>` bounces a port up and down for ever.
- `set-port <dev:idx> mtbf <seconds> [mttr <seconds>]` adds a random failure
  process: an exponential inter-arrival time is sampled from a fixed-seed RNG,
  the port goes down and, with MTTR configured, comes back and resamples.
  `set-device <name> mtbf <seconds> [mttr <seconds>]` runs the same process but
  takes the whole device down (`device-down`).
  `fault-stats <device>` reports injected, random and recovered counters.

### Priority flow control (802.1Qbb PFC)

`pfc <dev:idx> on|off` enables PFC on a port; `pfc <dev:idx> xoff <bytes>` and
`pfc <dev:idx> xon <bytes>` set the queue thresholds and
`pfc <dev:idx> pause <duration>` the advertised pause time (default 1 ms).
When a queue crosses `xoff`, the port sends a MAC-control Pause frame
(EtherType `0x8808`, opcode `0x0101`, priority-enable vector plus eight 16-bit
quanta) to its peer and sets XON (quanta 0) once the queue falls back to
`xon`. A port that receives a pause for priority *i* stops dequeuing queue *i*
until the pause expires (`quanta * 512` bit times at the link rate) and then
resumes by itself; the frames stay queued, they are not dropped.
`pfc <dev:idx> status` prints `enabled/xoff/xon/pause/sent/received`.

All of the above round-trips through `.yn` scenes (`switchHw`, `nicRates`,
`queueSched`, `queueClasses`, `faults`, `portQueues` with per-queue settings),
the typed experiment spec and the `state` JSON snapshot.

## Capture and configuration

- `pcap <file>` captures every frame transmitted on a link into a standard pcap
  file (Ethernet link type); `pcap off` stops and reports the frame count.
- `save <file.yn>` exports the scene (devices, ports incl. IPv6 addresses, links,
  STP/SPAN/LLDP, SNMP, RA/SLAAC, OSPF virtual links, OSPFv3/IPsec AH, VRRP/VRRPv3, MP-BGP IPv6, LACP, DHCP/DHCPv6, IGMP/MLD snooping/groups, mroute/mroute6, PBR, VRF, QoS mark/remark/police/shape/priority, port security/storm control, IPv4/IPv6 routes, gateways, ACLs, NAT, BGP config incl. aggregates) to a `.yn` file;
  `load` replays it. Scenes may
  also carry an optional `layout` array (ignored by the CLI). See `tests/config.yn`.
- `run [duration]` advances at most `duration` time units (default 1000) or until
  the queue is empty. The bound keeps periodic STP Hello timers from running
  forever; scripts must call `run` explicitly (there is no implicit final drain).

## Testing

Three layers of tests, all runnable with `make test`:

- `tests/unit/unit_tests.cpp` — unit tests for the codecs and addressing
  (`Ipv4`, `Ipv4Subnet`, `Mac`, `ARP`, `IpPacket`, `IcmpMessage`,
  `EthernetFrame` incl. 802.1Q), TCP option/reliability/PMTU behaviour and OSPF
  packet/LSA checksums plus LLDP, VRRP, LACP, RA, and BGP RR-attribute
  round-trips (1368 checks), built with `-Werror` + ASan/UBSan.
- `tests/fuzz_parsers.cpp` — deterministic fuzzing of every byte parser; must
  stay ASan/UBSan-clean.
- `tests/*.txt` scenarios — each `NAME.txt` is a scene and `NAME.want` a substring
  the output must contain (the runner also fails on `fatal:` and applies a
  timeout). Scenarios cover ARP, auto-ARP ping, ping timeout/RTT, TTL exceeded,
  ICMP unreachable, cross-subnet routing, VLAN isolation, 802.1Q trunking, STP
  loop prevention / reconvergence, port counters, JSON save/load, pcap capture,
  RSTP, TCP (direct/router/loss/PMTU), IPv4 fragmentation (direct/router transit)
  and DF/ICMP Fragmentation Needed, IPv6 fragmentation/path MTU and packet-too-big,
  drop reasons, IPv6 NDP/ping6/traceroute6/errors/timeouts/routing/ACLs and scene
  persistence, SPAN mirroring, DHCP/DNS and DHCPv6 relay/PD relay, NAT, RIP, and
  OSPF (adjacency/Full/loss/authentication).
- `tests/lua_ping.lua` — a Lua scenario (loop + `exec` + `run`) when Lua is built.
- `tests/lua_api.lua` — direct `topo` API build, queries, bounded `run`, and ping.

```sh
make test                 # unit + fuzz (ASan/UBSan) + every scenario
bash tests/run_tests.sh   # scenarios only
```

On Windows, build with the PowerShell script and run the PowerShell test runner:

```powershell
powershell -ExecutionPolicy Bypass -File win\build.ps1
powershell -ExecutionPolicy Bypass -File tests\run_tests.ps1
```

The PowerShell runner executes every `tests\*.txt` against its `.want`, the Lua
scenarios when Lua is present, and all examples.

Go tooling is optional (the simulator hot path remains C++17), organized into
`cmd/` entry points plus `internal/` packages:

```powershell
powershell -ExecutionPolicy Bypass -File win\build.ps1 -Tools
powershell -ExecutionPolicy Bypass -File win\build.ps1 -Gotest
.\build\ynstress.exe -exe .\ysn.exe -repeat 2 -jobs 4
.\build\ynpcap.exe capture.pcap
```

`ynstress` repeats scenario suites in parallel. `ynpcap` validates a capture's
IPv4/TCP/OSPF headers, checksums, TCP handshake flow, SYN options (MSS/WS/SACK/
timestamps), MSS-fit of payloads, DF/ECN use, SACK blocks, and repeated
sequences; with `-ospf-key` it verifies OSPF MD5 digests. It exits non-zero on
any issue.

`make pcapcheck` runs an offline TCP capture through `ynpcap`; `make check`
includes it alongside the coverage, soak, and perf gates.

`make check` adds a coverage gate (about 85.4% now, floor 85%), a bounded-memory soak
(256 MiB address-space cap with STP reconvergence), a throughput floor, and the
offline PCAP conformance gate.

## Quick start

A minimal program that connects two hosts and resolves one IP to a MAC:

```cpp
#include "EndDevice.hpp"
#include "Port.hpp"
#include "Link.hpp"
#include "Ipv4.hpp"
#include "Mac.hpp"
#include <iostream>

int main()
{
    EndDevice hostA, hostB;

    Port pa(Mac("aa:aa:aa:aa:aa:01"), &hostA, Ipv4("192.168.1.1"), 24, nullptr);
    Port pb(Mac("aa:aa:aa:aa:aa:02"), &hostB, Ipv4("192.168.1.2"), 24, nullptr);

    hostA.AddPort(&pa);
    hostB.AddPort(&pb);

    Link link(&pa, &pb);                 // also wires pa.link and pb.link

    hostA.SendArpRequest(Ipv4("192.168.1.2"));   // broadcast -> reply -> cache

    Mac resolved;
    if (hostA.Lookup(Ipv4("192.168.1.2"), resolved))
        std::cout << "192.168.1.2 is " << resolved.ToString() << "\n";
}
```

Compile (assuming the snippet is `app/main.cpp`):

```sh
g++ -std=c++17 -Wall -Wextra -Icore -Idevice -Iengine \
    core/*.cpp device/*.cpp app/main.cpp -o ysn
```

## Examples and user guide

- `examples/` — runnable scenes and scripts (`01_two_hosts.txt`, `03_router.txt`,
  `04_stp.txt`, `05_lua.lua`, `06_scene.yn`, ...).
- `docs/QUICKSTART.md` — first-run walkthrough.
- `docs/RELEASE.md` — beta release checklist and packaging verification.
- `docs/USER_GUIDE.md` — an operator-oriented walkthrough.
- `CONTRIBUTING.md` and `SECURITY.md` — how to build/contribute and the sandbox.
- License: GNU GPL v3.0 or later (`LICENSE`, `COPYRIGHT`, `SOURCE-CODE.md`).

## Behavior details

### Address filtering (host)

A received frame is accepted only if its destination MAC equals the receiving
port's MAC **or** is the broadcast address:

```cpp
if (!(port->mac == frame.dst) && !frame.IsBroadcast())
    return;   // not for me
```

### ARP on a host

- **Request** — if the target IP belongs to this port, build a reply whose sender
  is this port (IP/MAC) and whose target is the requester, then send it as a
  **unicast** frame to the requester's MAC.
- **Reply** — record `senderIp -> senderMac` in the ARP cache.

`SendArpRequest` picks the egress port whose subnet contains the target IP and
sends an ARP request as an Ethernet **broadcast**.

### Switch forwarding

For every received frame the switch:

1. **Learns** the source MAC → ingress port (only for unicast sources).
2. If the destination is a **group address** (I/G bit set), **floods** it (all
   ports except the ingress).
3. Otherwise looks up the destination in the MAC table:
   - known and egress ≠ ingress → forward out that port;
   - unknown → flood;
   - known but egress == ingress → drop.

### MAC-table aging

Each entry stores `lastSeen`. `OnFrame` calls `AgeOut(now)` before learning, which
erases entries whose age exceeds `kAgingTimeout`. Learning refreshes `lastSeen`,
so active stations never expire. Time comes from the engine's `Clock`, keeping runs
deterministic.

### Router forwarding

For a received frame the router:

1. Accepts frames addressed to its port MAC or to the broadcast address.
2. Dispatches ARP to its `ArpAgent`.
3. For IPv4: parses the packet; if the destination is one of its own port IPs it
   is local (currently ignored). Otherwise, drop if TTL ≤ 1, decrement TTL, and do
   a longest-prefix lookup in the routing table. The next hop is the destination
   itself for `direct` routes, else `route.nextHop`. The egress port is the one
   whose subnet contains the next hop. If the next-hop MAC is unknown, the router
   holds the packet in a per-next-hop pending queue and sends an ARP request; once
   the ARP reply is learned, `FlushPending` sends the held packets. Otherwise it
   rewrites the Ethernet header (destination = next-hop MAC, source = egress port
   MAC) and transmits.

Connected subnets are added automatically as `direct` routes when a port with an
IP is added (`Router::AddPort`).

## Design notes

- **Network byte order.** Multi-byte integers are written big-endian through
  `ByteIO`. Encoder and decoder share a single layout, so round-trips are exact.
- **TryParse convention.** Parsing untrusted text returns `bool` (out parameter);
  convenience string constructors call it and throw on failure.
- **Forward declarations.** Headers reference other modules only by pointer where
  possible; `.cpp` files include the definitions they use. This breaks the
  `Port` / `Link` / `Device` include cycle.
- **Polymorphic devices.** `Device` has a pure virtual `OnFrame` and a virtual
  destructor. Concrete devices implement only their packet handling, so a single
  `Port` works with any device type.
- **Engine-owned time.** Each `Engine` owns its clock (implements `Clock`) and
  advances it while processing events; nothing depends on the wall clock, so runs
  are reproducible.
- **Scenario-level parallelism.** Independent simulations run as separate engines
  (one per thread/process); the core event loop stays single-threaded and no
  mutable state is shared across simulations.
- **Shared components.** `ArpAgent` (ARP behavior), `ByteIO` (big-endian codec),
  and `Aging` (map-entry aging) are reused to avoid duplication.
- **Comment-free sources.** `.cpp` / `.hpp` files contain no comments; all design
  and behavior documentation lives in this README and `DEVELOPMENT_LOG.md`.
- **Non-copyable polymorphic base.** `Device` deletes its copy operations to
  prevent slicing; devices are held by pointer.
- **Encapsulated bit tests.** `Mac::IsGroup()` hides the I/G bit check used by the
  switch for learning and flooding.
- **Shared immutable frames.** Frames travel as `FramePtr`
  (`shared_ptr<const EthernetFrame>`); forwarding and flooding share one frame, so
  the hot path does not copy payloads.
- **Throttled aging.** The switch sweeps its MAC table at most once every
  `kSweepInterval`, not on every frame.

## Status and roadmap

Implemented:

- [x] `Ipv4`, `Ipv4Subnet`, `Mac`
- [x] `ByteIO` shared big-endian codec
- [x] `EthernetFrame`, `ARP`, `IpPacket`
- [x] IPv4 fragmentation and reassembly (link MTU + per-port buffers)
- [x] `Port`, `Link`, `Device` base
- [x] `EndDevice` (ARP host)
- [x] `Switch` (learning, flooding, forwarding, aging)
- [x] Router (longest-prefix routing, TTL, next-hop ARP, MAC rewrite,
      automatic connected routes)
- [x] Policy-based routing (`pbr`) with ordered match rules
- [x] VRF with per-interface VRFs and separate static route tables
- [x] Shared `ArpAgent` (time-aged ARP cache)
- [x] Shared `Aging` helper (`core/Aging.hpp`)
- [x] Router: ARP pending-packet queue (hold until the next hop resolves)
- [x] `Event`, `EventQueue`, `Scheduler`, `Clock` (engine building blocks)
- [x] `Engine` (event loop + engine-owned time)
- [x] `FrameDelivery` + event-driven `Link` (delayed delivery)
- [x] `FramePtr` shared immutable frames (no payload copies on forward/flood)
- [x] Switch aging throttled (`kSweepInterval`)
- [x] Topology builder (`topo/`) — owns devices/ports/links, injects clock/scheduler
- [x] CLI (`app/`) — interactive prompt + `.txt` script, shared command interpreter
- [x] End-to-end: ARP round trip over the event-driven pipeline
- [x] VLAN (port-based) + 802.1Q trunk tagging (real TPID/TCI frames)
- [x] ICMP echo (ping) between hosts
- [x] Packet/event tracing (`trace on|off`)
- [x] Makefile build (`make` → `./ysn`)
- [x] CMake build (`CMakeLists.txt`)
- [x] Host default gateway — cross-subnet ping through a router
- [x] Event-throughput benchmark (`bench [n]`; ~10M events/s → no pool needed)
- [x] Regression test suite (`tests/run_tests.sh`)
- [x] Quality gate: `-Werror`, ASan/UBSan unit tests, deterministic parser fuzzing
- [x] Bounded resources: router ARP pending cap/timeout, `bench` input clamp
- [x] Spanning Tree (STP): root election, Blocking/Learning/Forwarding (forward delay)
- [x] ICMP Time Exceeded / unreachable, ping timeout + RTT, host auto-ARP
- [x] Lua scripting (real Lua 5.4; direct `topo` API plus `exec` / `run` / `log`)
- [x] CI (gcc/clang matrix) + `.clang-tidy` config
- [x] STP link-failure reconvergence (`set-link down|up`) with MAC flush
- [x] Per-port rx/tx/drop counters (`stats <device>`) and drop reasons (`drop-stats`)
- [x] STP Hello/Max-Age keepalives + 802.1w RSTP (proposal/agreement) + ingress
      SPAN mirroring
- [x] STP portfast and BPDU guard (err-disable/recover)
- [x] LLDP neighbor discovery (chassis/port/TTL TLVs, per-device 30 s interval)
- [x] VRRP first-hop redundancy with failover, virtual MAC/ARP, and persistence
- [x] VRRPv3 IPv6 first-hop redundancy with failover, virtual MAC/ND, and persistence
- [x] SNMPv2c GET agent with system/interface OIDs
- [x] SNMPv2c SET, writable system MIB objects, and SNMPv2-Trap emission
- [x] SNMPv3 USM engine discovery, HMAC-MD5/SHA auth, and AES-128 authPriv
- [x] QoS DSCP marking, remark maps, policing, shaping, priority queues, and status
- [x] Switch port security and broadcast/multicast storm control
- [x] LACP link aggregation with member negotiation and failover
- [x] DHCP snooping and dynamic ARP inspection
- [x] pcap frame capture (`pcap <file>` / `pcap off`)
- [x] JSON topology save/load (`save` / `load`)
- [x] Bounded `run [duration]` (safe with periodic timers)
- [x] Makefile header dependency tracking (`-MMD -MP`)
- [x] Windows CLI (`ysn.exe`) with bundled Lua, icon and version resource
- [x] Editing: `remove-device` / `remove-port` / `disconnect` / `rename-device` / `set-ip`
- [x] `state` JSON snapshot (incl. IPv6 routes/neighbors); Ctrl-C interrupts a run
- [x] Diagnostics (`devices`/`links`/`ports`/`routes`/`arp-table`/`mac-table`),
      `traceroute`, and topology `export dot|svg`
- [x] UDP datagrams + host echo service; `map` and `generate tree` for scale
- [x] IGMPv2 host groups and IGMP snooping multicast pruning
- [x] MLDv1/v2 IPv6 host groups, MLD snooping, and IPv6 static multicast routing
- [x] PIM-SM IPv4/IPv6: static/dynamic RP, Join/Prune refresh, per-interface
      Assert, Register/Stop, SPT, and save/load persistence of dynamic RP/CRP
- [x] Static multicast routing (`mroute`) with input/output interface lists
- [x] Experimental `tcp-lite` (NOT TCP); ACLs; `help <command>`; link impairment;
      TCP checksum/options groundwork
- [x] Real TCP stack exposed: handshake, data, RTO retransmission, FIN/TIME_WAIT,
      congestion control; `tcp-listen`/`tcp-connect`; loss-driven retransmission tests
- [x] DHCP client/server with relay and DNS A/CNAME server/resolver over UDP
- [x] DHCPv6 IA_NA client/server with lease bindings over IPv6 UDP
- [x] DHCPv6 IA_PD prefix delegation with configurable base/length and persistence
- [x] Source NAT/PAT and port forwarding (DNAT) on routers
- [x] RIP v2 dynamic routing (multicast updates, split horizon/poison reverse,
      triggered updates, route tags, timers)
- [x] OSPFv2: RFC packets, DR/BDR, per-area LSDB, SPF, ABR Type 3/4 summaries,
      Type 5 external routes with withdrawal, stub/NSSA areas with Type 7
      translation/withdrawal, virtual links, cost/passive, MD5/SHA-1/SHA-256 auth
- [x] OSPFv3: IPv6 Hello/DBD/LSR/LSU/LSAck, Router/Network/Intra-Area-Prefix/
      Link LSAs, DR/BDR election, SPF route installation, interface areas/cost/
      passive, ABR Type 3 summaries and Type 4 ASBR reachability, stub/NSSA
      areas with Type 7 translation, backbone virtual links, AS-External routes,
      default-originate, static/connected redistribution, IPv6 pseudo-header
      checksums, LSA aging/refresh, MaxAge withdrawal, and IPsec AH auth
- [x] IPv6 host addressing, NDP, ICMPv6 `ping6`/traceroute/errors, `nd6-table`,
      connected/static routing, IPv6 ACLs, and router forwarding
- [x] IPv6 router advertisements and SLAAC host autoconfiguration
- [x] IPv4/IPv6 ACLs with ordered in/out allow/deny rules; ACL/NAT persistence
- [x] BGP wire codec, TCP peering, UPDATE-to-RIB, keepalive/hold timers,
      best-path selection, eBGP transit propagation, iBGP route reflection, and
      route installation/withdrawal; MP-BGP IPv6 unicast NLRI (`bgp-network6`)
- [x] BGP well-known communities, no-export/no-advertise propagation rules,
      route targets, extended-community filters, and aggregate-address
- [x] TCP PMTU decrease with re-segmentation and PMTUD up-probing
- [x] TCP optional PLPMTUD binary-search probing with black-hole fallback
- [x] Hard resource caps (topology, event queue, pcap, scripts, scenes)
- [x] Interactive line editing, history, and Tab completion
- [x] `--json` NDJSON + `--log` structured output
- [x] `make check`: coverage gate, bounded soak, throughput floor, and offline
      TCP PCAP conformance; CI check/macOS jobs
- [x] Packaging: portable CLI ZIP (`packaging/build-win.ps1`) + `signtool` script;
      Windows CI job building `ysn.exe`
- [x] Scene workflow: `save`/`load` `.yn`, `new` reset
- [x] Productized CLI: `--help/--version/--features`, stable exit codes,
      `file:line` script errors, `--quiet`, `--keep-going`, `-i`, `--no-lua`,
      direct `.yn` loading, `demo`/`new`, man page (`docs/ysn.1`)
- [x] UX helpers: aliases (`ls`/`ll`/`show`/`q`), `help <prefix>`,
      `help topics`, typo suggestions, `guide`/`wizard` labs, and Lua `lab.*`
      helpers
- [x] Open source under GNU GPLv3 (`LICENSE`, `COPYRIGHT`, `SOURCE-CODE.md`)
- [x] Examples, operator user guide, CONTRIBUTING, and SECURITY docs
- [x] Offline TCP PCAP conformance gate (`make pcapcheck`) with handshake,
      MSS-fit, DF, ECN, SACK, repeated-sequence checks, and a deterministic
      reference capture corpus with stored SHA-256 and analyzer verdict
- [x] `VERSION`, `CHANGELOG.md`, `make dist` / `make install` packaging

### TCP status (simulator scope)

TCP here is a deterministic **simulation** stack, not a live-wire or production
TCP replacement. The intended standard is byte-accurate offline behavior inside
the simulator; real-network interoperability is not a product requirement.

- Coverage is high for simulator work: state machine, reliability, SACK/DSACK,
  timestamps/PAWS, keepalive, zero-window persist, simultaneous open/close,
  SYN cookies/backlog, Reno/CUBIC-style congestion control, TLP, PRR, RACK,
  optional pacing, ECN, MSS/MTU, DF/ICMP PMTU re-segmentation and optional
  PLPMTUD binary-search probing, and diagnostics.
- Validation uses unit tests, deterministic scenarios, the offline `ynpcap`
  analyzer, and a deterministic reference capture corpus (`tests/corpus`,
  verified by `make pcapcheck`) with stored SHA-256 and analyzer verdict; no
  live sockets or external services are involved.
- Deeper RFC 9293 unit regressions cover simultaneous open and close,
  zero-window persist, PAWS/timestamp staleness, and RST validation in
  SYN-SENT and ESTABLISHED, plus ACK-beyond-SND.NXT challenge ACKs.
- No known core protocol functional gaps remain; residual work is coverage depth
  and reference-corpus expansion.
- Live-stack interoperability, TAP bridging, and replacement of an OS TCP stack
  are explicitly out of scope; the live bridge remains archived under `legacy/`.

Engineering decisions:

- [x] TCP: deterministic reference capture corpus for offline PCAP conformance
      (no live networking or TAP bridge).
- [x] CMake presets, install rules, CMake/CTest CI job, three-platform CI.
- [x] Parallel scenario runner: `-j`/`make test-parallel` (bash) and
  `run_tests_parallel.ps1 -Jobs N` (Windows).
- [x] Scale/engineering: layer directories are the module boundary; no `src/`
      move planned for 0.1.x.
- [x] clang-tidy: advisory job retained; CMake exports `compile_commands.json`
      for local runs rather than enforcing a fragile toolchain in CI.
- [x] Observability: per-port drop-reason breakdown (`drop-stats`)
- [x] Event allocator/pool: not implemented; measured throughput already exceeds
      simulator load, so it stays a workload-driven future option.

---

## License

yanas net is free software under the **GNU General Public License v3.0 or later**
(see `LICENSE` and `COPYRIGHT`). Because binaries are distributed under the GPL,
the corresponding source is provided in `yanas-net-<version>.tar.gz` and in the
source archive shipped inside the Windows ZIP (see `SOURCE-CODE.md`). The bundled
Lua 5.4.6 is MIT-licensed and GPL-compatible; its notice is in
`THIRD_PARTY_NOTICES.md`.
