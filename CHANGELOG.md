# Changelog

All notable changes to yanas net are recorded here.

## 0.2.1 — development

- Priority flow control (IEEE 802.1Qbb): `pfc <dev:idx> on|off`,
  `xoff <bytes>`, `xon <bytes>`, `pause <duration>`, `status`. A queue that
  crosses `xoff` sends a MAC-control Pause frame (EtherType `0x8808`,
  opcode `0x0101`, priority-enable vector, 8 x 16-bit quanta) to the peer and
  sends XON (quanta 0) once it falls back to `xon`; a paused port stops
  dequeuing that priority until the pause expires and keeps the frames queued
  (no drops). Pause frames are ordinary link traffic, so they are serialized,
  delayed and can be lost like any other frame. New codec
  `core/PfcFrame.{hpp,cpp}`, `Port::PfcState` state and `Port::SendPfcPause`.

## 0.2.0 — development

Simulator-foundation release. Work is tracked on branch `0.2.0`; the stable
0.1.0 beta remains on `release/0.1.0` and tag `v0.1.0-beta`.

- Scale and performance: larger topologies, event throughput, bounded memory.
- Model fidelity: configurable queues/buffers, link rates, drop policies,
  fault injection, and clearer switch/router abstractions.
- Observability: per-flow/queue/link metrics, trace/pcap/report stabilization.
- Per-port egress FIFO queue foundation (`port-queue`/`queue-status`) with
  configurable service rate, packet/byte capacity, ECN threshold/marking,
  drop and depth/byte/ECN counters.
- Deterministic UDP flow generator (`udp-flow`/`udp-flow-stop`/
  `udp-flow-status`) and counters-only sink (`udp-sink`/`udp-sink-status`).
- Port queue latency accounting (`delay_sum`/`delay_max`) in `queue-status`.
- Typed `QueueSpec` and JSON `portQueues` round-trip for reproducible queue
  configurations.
- Nanosecond time base: the engine tick is now one nanosecond while scenario
  `run`/`wait`/`connect`/`jitter` bare numbers keep meaning seconds and accept
  `ns|us|ms|s` suffixes.
- Link rate and wire serialization: `set-link <dev:idx> rate <bps|10g|25g|
  100g|400g>` (default 10 Gbps), per-direction wire occupancy with
  preamble/header/tag/FCS accounting.
- Byte-served port queues at the link rate, tail-drop/ECN, RED and WRED with
  deterministic per-queue seeds, `ecn-mode red-prob`, up to 8 priority queues
  per port, SP and WRR scheduling, and DSCP/PCP classification
  (`port-queue ... prio <q>`, `port-sched`, `port-class`).
- Hardware attributes: `switch-delay`, `switch-speedup`, `set-nic ... rate`
  (NIC cap) plus link/queue/switch hardware round-trip through `.yn` scenes,
  the typed spec and the `state` snapshot.
- Fault model: `set-port <dev:idx> down|up`, `set-device <name> down|up`,
  `fault at <time> <target> down|up`, `fault list`, `fault clear`,
  `set-port <dev:idx> mtbf <s> [mttr <s>]` and `fault-stats <device>` with
  `port-down`/`device-down` drop reasons.
- Command catalog: one metadata source drives help, search, suggestions, and
  interactive completion (272 catalog entries, including aliases).
- Typed experiment spec for devices, ports, links, switch STP/hardware options,
  queues, and IPv4/IPv6 routes; JSON parsing uses the typed serializer instead
  of ad-hoc command-string assembly.
- Data-center-specific topologies and ECMP/PFC/RoCE are deferred until after the
  simulator foundation is complete.
- Hardware model refinement: repeating faults (`fault every … [<count>]`), port
  flaps (`fault flap <dev:idx> <down> <up>`), device-wide MTBF
  (`set-device <name> mtbf <s> [mttr <s>]`), gentle RED/WRED
  (`mgmt red-gentle|wred-gentle`), a shared switch buffer pool
  (`switch-buffer <switch> <bytes>`, reported as `pool=<used>/<size>`), and a
  per-link bit error rate (`set-link <dev:idx> ber <rate>`) with the new `fcs`
  drop reason.
- Metrics: `link-stats [<dev:idx>]` (per-direction utilisation, frames, bytes,
  drops, busy time), `served=`/`avg-delay=` per queue in `queue-status`, and
  `linkBusyNs`/`linkFrames`/`linkBytes`/`linkDrops` plus `bufferUsed`/
  `bufferBytes` in the `state` JSON.
- Internal clean-up in the same release: the command dispatcher is a hash
  table over per-topic modules (`CmdCore/CmdL2/CmdL3/CmdServices/CmdHardware`),
  `Port` fields are grouped into counters/qos/queue/stp/security/storm/lacp/
  fault sub-structs, classification tables are fixed arrays, the NIC cap is
  cached on the port, and the unit suite is split into one file per topic.
- Deferred to the next release: topology and traffic-matrix generation,
  parameter sweeps, batch scenarios, and reproducible report output.

## 0.1.0 — 2026-12-02 (beta)

Initial product build.

- License: GNU GPLv3 or later (replaces the earlier proprietary placeholder);
  added `COPYRIGHT` and `SOURCE-CODE.md`, and binary distributions ship a source
  archive for GPL compliance.
- Open-source assets: `examples/` (thirteen runnable scenarios),
  `docs/USER_GUIDE.md` (operator guide), `CONTRIBUTING.md`, and `SECURITY.md`.
- Deterministic event engine with a logical clock (`Engine`, `EventQueue`,
  `Scheduler`), header-dependency-tracked Makefile build.
- Layer-2: Ethernet frames, ARP, MAC-learning switches, VLAN access ports and
  802.1Q trunks with real TPID/TCI encoding, STP (Hello/Max-Age, forward-delay
  states, link-flap reconvergence) and IEEE 802.1w RSTP.
- Layer-3: IPv4 packets, longest-prefix routing, TTL, next-hop ARP, host
  gateways, and ICMP echo / Time Exceeded / Destination Unreachable with RTT and
  ping timeout.
- Tooling: interactive CLI, `.txt` scenarios, Lua 5.4 scripting (`exec`/`run`/
  `log`), JSON topology `save`/`load`, pcap frame capture, `trace`, `bench`,
  per-port `rx/tx/drop` counters.
- Diagnostics and visualization: `devices`, `links`, `ports`, `routes`,
  `arp-table`, `mac-table`, `traceroute`, and `export dot|svg`.
- UDP datagrams with a per-host echo service (`udp-echo`, `udp-send`).
- Real TCP service and client (`tcp-listen`/`tcp-connect`): handshake, data,
  out-of-order reassembly, RTO retransmission, FIN/TIME_WAIT, and slow-start/
  congestion-avoidance; packet-level tests incl. loss-driven retransmission.
- Deprecated `tcp-lite` legacy lightweight transport (not TCP).
- TCP congestion control selection (`tcp-congestion`): Reno and CUBIC-style
  growth with recovery-state tracking, plus a loss-path scenario.
- TCP Tail Loss Probe (`tcp-tlp`) with PTO probing of the highest unacked
  segment, plus unit and scenario coverage.
- TCP PRR-style recovery pacing (`tcp-prr`): delivered/out accounting, recovery
  credit caps on new data, Reno-friendly exit, and recovery counters.
- TCP RACK-style SACK loss detection (`tcp-rack`): per-segment send timestamps,
  RTT/reorder windows, and duplicate-ACK/SACK-triggered hole recovery.
- TCP pacing (`tcp-pacing`): optional cwnd/SRTT-based send scheduling with
  generation-guarded pacing events; default off to preserve burst behavior.
- TCP ephemeral port lifecycle: collision-checked cursor allocation over a
  configurable `tcp-port-range`, with port-exhaustion handling.
- TCP ECN: SYN ECE/CWR negotiation, ECT data, receiver CE echo, sender
  congestion response/CWR, and router `ecn-mark` for CE marking.
- TCP MSS follows `set-link ... mtu`; link MTU 576 yields MSS 536 with
  negotiation clamping for both active and passive connections.
- IPv4 fragmentation and reassembly: egress links split datagrams larger than
  the link MTU into aligned fragments, and ingress ports reassemble them with
  bounded, timeout-pruned buffers (including router transit).
- IPv6 fragmentation and reassembly: source hosts emit RFC 8200 fragment
  headers, routers forward fragments and return ICMPv6 Packet Too Big, receivers
  reassemble with bounded buffers, and hosts cache the reported path MTU for
  later packets.
- IPv4 DF handling: routers drop oversized DF datagrams and return ICMP
  Fragmentation Needed with the next-hop MTU; `udp-send ... df` exercises the
  path and prints the reported MTU.
- TCP path-MTU discovery: TCP data sets DF, segment sizing accounts for TCP
  option overhead, and ICMP Fragmentation Needed lowers the path MTU and
  re-segments unacked data. Added `tcp-send` for established connections and
  `pmtu=` in `tcp-status`.
- TCP basic PMTU growth re-probing: after a 60-second hold, new data re-probes
  upward toward the local egress MTU; `peerMss` restores the negotiated segment
  size when the path recovers.
- IPv6 host support on a shared link: `Ipv6Packet`, ICMPv6 with pseudo-header
  checksums, Neighbor Solicitation/Advertisement with link-layer options,
  `set-ip6`, and `ping6`. IPv6 routing is not implemented yet.
- IPv6 persistence: ports with IPv6 addresses now round-trip through
  `save`/`load`, appear in `state` JSON and `ports` output, with an
  `ipv6_persist` regression scenario.
- IPv6 routing: `Ipv6Subnet` 128-bit prefixes, connected and static routes
  (`set-gateway6`, `add-route6`, `routes6`), and router forwarding with
  NDP next-hop resolution. IPv6 routes/gateways persist through `save`/`load`.
- IPv6 diagnostics/errors: `nd6-table` prints resolved NDP peers; routers return
  ICMPv6 Destination Unreachable and Time Exceeded with quoted packets.
- IPv6 `ping6` now has bounded timeouts: unanswered probes report
  `ping6 timeout from <target> seq=<n>` and clean up pending NDP state; ICMPv6
  error reports cancel the matching probe.
- IPv6 `traceroute6`: hop-limited ICMPv6 probes report per-hop Time Exceeded,
  the target reply, and `*` on timeout; stops at the target or max hops.
- IPv6 ACLs (`acl6`): ordered in/out allow/deny rules by source/destination
  prefix and next-header; blocked packets increment the `acl` drop reason.
- IPv4 and IPv6 ACLs now persist through `save`/`load`, with an `acl_persist`
  regression scenario and IPv6 ACL persistence coverage.
- IPv6 drop accounting: malformed packets, ACLs, no-route, no-egress, hop-limit
  expiry, and pending-queue exhaustion now increment the corresponding
  `drop-stats` reasons; timed-out IPv6 pending packets are aged out.
- NAT persistence: `save`/`load` now records NAT inside/outside interfaces and
  static port-forward rules; added a `nat_persist` regression scenario.
- `state` JSON now includes IPv6 gateways, NDP neighbor caches, and router IPv6
  route tables for automation.
- OSPF router IDs can be set explicitly with `ospf-router-id`; OSPF uses the
  configured ID for LSAs, neighbor matching, and status output.
- Switch ingress port mirroring (`span <switch> <src> <dst> | off`) copies
  frames received on a source port to a monitor port using normal egress
  VLAN/STP handling.
- SPAN mirroring configuration now persists through `save`/`load`.
- LLDP neighbor discovery: hosts, switches, and routers exchange
  chassis/port/TTL/system-name TLVs every 30 s; `lldp` enables advertising and
  `lldp-table` lists learned neighbors until their TTL expires.
- LLDP enabled devices and learned neighbors are exported by `save`/`state`;
  `load` restores LLDP advertising.
- VRRP first-hop redundancy (`vrrp`/`vrrp-status`): per-interface virtual IPs,
  priority election, advertisements, master-down takeover, virtual MAC/ARP
  ownership, gratuitous ARP, state output, and `save`/`load` persistence
  (`vrrp_failover`).
- Switch port security (`port-security`): per-port learned-MAC limits with
  drop/shutdown actions, secure-MAC tracking, violation counters, and
  persistence (`port_security`).
- Storm control (`storm-control`): per-port broadcast/multicast token buckets
  with drop counters and persistence (`storm_control`).
- LACP link aggregation (`lacp`/`lacp-status`): actor/partner negotiation,
  synchronized member selection with per-flow hashing, single-copy flooding,
  member failover, state output, and persistence (`lacp_failover`).
- STP edge hardening: `set-stp-portfast` immediate forwarding and
  `set-stp-bpdu-guard` err-disable on received BPDUs with `recover`;
  configuration persists (`stp_guard`).
- IPv6 router advertisements and SLAAC: `ra` sends periodic/solicited prefix
  advertisements, `slaac` hosts form EUI-64 addresses and default gateways,
  `ra-status` shows prefixes, and configuration persists (`slaac`).
- DHCP snooping and dynamic ARP inspection: trusted-port server enforcement,
  DHCP lease bindings, unbound ARP drop on untrusted ports, status output, and
  persistence (`dhcp_snooping`).
- BGP community semantics: `internet`/`no-export`/`no-advertise`/
  `no-export-subconfed` names, propagation blocking, route-target extended
  communities, extended-community filters, persistence, and codec coverage
  (`bgp_community_semantics`).
- Policy-based routing (`pbr`/`pbr-status`): ordered source/destination/protocol
  rules override the destination table with an explicit next hop; rules persist
  (`pbr`).
- IPv4 multicast: IGMPv2 host joins/leaves, `multicast-send`, switch IGMP
  snooping with per-VLAN group membership, filtered data delivery, status, and
  persistence (`igmp_snooping`).
- SNMPv2c GET agent (`snmp`/`snmp-get`): community validation, system/interface
  OIDs, rx/tx counters, manager query command, persistence, and BER codec
  coverage (`snmp`).
- QoS DSCP marking (`qos-mark`/`qos-status`): egress DSCP remarking carried in
  the IPv4 TOS byte, receiver diagnostics, and persistence (`qos_mark`).
- QoS egress policing (`qos-police`): per-port token-bucket rate limiting with
  drop counters, persistence, and a `qos` drop reason (`qos_police`).
- QoS DSCP remark maps (`qos-remark`): per-port class-to-class rewriting,
  persistence, status output, and a `qos_remark` scenario.
- DHCPv6 IA_NA server/client (`dhcp6-server`/`dhcp6-client`/`dhcp6-status`):
  UDP 546/547, client/server DUIDs, address pools, lease bindings, DNS option,
  persistence, and codec coverage (`dhcp6`).
- DHCPv6 relay (`dhcp6-relay`) with RFC 3315 Relay-Forward/Relay-Reply
  encapsulation, interface/client link-layer options, IA_NA and IA_PD forwarding,
  and the `dhcp6_relay`/`dhcp6_pd_relay` scenarios.
- QoS egress shaping (`qos-shape`): per-port queue drained at a configured
  packet rate, queue-depth/drop counters, persistence, and a `qos_shape`
  scenario.
- QoS strict-priority shaping queues (`qos-priority`) and `udp-send ... dscp <n>`;
  high-priority classes drain first (`qos_priority`).
- BGP aggregate-address (`bgp-aggregate`): advertises a covering prefix when a
  contributing local/learned path exists and optional `summary-only`
  suppression, persisted in scenes (`bgp_aggregate`).
- Static multicast routing (`mroute`): group-based input/output interface
  forwarding with TTL handling, status, persistence, and routed multicast
  delivery (`mroute`).
- VRF (`vrf`/`vrf-route`/`vrf-status`): per-interface VRF assignment with
  separate connected/static route tables and VRF-scoped egress lookup
  (`vrf`).
- BGP wire-codec groundwork: OPEN/UPDATE/KEEPALIVE/NOTIFICATION, IPv4
  NLRI/withdrawals, and AS_PATH/NEXT_HOP/LOCAL_PREF/MED path attributes.
- BGP control-plane groundwork: local AS/router ID, neighbors, advertised
  networks, offline path injection, and a local RIB with basic best-path
  selection.
- BGP over TCP: active/passive sessions on port 179, OPEN/KEEPALIVE exchange,
  UPDATE propagation into the local RIB, and `bgp-status` session states.
  Periodic timers, withdrawals, route installation, and policy are pending.
- BGP route installation: selected paths are installed into the forwarding
  table; UPDATE withdrawals and peer-down events remove them. The `bgp_session`
  scenario now pings across an eBGP-learned route.
- BGP transit propagation: selected eBGP best paths are re-advertised to other
  eBGP peers with the local AS prepended and AS-path loop rejection; withdrawn
  or lost paths cascade downstream (`bgp_transit`, `bgp_transit_withdraw`).
- BGP route reflection: iBGP peers scale through `bgp-reflector` and
  `bgp-rr-client`; reflected routes carry ORIGINATOR_ID/CLUSTER_LIST, avoid the
  source peer, and are not reflected between non-clients (`bgp_rr`).
- BGP timers: 30-second KEEPALIVE and 90-second hold timers; expired sessions
  are torn down and their learned routes withdrawn (`bgp_hold` scenario).
- BGP reconnect: active sessions retry after failure while passive listeners
  relisten; `bgp_reconnect` verifies link-down, hold expiry, recovery, and
  restored forwarding.
- BGP policy: per-neighbor inbound local-preference and per-prefix outbound MED
  (`bgp-local-pref`, `bgp-med`), with a two-provider `bgp_localpref` scenario.
- BGP configuration persistence: AS/router ID, neighbors, networks, local-pref,
  MED, and enabled state round-trip through `save`/`load`; `bgp_session` now
  saves, resets, reloads, and verifies the session/routes.
- BGP prefix policy: ordered per-neighbor inbound/outbound allow/deny filters
  (`bgp-filter`), persisted through `save`/`load`; `bgp_filter` verifies a
  denied path loses best-path selection.
- BGP AS-path policy: ordered per-neighbor inbound allow/deny filters
  (`bgp-as-filter`), persisted through `save`/`load`; `bgp_as_filter` verifies
  a denied AS path loses best-path selection.
- BGP outbound AS-path prepend (`bgp-prepend`) for traffic engineering, with
  persistence and a two-provider `bgp_prepend` scenario.
- BGP communities: outbound community attachment (`bgp-community`) and ordered
  inbound community allow/deny filters (`bgp-community-filter`), persisted
  through `save`/`load`; `bgp_community` verifies filtered best-path selection.
- Quality: BGP policy unit tests for prefix/AS-path/community decisions, and
  parser fuzzing extended to BGP, IPv6/ICMPv6, UDP/TCP, DHCP, DNS, and OSPF.
- BGP per-neighbor prefix limits (`bgp-max-prefix`) bound received RIB growth,
  persisted through `save`/`load` with a `bgp_maxprefix` scenario.
- BGP administrative neighbor shutdown (`bgp-shutdown`) withdraws the peer's
  routes, stops reconnection, and persists through `save`/`load`; a
  `bgp_shutdown` scenario verifies the withdrawn state.
- Internal cleanup: BGP session/transport code moved to `device/RouterBgp.cpp`,
  inactive OSPF virtual-link scaffolding removed, and duplicated IPv6 NDP
  solicited-node helpers consolidated in `core/Icmpv6Message`.
- Internal structure: DNS implementation moved to
  `device/end/EndDeviceDns.cpp`; the build now discovers device subfolders.
- Router protocol implementations moved to `device/router/`
  (`RouterOspf.cpp`, `RouterDhcp.cpp`, `RouterBgp.cpp`); Makefiles and coverage
  discovery updated.
- Per-port drop-reason counters (`drop-stats <device>`): link-down, loss, mtu,
  acl, ttl, no-route, no-egress, arp-pending, fragment, stp, vlan, parse, and
  resource reasons.
- Scope clarification: TCP/DHCP/DNS/routing are offline simulator stacks, not
  live-wire implementations or bridges; README now documents TCP status against
  simulator goals instead of live-network interoperability.
- Offline TCP PCAP conformance gate: `ynpcap` now tracks data segments, repeated
  sequences, SACK blocks, ECN/CE and DF; it flags payloads exceeding the peer
  MSS. Added `make pcapcheck` (also part of `make check`).
- DHCP server/client (`dhcp-server`/`dhcp-client`; pool, gateway and DNS option)
  and a DNS A-record server plus resolver (`dns-server`/`dns-record`/`dns-query`).
- DHCP relay (`dhcp-relay`) with giaddr rewriting and unicast server replies;
  DNS CNAME and multiple-A records (`dns-cname`).
- DHCP lease lifecycle: renew at 50% by unicast, rebind at 87.5% by broadcast,
  expiry clears the client address; server ACKs renewals to `ciaddr`.
- DHCP server lease database with expiry/reclaim, configurable lease time
  (`dhcp-lease-time`), and DHCPRELEASE support (`dhcp-release`).
- DNS answer TTL (`dns-ttl`) and a per-host client cache honoring TTLs;
  `wait <duration>` advances the clock during idle periods.
- DNS PTR records from an O(1) reverse index, MX records (`dns-mx`), qtype-aware
  queries (`A|PTR|MX`) and typed cache entries.
- DNS negative caching: NXDOMAIN responses carry an SOA authority record;
  clients honor `min(SOA TTL, MINIMUM)` and cache with `dns-negative-ttl`.
- DNS resolver reliability: multi-server failover (`dns-resolver`), per-server
  timeout/retry policy (`dns-retry`), strict source/question validation, NODATA
  classification/caching, and explicit timeout results.
- Cancellable event timers are dropped without advancing the logical clock;
  stale DNS retries no longer perturb scenario timing.
- DNS EDNS0 (1232-byte advertisement), UDP truncation with TC, and automatic
  DNS-over-TCP fallback using the real TCP stack; TCP DNS server on port 53.
- DNS authoritative zones: declarative SOA/NS (`dns-zone`/`dns-ns`/`dns-soa`),
  delegation referrals with glue, resolver referral following, and NS/SOA
  query types.
- DNS wildcard owners (`*.zone`) for A/CNAME/MX with exact-name precedence,
  NODATA when the wildcard lacks the requested type, and zone-scoped matching.
- DNS delegation without glue: out-of-bailiwick NS names are resolved first
  (internal query) and the original lookup then continues at the delegated
  server; referral loops are bounded.
- DNS cache engineering: unified positive/negative entries in an O(1) LRU
  (`dns-cache-size`) with TTL clamps (`dns-ttl-bounds`).
- DNS AXFR zone transfer over TCP (`dns-axfr`): SOA/NS/A/CNAME/MX export, with
  TCP framing and a completion summary.
- AXFR source ACL (`dns-axfr-allow`) with secure default deny and
  `any`/`none` modes; unauthorized transfers return REFUSED.
- TSIG-authenticated AXFR (`dns-tsig`, `dns-tsig-require`) with HMAC-MD5,
  HMAC-SHA1 and HMAC-SHA256, signed requests/responses and time-fudge checks.
- Dynamic DNS UPDATE (RFC 2136): A/CNAME/MX add, RRset/all delete, prerequisite
  checks, per-zone source ACLs (`dns-update-allow`) and TSIG authentication over
  UDP/TCP (`dns-update-add`/`dns-update-del`).
- Per-RRset TTL storage for A/CNAME/MX/NS: static records accept an optional TTL,
  UPDATE TTLs are honored, and query/AXFR responses use the stored TTL.
- Value-dependent UPDATE prerequisites for A/CNAME/MX (`dns-update-check`) with
  NXDOMAIN/NXRRSET semantics.
- DNS AAAA records with IPv6 address parsing/formatting (`dns-aaaa`), AAAA query
  type/cache support, wildcard and AXFR integration.
- DNS primary/secondary replication: SOA serial bumps on UPDATE, NOTIFY
  (`dns-notify-target`/`dns-notify`), initial and refresh AXFR
  (`dns-secondary`), authoritative serving from secondary data.
- Secondary SOA refresh/retry timers and expiration: periodic AXFR refresh,
  retry backoff, and SERVFAIL for expired secondary zones.
- IXFR journaling and server responses (`dns-ixfr`): serial-chain incremental
  deletes/adds with up-to-date SOA and AXFR fallback when the journal is
  insufficient.
- Secondary refresh now negotiates IXFR from its current serial, applies
  incremental deletes/adds, reports up-to-date zones, and falls back to AXFR.
- Router NAT: source PAT for TCP/UDP/ICMP (with TCP checksum recomputation) and
  inbound port forwarding (`nat`, `nat-port`, `nat-table`).
- RIP v2 dynamic routing (`rip`, `rip-status`): multicast updates, route tags
  and next hops, split horizon with poison reverse, triggered updates, infinity
  metric, and learned-route timeouts.
- OSPFv2 (`ospf`, `ospf-status`): RFC 2328 packet types and checksums,
  Hello/neighbor state machine, DR/BDR, per-area LSDB with DD/LSR/LSU/LSAck,
  aging/refresh, Dijkstra SPF, ABR multi-area Type 3 summaries, interface
  cost/passive policy, and simple-password or MD5 auth (`ospf-auth`).
  LSA 4/5 and NSSA remain planned.
- TCP now negotiates MSS and window scaling in SYN/SYN-ACK and applies scaled
  windows.
- TCP reliability: RTT/RTTVAR-based RTO (RFC 6298 style), oldest-unacked
  retransmission, RST handling, and basic zero-window probing.
- TCP SACK: SACK-permitted negotiation, receiver SACK blocks for out-of-order
  data, and sender retransmission of the first unsacked hole.
- TCP connection lifecycle: RST is returned for unmatched segments (unless the
  deprecated tcp-lite service owns the port), and closed connections are pruned.
- TCP keepalive (`tcp-keepalive <device> on|off`): idle probes with configurable
  defaults, peer ACK handling, and keepalive-timeout abort.
- TCP window updates are processed independently of ACK progress, zero-window
  persist probes retry until the window opens, and simultaneous open/close are
  supported.
- TCP observability/resources: `tcp-status` (state, RTO, cwnd, window, unacked,
  retransmits, counters), 256-connection per-host cap, and dropped/reset counters.
- TCP timestamps: SYN/ACK negotiation, TSecr echoing and timestamp-based RTT
  sampling; deterministic per-endpoint ISN generation; validated RST acceptance.
- TCP flow behavior: delayed ACK (every second in-order segment or 2 ticks) and
  Nagle (hold small writes while data is unacknowledged).
- TCP SACK recovery/DSACK: recovery point tracking, hole retransmission on
  partial ACK/additional duplicates, and DSACK detection/counters.
- TCP SYN backlog and stateless cookies: configurable backlog (`tcp-backlog`),
  cookie SYN-ACK when half-open capacity is exhausted, cookie validation on ACK,
  and accepted/sent cookie counters.
- Build/tests no longer delete `build/`; coverage builds into `build/cov/`.
- IPv4 header checksum is generated and verified on every packet.
- Go tools split into `cmd/` + `internal/` packages; added `ynpcap` PCAP
  conformance analyzer (IPv4/TCP/OSPF checksums, handshake, SYN options, OSPF
  MD5 digest verification with `-ospf-key`) and `make gotest`.
- OSPF MD5 authentication (`ospf-auth ... md5 <key-id> <key>`), including digest
  generation/verification and per-neighbor crypto sequence replay checks.
- OSPF interface policy: `ospf-cost`, `ospf-passive` (passive suppresses
  Hellos and advertises a stub link), and `ospf-area` per-interface areas.
- OSPF multi-area: per-area LSDB/SPF, ABR Type 3 summaries, and a three-router
  area 1 -> area 0 -> area 2 ping scenario.
- OSPF Type 5 external routes: `ospf-external <router> <ip/prefix> [metric]`,
  domain-wide LSA flooding, external route installation, and `external=` status.
- OSPF default-information originate and connected/static redistribution
  (`ospf-default-originate`, `ospf-redistribute`) with metric/type selection,
  Type 5/Type 7 externals, and route-table refresh on route changes.
- OSPF area range summaries (`ospf-summary`): Type 3 aggregation with component
  suppression and `not-advertise` filtering.
- OSPF Type 4 ASBR summaries: ABRs advertise ASBR reachability into other areas,
  and external routes are installed via the Type 4/ASBR path.
- OSPF external withdrawal (`ospf-external ... clear`): stale Type 5 LSAs are
  flushed with MaxAge and external routes are removed.
- OSPF cryptographic auth now supports SHA-1 and SHA-256 HMAC (RFC 5709) in
  addition to MD5, with 16/20/32-byte digests and per-algorithm verification.
- OSPF NSSA (`ospf-area-type ... nssa`): Type 7 external LSAs inside the area,
  ABR Type 7-to-Type 5 translation, NSSA default summary, Type 5 suppression,
  and Type 7 withdrawal.
- OSPF virtual links (`ospf-virtual-link`): backbone adjacency over a transit
  area via unicast OSPF, Type 4 router links, remote-prefix propagation, and
  save/load persistence (`ospf_vlink`).
- CI now runs Go tool tests and the Windows PowerShell scenario suite; `make
  check` includes Go tests before coverage/soak/perf.
- OSPF stub areas (`ospf-area-type`): external LSAs are suppressed, the ABR
  advertises a default summary, and area-only routers do not install external
  routes.
- TCP PAWS: stale timestamp segments are discarded while RST is still accepted.
- TCP keepalive parameters are configurable (`on idle interval count`), DSACK
  restores cwnd after a spurious recovery, and RST acceptance is window-validated.
- OSPF: LSA retransmission with LSAck clearing, DD/LSR retransmission, and
  Full-state DD recovery under loss; `ospf_loss` scenario.
- Optional Go stress runner (`tools/ynstress`) for parallel scenario repetition.
- Windows test runner (`tests/run_tests.ps1`) plus cross-platform test paths.
- Link impairment (`set-link ... loss|dup|jitter|clear`) for reliability testing.
- TCP wire groundwork: options and the ones-complement checksum with pseudo-header.
- Per-router ACLs (`acl ... in|out allow|deny ...`) and `help <command>`.
- Terminal `map` and a `generate tree <depth> <fanout>` scale generator.
- CLI productization: `--help/--version/--features`, stable exit codes
  (0/1/2), `file:line: error:` script diagnostics, `--quiet`, `--keep-going`,
  `-i/--interactive`, direct `.yn` scene loading, `demo`/`new` commands, man page
  (`docs/ysn.1`), and `make install`.
- Lua is secure by default: a restricted sandbox (no `os`/`io`/`package`/`debug`;
  no `dofile`/`load`/`loadfile`/`require`) with a 50M-instruction budget and a
  4 MiB script-size limit; `--no-lua` disables it entirely.
- Lua is bundled: Lua 5.4.6 sources live in `third_party/lua/` and are compiled
  statically into the CLI (safe subset; no external Lua install). The MIT notice
  ships with the product (`THIRD_PARTY_NOTICES.md`).
- Lua direct topology API: `.lua` scenarios call `topo.add_device`,
  `topo.add_port`, `topo.connect`, `topo.add_route`, `topo.devices`,
  `topo.device`, `topo.routes`, `topo.bgp`, and `topo.now` directly, with
  `run(seconds)` for bounded execution; `exec` remains for the long tail.
- Terminal-only product: interactive CLI plus `.txt`/`.lua`/`.yn` inputs,
  `state` JSON snapshots, and Ctrl-C to interrupt a running simulation. Editing
  commands: `remove-device`, `remove-port`, `disconnect`, `rename-device`,
  `set-ip`. (Earlier GUI/web front ends are archived under `legacy/` and not built.)
- Windows CLI `ysn.exe` with bundled Lua, a six-pointed-star icon, version
  resource, and DPI-aware manifest; `packaging/build-win.ps1` builds a portable
  CLI ZIP and `packaging/sign.ps1` signs it; a Windows CI job builds and uploads
  `ysn.exe`.
- `VERSION`, GNU GPLv3 `LICENSE` (`COPYRIGHT`), `THIRD_PARTY_NOTICES.md`, `CHANGELOG.md`,
  `make dist` / `make install`.
- Hard resource caps: devices 4096, ports 65536 (1024/device), links 65536,
  event queue 5,000,000 (run halts), pcap 2,000,000 frames / 256 MiB, scripts
  16 MiB / 1,000,000 lines, scenes 100,000 commands.
- Interactive line editing: history (saved to `~/.yanas_history`), Tab completion
  (commands and device names), Home/End, Ctrl-A/E/U/K; Windows falls back to line
  input.
- Structured output: `--json` NDJSON (per-command records + final `summary` with
  `state`) and `--log <file>`.
- `make check`: coverage gate (~55%, floor 54%), bounded-memory soak, throughput
  floor; CI adds a `check` job and macOS.
- Quality: `-Werror` (toggle with `WERROR=0`), ASan/UBSan unit tests, deterministic
  parser fuzzing, scenario + CLI tests, gcc/clang CI, `.clang-tidy`.
- IEEE 802.1w RSTP: version-2 BPDUs with port-role/proposal/agreement and
  topology-change flags, superior-proposal synchronization, rapid
  designated/root transitions, MAC flushing, and a short fallback for non-RSTP
  peers; scenario coverage for initial convergence and link failover.
- OSPFv3 for IPv6: Hello/adjacency, DR/BDR election and Network-LSAs, Database
  Description, LSR/LSU/LSAck, Router/Intra-Area-Prefix/Link LSAs, SPF route
  installation, per-interface area/cost/passive settings, ABR Type 3 summaries
  and Type 4 ASBR reachability, stub/NSSA areas with Type 7 translation,
  backbone virtual links, AS-External routes, default-originate,
  static/connected redistribution, IPv6 pseudo-header checksums, LSA
  aging/refresh, and MaxAge withdrawal; scene persistence.
- CLI comfort: command aliases, show shortcuts, help-prefix matching, typo suggestions, guide/wizard labs, and Lua lab helpers/direct IPv6 OSPFv3 APIs.
- UX/labs: guide/wizard templates, doctor, version, aliases, help examples, typo hints, and Lua lab.* helpers.
- Release engineering: Linux/macOS/Windows beta packaging scripts, SHA-256 checksums, docs/QUICKSTART.md, RELEASE_NOTES.md, and tag-driven prerelease CI.
- Release verification: packaging/verify-release.sh and docs/RELEASE.md checklist.
- BGP IPv6 unicast (MP-BGP): MP_REACH/MP_UNREACH over existing sessions, IPv6 RIB, bgp-network6, persistence, and ping6 scenario.
- VRRPv3 for IPv6: vrrp6, virtual MAC/ND ownership, failover, and persistence.
- DHCPv6 IA_PD prefix delegation: dhcp6-pd-server/client/status, per-client prefix bindings, and persistence.
- IPv6 multicast: MLDv1/v2 host groups, MLD snooping switches, multicast6-send, static mroute6 forwarding, and persistence.
- SNMPv2c SET and SNMPv2-Trap: writable sysName/sysContact/sysLocation, multi-varbind PDUs, OID-valued varbinds, and trap emission to managers.
- SNMPv3 USM: engine discovery, noAuthNoPriv, HMAC-MD5-96/HMAC-SHA-96 authentication, localized keys, and snmp-v3/get3/set3 with persistence.
- OSPFv3 IPsec AH: ospf6-auth with MD5/SHA-1/SHA-256, SPI, replay sequence, per-interface verification, and persistence.
- TCP PLPMTUD (tcp-plpmtud): binary-search probe segments, validated PMTU growth to the link MTU, black-hole fallback, and jumbo MTU support up to 9000 bytes.
- SNMPv3 authPriv: AES-128-CFB privacy, RFC 3414 privacy-key localization, salt handling, snmp-v3/get3 priv options, and snmp-set3p.
- PIM-SM IPv4 (pim/pim-status): static RP, Hello neighbors, IGMP-triggered Join/Prune, source-DR Register encapsulation, RP decapsulation, shared-tree forwarding, and persistence.
- PIM-SM for IPv6 (pim6/pim6-status): static RP, MLD-triggered Join/Prune, Register encapsulation/decapsulation, shared-tree forwarding, and persistence.
- PIM-SM state machine completion: Register-Stop, source-specific Join/Prune state, last-hop SPT switch with shared-tree prune, and regstop/spt counters for IPv4 and IPv6.
- PIM-SM dynamic RP: BSR Bootstrap flooding, candidate-RP advertisement/election, pim auto mode, pim-bsr/pim-crp and IPv6 equivalents.
- PIM-SM completion: Assert loser suppression/sending, 60s Join refresh with 180s expiry, and IPv6 PIM pseudo-header checksums.
- PIM-SM RPF and Assert metrics: source-specific data is accepted only on the RPF interface toward the source, and Assert now compares a 32-bit metric then the higher sender address.
- PIM-SM group-to-RP masks: candidate-RP advertisements carry a group prefix and length; RP election uses longest matching prefix, then priority, then a deterministic BSR hash. `pim-crp`/`pim6-crp` accept an optional `[group/prefix|default]`.
- PIM-SM Candidate-RP-Advertisement (type 8) is unicast to the elected BSR, which merges the advertisement into its RP set and re-floods Bootstrap.
- PIM-SM null-Register suppression periodically refreshes stopped source/group state for IPv4 and IPv6.
- Added `pim_sm_rp_mask` and `pim6_sm_rp_mask` scenarios covering group-mask RP election and CRP-Adv; IPv6 link-local control traffic is no longer consumed by multicast forwarding.
- PIM-SM persistence: save/load now records dynamic (`auto`) RP mode correctly, and candidate RPs re-advertise to a newly learned BSR (immediately and on tick refresh), so a reloaded scene selects the dynamic RP without manual reconfiguration; added `pim_sm_reload` and `pim6_sm_reload` scenarios.
- PIM-SM Assert loser state is now keyed by group and ingress interface, so one losing interface no longer suppresses forwarding for that group on other interfaces; added IPv4/IPv6 unit coverage.
- Added a deterministic TCP reference capture corpus under `tests/corpus` with a stored SHA-256 digest and stored `ynpcap` analyzer verdict, wired into `make pcapcheck`.
- Extended RFC 9293 regressions with RST validation in SYN-SENT, PAWS exemption for RST, and explicit zero-window gating checks.
- TCP ACK-beyond-SND.NXT challenge-ACK handling, closing the last core RFC 9293 gap.
- UX: history command, clear command, context-aware error hints, and help text updates.
- UX: context-aware Tab completion for help/guide/show/tcp-congestion, and cls/hist aliases.
- UX: search/find command for usage-text discovery.
- UX: cheatsheet/quickstart/cheat terminal quick-reference command.
- UX: about/info command (version, terminal-only positioning, docs pointers).
- Engineering: CMake presets (default/ninja/mingw), install rules, CTest unit target, CMake CI job, and cross-platform temp paths in unit tests.
- Engineering: parallel scenario runner (`tests/run_tests_parallel.sh`, `make test-parallel`, `-j N`) with isolated per-worker scene copies.
- Engineering: Windows parallel scenario runner and CI use (run_tests_parallel.ps1 -Jobs).
- Security: save warns when `.yn` contains plaintext SNMP/IPsec credentials; SECURITY.md documents the boundary.
- Testing: Topology error-path unit coverage.
- Engineering: CTest also runs the parallel scenario suite on Unix.
- Engineering: `make test` now uses the parallel scenario runner (JOBS-aware).
- Refactor: shared PIM Bootstrap encode/decode in PimRpUtil; remove duplicate IPv4/IPv6 wire logic.
- UX: width-aware, horizontally scrolling interactive line editor with stable
  cursor placement, full CSI key parsing, word editing, Ctrl+L clear, and
  draft-preserving history.
- Testing: LineEditor history add/save/load/cap unit coverage.
- Security: `save <file> redact` replaces stored SNMPv3/IPsec credentials with REDACTED.
- 0.1.0 release gate: 1368 unit checks, 245 Linux / 223 Windows scenarios, coverage 85.4% (floor 85%), fuzz/soak/perf/pcapcheck and Linux/Windows packaging verification passed.
- Engineering: CMake exports compile_commands.json; remaining scale/tooling items closed as documented decisions.
- Packaging: Windows setup.exe installer with license acceptance, install-folder selection, optional user PATH update, uninstall entry, and silent mode.
- Renamed the CLI/binary from netsim to ysn across builds, tests, docs, packaging, and installer (`ysn.exe`); product name remains yanas net.
- Packaging: added optional offline data ISO (`packaging/build-iso.ps1`, `dist/yanas-net-0.1.0-beta.iso`).
- Adoption: Dockerfile/compose, composite GitHub Action, GHCR workflow, docs/WHY.md, and SUPPORT.md (commercial support positioning).
- Deterministic state digest: `--digest` / `--expect-digest`, cross-platform golden corpus (`tests/golden`, `make golden`), and CI checks.
- UX/visualization: `draw [root]` ASCII topology tree (aliases: tree, topology).
- Reporting: `--report` and `report` command (ASCII topology, protocol inventory, state counts, digest).
- UX/project workflow: `ysn init [dir]` with basic/ospf6/multicast templates and overwrite protection.
- Linting: `--check`/`check`/`lint` with `--strict` for topology and protocol sanity checks.
- Engine: `--trace <file>` deterministic JSONL execution trace (time, seq, event); trace callback now carries sequence.
- Engine: cross-platform trace golden corpus (`tests/golden/traces.txt`) with binary-mode JSONL so Linux/Windows event traces match byte-for-byte.
- Engine: replaced the priority_queue EventQueue with a compact binary heap (safe move-out, no const_cast, Reserve) and added ordering/empty-queue unit tests.
- CLI: `--jobs <n>` batch scenario execution with isolated child processes and ordered output.
- Quality: focused clang-tidy profile (warnings-as-errors) enforced in CI; expanded parser fuzzing and deterministic malformed-input unit sweep.
