# Development Log

A chronological record of how the network simulator was built, the design
decisions made along the way, and notable bugs that were found and fixed.
Entries are grouped by development phase in the order they were implemented.
Dates use the format `YYYY-MM-DD`.

---

## Phase 0 — Environment setup (2026-11-20)

- Toolchain: Ubuntu on WSL with `g++` 13.3, C++17.
- Configured VS Code IntelliSense (`c_cpp_properties.json`) to use the Linux
  compiler and its system include paths.
- Adopted a per-module layout under `core/`, `device/`, `engine/`, with each
  module split into `.hpp` (declarations) and `.cpp` (definitions).

## Phase 1 — IPv4 addresses (2026-11-20)

- Added `Ipv4` as a 32-bit value type (`uint32_t value`).
- Parsing: iterate the string, accumulate each octet with `temp = temp*10 + digit`,
  shift each octet into place (`value |= octet << offset`), and validate:
  digits only, at most three per octet, octet `<= 255`, exactly four octets.
- Introduced the `TryParse(...) -> bool` + throwing-constructor pattern so
  untrusted input can be handled without exceptions.
- Added `ToString`, `operator==`, `operator<`, `operator&`, `Any`, `Broadcast`.

Notable fixes:
- Early parser summed digits instead of accumulating (`temp += digit`) and used
  a `uint8_t` for shifted intermediates, which truncated. Corrected to
  `temp = temp*10 + digit` and 32-bit shifts.
- Shift amounts could go negative on malformed input; guarded the octet count.
- `hexVal`-style "returns -1 on failure" results must be stored in a signed `int`,
  otherwise `v < 0` is always false for unsigned types.

## Phase 2 — IPv4 subnets (CIDR) (2026-11-20)

- Added `Ipv4Subnet` storing a canonical network address plus a prefix length.
- `Mask()` converts prefix → mask via `0xFFFFFFFF << (32 - prefix)`, with a
  special case for `prefix == 0` to avoid a shift-by-32 (undefined behavior).
- `Broadcast()` = `network | ~mask`; `Contains(ip)` = `(ip & mask) == network`.
- `TryParse` splits on `/`, parses the address with `Ipv4::TryParse`, parses the
  prefix (0..32) manually, and normalizes the network.
- The `(Ipv4, prefix)` constructor validates the prefix and normalizes the
  network so host bits are always zero.

## Phase 3 — MAC addresses (2026-11-20)

- Added `Mac` as a 6-byte value type (`uint8_t bytes[6]`).
- Hex helpers `hexVal` / `hexChar`; parser collects 12 nibbles into 6 bytes and
  rejects invalid characters / wrong counts.
- Added `==`, `!=`, `<` (lexicographic over bytes), `Zero`, `Broadcast`,
  `ToString` (lowercase, colon-separated).

Notable fixes:
- `operator<` initially returned true if *any* byte was smaller; corrected to
  compare at the **first differing byte** (proper lexicographic order for map
  keys).
- `uint8_t` hex values hid negative sentinels; switched the accumulator to `int`.

## Phase 4 — Ethernet frames (2026-11-20)

- Added `EthernetFrame` with `dst`, `src`, `type` (EtherType), and a byte-vector
  `payload`; constants `kIPv4 = 0x0800`, `kARP = 0x0806`.
- Added `operator==` (including payload), `IsBroadcast`, and a debug `ToString`.

## Phase 5 — ARP (2026-11-20)

- Added `ARP` (`op`, `senderMac`, `senderIp`, `targetMac`, `targetIp`).
- Implemented a standard 28-byte wire format with a big-endian codec
  (`ToBytes` / static `TryFromBytes`).
- Added `MakeRequest` / `MakeReply` factories (requests carry an all-zero target
  MAC) and `IsRequest` / `IsReply`.

Notable fixes:
- `ToString` printed `senderIp` where `targetIp` was intended, and omitted a
  space after `"ARP"`; both corrected.

## Phase 6 — Connectivity: Port, Link, Device base (2026-11-20)

- `Port`: holds `mac`, optional `ip` / `subnet`, a `Link*`, and a `Device*`
  owner. `Send` forwards to the link; `Receive` forwards to the device.
- `Link`: point-to-point; `Transmit(from, frame)` forwards to the *other*
  endpoint; constructing a link wires the ports' back-references.
- Introduced an abstract `Device` base with `portList`, `AddPort`, a pure virtual
  `OnFrame`, and a virtual destructor; `Port::owner` became `Device*`.

Notable fixes:
- Circular includes between `Port`, `Link`, and `Device` were resolved with
  forward declarations in headers and full includes only in `.cpp` files.
- Include paths corrected from `./core/...` to `../core/...`.
- Aligned the `OnFrame` parameter to `const EthernetFrame&` so it overrides the
  base and matches `Port::Receive`.

## Phase 7 — End devices (hosts) (2026-11-20)

- `EndDevice` derives from `Device`, keeps an ARP cache (`std::map<Ipv4, Mac>`).
- `OnFrame`: drop frames not addressed to this port and not broadcast; dispatch
  ARP messages.
- `HandleArp`: decode payload, answer requests targeting the port's IP, and
  record `senderIp -> senderMac` on replies.
- `SendArpRequest`: choose an egress port whose subnet contains the target IP,
  build a request, and send it as an Ethernet broadcast.

Notable fixes:
- The frame filter inverted the broadcast check (dropping all broadcasts);
  corrected to `!(port->mac == frame.dst) && !frame.IsBroadcast()`.

## Phase 8 — Switch (2026-11-20)

- `Switch` derives from `Device`, keeps a MAC table (`map<Mac, Entry>`).
- `OnFrame`: learn the source MAC, flood group-addressed frames, forward known
  unicast, flood unknown unicast; drop frames whose egress equals the ingress.
- `Flood(except, frame)`: send out every port except the one the frame came from.

Notable fixes:
- An early version flooded based on the *source* address; corrected to flood
  based on the *destination* being a group address.
- Missing `Flood` implementation caused a linker error; added.

## Phase 9 — MAC-table aging (2026-11-20)

- Extended the MAC table entry to `{ Port* port; uint64_t lastSeen; }`.
- Added a header-only logical clock `SimClock` (`Now` / `Advance` / `Reset`) so
  time is deterministic and independent of wall-clock time.
- `OnFrame` calls `AgeOut(now)` first; learning refreshes `lastSeen`.
- `AgeOut` erases entries where `now - lastSeen > kAgingTimeout` (using safe
  erase-while-iterating).

## Phase 10 — IPv4 packets (2026-11-20)

- Added `IpPacket` (`ttl`, `protocol`, `srcIp`, `dstIp`, `payload`), with
  `kDefaultTtl = 64` and `kHeaderSize = 20`.
- `ToBytes` emits a 20-byte header (version/IHL `0x45`, total length, TTL,
  protocol, addresses) followed by the payload.
- `TryFromBytes` validates length and version, then reads fields by offset.
- Added `DecTtl` (guards against underflow at TTL 0), `operator==`, `ToString`.

## Phase 11 — Shared codec refactor (2026-11-20)

- The big-endian helpers were duplicated (ARP and, soon, IpPacket). Extracted a
  header-only `core/ByteIO.hpp` (`AppendU8/U16/Ipv4/Mac`, `ReadU8/U16/Ipv4/Mac`)
  and refactored `ARP` to use it.
- Kept single-use helpers (e.g., `hexVal`/`hexChar`, `MaskU32`) local to their
  modules to avoid unnecessary abstraction.

## Phase 12 — Repository and publishing (2026-11-20)

- Initialized Git in the project root, added a C++ `.gitignore` (from the
  official `github/gitignore` template).
- Cleaned up two mistakes: a stray empty repository created in the home
  directory, and a mistakenly published nested repository — then connected the
  project root to the GitHub remote and pushed `main`.
- Added a `.gitattributes` (`* text=auto eol=lf`) to normalize line endings to
  LF, and adopted the official GitHub C++ `.gitignore` template.
- Wrote `README.md` (project documentation) and this `DEVELOPMENT_LOG.md`.

## Phase 13 — Router module (in progress) (2026-11-20)

- Added `device/Router.hpp` / `Router.cpp` with:
  - `struct Route { Ipv4Subnet dst; Ipv4 nextHop; bool direct = false; }`.
  - `struct Router : Device` holding an ARP cache (`std::map<Ipv4, Mac>`) and a
    routing table (`std::vector<Route>`).
- Implemented `Router::IsMyIp(Ipv4)`: returns true if any own port has `hasIp`
  set and a matching IP.
- Declared `OnFrame(Port*, const EthernetFrame&) override` (not yet implemented).
- Planned helpers (to be declared/implemented): `HandleArp`, `SendArpRequest`,
  `Lookup`, `AddRoute`, `FindRoute` (longest-prefix match), `PortForNextHop`.

Notable fixes / lessons:
- Include paths in `Router.hpp` corrected from `./core/...` to `../core/...`.
- `Route::direct` initialized to `false` to avoid an indeterminate bool.
- Declaring (without defining) the `OnFrame` override makes `Router` concrete, but
  linking a program that instantiates it fails with
  `undefined reference to vtable for Router` until `OnFrame` is actually defined.
  A temporary stub `OnFrame` was used — only inside a throwaway test — to
  validate `IsMyIp`.

## Phase 14 — Router refactor, shared ARP, and comment-free sources (2026-11-20)

- Extracted a shared `ArpAgent` (`device/ArpAgent.hpp/.cpp`) that owns the ARP
  cache and request/reply handling. `EndDevice` and `Router` now compose it,
  removing the duplicated `HandleArp` / `Lookup` / `SendArpRequest` code.
- Completed `Router::OnFrame`: ARP dispatch plus IPv4 forwarding — TTL
  decrement, longest-prefix lookup, egress-port selection, next-hop ARP
  resolution, MAC-header rewrite, and transmit.
- Implemented router helpers: `IsMyIp`, `AddRoute` (two overloads), `FindRoute`
  (longest-prefix match), and `PortForNextHop`.
- Made `Device::AddPort` virtual; `Router` overrides it to auto-register a
  `direct` route for each IP-configured port (connected routes), so directly
  attached subnets are reachable without manual configuration.
- Robustness: null-pointer guards in `OnFrame` and `ArpAgent::HandleArp`;
  `Lookup` made `const`; consistent `const&` parameters.

Conventions:
- Source files are comment-free (all `.cpp` / `.hpp`). All documentation lives in
  `README.md` and this log; code carries no comments.

## Phase 15 — Router pending queue, shared Aging, ARP cache aging (2026-11-20)

- Router: added a per-next-hop pending-packet queue (`map<Ipv4, vector<Pending>>`)
  with `FlushPending`. When the next-hop MAC is unknown, `OnFrame` now holds the
  packet and sends an ARP request instead of dropping it; when the reply is
  learned, `FlushPending` transmits the held packets.
- Extracted a header-only generic aging helper `core/Aging.hpp`
  (`AgeOutEntries(table, now, timeout)`), erasing map entries whose
  `now - lastSeen > timeout`. `now` is passed in (no engine dependency).
- `ArpAgent`: time-based cache aging via `SimClock`. Entries now hold
  `mac + lastSeen`; `Learn` upserts and refreshes; `Lookup` drops expired entries
  and refreshes `lastSeen` on a hit; `HandleArp` calls `AgeOut` first.
- `Switch`: `AgeOut` now delegates to the shared `AgeOutEntries`.
- Docs: README updated for `Aging`, ARP cache aging, and the pending queue.

## Phase 16 — Codebase review and hardening (2026-11-20)

- Reviewed every source file against a commercial-quality bar and applied
  targeted, non-cosmetic fixes:
  - `Ipv4Subnet`: replaced `std::isdigit` (undefined behavior for negative
    `char`) with an explicit `'0'..'9'` range check; removed the unused
    `<cctype>` include.
  - `IpPacket`: `TryFromBytes` now validates the 16-bit total-length field and
    slices the payload to it; `ToBytes` throws `std::length_error` if the payload
    would overflow the total-length field. Added `<cstddef>` for `size_t`.
  - `Mac`: added `IsGroup()` (I/G bit); `Switch` now uses it instead of raw
    `& 0x01` bit twiddling.
  - `Device`: deleted its copy operations to prevent slicing of the polymorphic
    base (devices are held by pointer).
  - `Aging`: use `++it` instead of `it++`.
  - Self-sufficient includes: `<cstddef>` in `IpPacket.hpp`, `<map>` in
    `Router.hpp`.
- Verified: all core + device sources compile with `-Wall -Wextra`, zero warnings.
- Docs: README updated (Mac::IsGroup, IpPacket length validation, non-copyable
  Device, review notes).

## Phase 17 — Per-engine clock (A2), removing the global SimClock (2026-11-20)

- Adopted the "A2" clock model: each simulation owns its time. Deleted the global
  `engine/SimClock.hpp`.
- Added `engine/Clock.hpp`: `Clock` interface (`virtual uint64_t Now() const`).
- `Device` holds a `Clock*` and a virtual `SetClock(Clock*)`; `EndDevice` and
  `Router` override it to propagate the clock to their `ArpAgent`.
- `ArpAgent` holds a `Clock*` (`SetClock` / `Now()`); `Switch` reads time from its
  device clock. No module reads a global clock anymore.
- Enables scenario-level parallelism: independent engines can run one per
  thread/process, while the core event loop stays single-threaded and
  deterministic.
- Docs: README updated (Clock / Event / EventQueue / Scheduler, engine-owned time,
  scenario-level parallelism).

## Phase 18 — Event-driven delivery and hot-path optimization (2026-11-20)

- Frames now travel as `FramePtr` (`std::shared_ptr<const EthernetFrame>`) across
  `Device::OnFrame`, `Port::Send`/`Receive`, `Link::Transmit`, and `FrameDelivery`.
  Devices build frames with `make_shared<const EthernetFrame>`; forwarding and
  flooding share one immutable frame, eliminating whole-frame/payload copies on
  the hot path.
- `Link` is event-driven: `Transmit` schedules a `FrameDelivery` via
  `Scheduler::ScheduleAfter(delay, ...)`, with a synchronous fallback when no
  scheduler is attached.
- `engine/Engine` completed: `Engine : Scheduler, Clock` owns the event queue and
  the clock; `Step`/`Run`/`RunUntil`/`Reset`, `ScheduleAt`/`ScheduleAfter`;
  deterministic `(time, seq)` ordering.
- Switch MAC-table aging throttled: sweeps at most every `kSweepInterval` instead
  of on every frame (O(table) per frame removed).
- `ARP::ToBytes` / `IpPacket::ToBytes` reserve their buffer; `Ipv4Subnet::Contains`
  uses a direct mask computation (no temporary `Ipv4`).
- Deferred: Engine-level event allocator/pool (needs real load to tune).
- Verified: all core + device + engine sources compile with `-Wall -Wextra`,
  zero warnings. Docs: README updated (FramePtr, event-driven flow, Engine done,
  status).

## Phase 19 — Topology builder, CLI, and end-to-end run (2026-11-20)

- Moved `Link` from `device/` to `link/` (folder now matches its concern); fixed
  includes in `Port.cpp` and `Topology.cpp`.
- Added `topo/Topology` — owns devices/ports/links (`unique_ptr`), name index,
  builder API (`AddEndDevice/Switch/Router`, `AddPort`, `Connect`, `AddRoute`);
  injects the engine clock into devices and the scheduler/delay into links.
  Constructor and destructor are out-of-line so the header stays light
  (forward-declared device types).
- Added `topo/TopoCommand` — tokenizer + command interpreter shared by both input
  modes (`add-device`, `add-port`, `connect`, `add-route`, `arp`).
- Added `app/main.cpp` — `ysn` entry point: interactive prompt and
  `.txt` script import (blank lines / `#` comments skipped), plus `run`/`step`/
  `lookup`/`help`/`quit`.
- Verified end-to-end: an ARP request/reply across a two-host link completes over
  the event-driven pipeline (`now=2`) and PC1 learns PC2's MAC
  (`lookup PC1 192.168.1.2` → `aa:aa:aa:aa:aa:02`).
- Docs: README structure/Link path/build/run added; status updated.

## Phase 20 — Build system, tracing, VLAN, and ICMP ping (2026-11-20)

- Added a `Makefile` (`make` → `./ysn`, `make clean`); removed `Makefile` from
  `.gitignore` (it is hand-written, not CMake-generated) and ignored the `ysn`
  binary.
- Event tracing: `Engine` has an optional `std::function` trace hook invoked in
  `Step`; the CLI exposes `trace on|off`.
- VLAN (port-based): `Port` gained a `vlan` field; the switch keys its MAC table by
  `(vlan, mac)` and floods/forwards only among ports in the same VLAN. The CLI
  exposes `set-vlan <dev:idx> <vid>`.
- ICMP: added `core/IcmpMessage` (echo request/reply codec) and
  `IpPacket::kIcmp`; `EndDevice` now parses IPv4, answers echo requests (replying
  to the frame's source MAC), and can `SendPing`. CLI exposes `ping <device> <ip>`.
- Verified: `make` builds clean; VLAN-10 switch scenario forwards correctly; a
  host-to-host ping completes over the event pipeline and prints
  `ping reply from 192.168.1.2 seq=1`.
- Deferred: Engine event allocator/pool (measurement-driven; not added speculatively).

## Phase 21 — Regression test suite (2026-11-20)

- Decision: keep the event pool deferred (speculative, needs profiling) and instead
  add the regression protection a commercial product needs.
- Added `tests/`: scene `.txt` files plus `.want` expected-substring files, and
  `tests/run_tests.sh` which builds with `make`, runs each scenario through
  `ysn`, checks the expected output, and cleans up.
- Scenarios: ARP resolution (direct link), ICMP ping, and VLAN isolation (a VLAN-20
  host is unreachable from a VLAN-10 ARP).
- Verified: `bash tests/run_tests.sh` → PASS arp / ping / vlan.
- Docs: README structure (tests/, Makefile), Testing section, status updated.

## Phase 22 — Host gateway, cross-subnet ping, CMake, and event benchmark (2026-11-22)

- Host default gateway: `EndDevice` gained `SetGateway`/`hasGateway`; `SendPing`
  resolves the next hop (the gateway for off-subnet targets) and ARPs for the
  gateway's MAC. New `set-gateway` CLI command.
- Router ARP integration: the router resolves the next-hop MAC through the shared
  `ArpAgent` and flushes queued IP packets once it is known, so a host can ping
  across subnets through a router.
- Added `tests/route.txt` / `route.want`: PC1 in 192.168.1.0/24 pings PC2 in
  192.168.2.0/24 through a router; expects `ping reply from 192.168.2.1`.
- Added `CMakeLists.txt` as an alternative build. Could not be verified here:
  `cmake` is not installed in this environment (the Makefile remains verified).
- Added a `bench [n]` command that schedules and runs `n` no-op events and reports
  events/second. Measured ~5.9M events/s single-threaded, so the event pool is
  **not** needed; that deferred task is closed as unnecessary for realistic loads.
- Verified: `bash tests/run_tests.sh` → PASS arp / ping / route / vlan.
- Docs: README features, build, commands, testing, structure, and status updated.

## Phase 23 — 802.1Q trunk tagging with real frames (2026-11-22)

- Decision: implement VLAN tagging at the frame level (real 802.1Q), not as a
  link-side simulation hack, so the wire format matches IEEE 802.1Q.
- `EthernetFrame`: optional tag `hasVlanTag` / `vlanId` (12-bit VID) / `vlanPcp`
  (3-bit PCP) / `vlanDei`; `type` now holds the inner EtherType. Added `Tci()`,
  `VlanId()`, `WithVlan()`, `WithoutVlan()`, and real `ToBytes()` / `TryFromBytes()`
  that emit and parse `[dst][src][0x8100][TCI][EtherType][payload]`.
- `Port`: added `tagged`; `vlan` is the PVID / native VLAN.
- `Switch`: classifies ingress by port mode (access → PVID, trunk → tag's VID or
  the native VLAN), learns per `{vid, mac}`, and `Emit`s per egress port: a trunk
  pushes a tag, an access port pops it and only forwards when its PVID matches.
- CLI: `set-trunk <dev:idx> [native-vid]`; `set-vlan` now also marks the port
  access (`tagged = false`).
- Added `tests/trunk.txt` / `trunk.want`: PC1 and PC2 sit on different switches in
  VLAN 10, joined by a trunk; ping succeeds across the tagged link.
- Verified: `bash tests/run_tests.sh` → PASS arp / ping / route / trunk / vlan; a
  temp program confirmed the 802.1Q byte layout and `ToBytes`/`TryFromBytes`
  round-trip (tagged and untagged, plus short-buffer rejection).
- Docs: README covers access vs trunk, the frame tag fields, and the commands.

## Phase 24 — Commercial quality gate and bounded resources (2026-11-22)

- First step of the commercial-simulator push: a real safety net plus hard
  resource bounds, all verified locally.
- `Makefile`: default `-Werror`; new targets `unit`, `fuzz`, `san`, and `test`
  (unit + fuzz under `-fsanitize=address,undefined` with leak detection, then the
  scenario suite). Sanitizer binaries live in `build/` (cleaned by `make clean`).
- `tests/unit/unit_tests.cpp`: 66 checks across `Ipv4`, `Ipv4Subnet`, `Mac`,
  `ARP`, `IpPacket`, `IcmpMessage`, and `EthernetFrame` (tagged/untagged codec,
  malformed-input rejection, TTL clamp).
- `tests/fuzz_parsers.cpp`: deterministic (fixed-seed) fuzzing of every byte
  parser; ASan/UBSan-clean over 200k iterations.
- `tests/run_tests.sh`: also fails a scenario when the output contains a `fatal:`
  line, and prints the full output on failure.
- Resource bounds: `Router::pending` gained a per-destination cap
  (`kMaxPendingPerDest = 32`) and an age-out (`kPendingTimeout = 300`) with a
  `droppedPending` counter; `bench` clamps `n` to 50M.
- Verified: `make test` → 66/66 unit checks, 200k fuzz iterations clean (ASan +
  UBSan + leak detection), all 5 scenarios PASS.
- Docs: README build/testing/structure/status updated with the gate and roadmap.

## Phase 25 — Spanning Tree (STP) and loop-free L2 (2026-11-22)

- Chosen loop-protection approach: classic 802.1D STP (per-switch, opt-in) rather
  than a sim-only hop limit, so redundant topologies behave like a real switch.
- Added `device/StpBpdu.{hpp,cpp}`: a 35-byte Configuration BPDU codec (root id,
  root path cost, sender bridge/port id, timers). BPDUs ride a private EtherType
  `0x8E01` on the existing frame path.
- `Port`: added STP fields (`stpCost`, `stpState`, `stpRole`, per-port best BPDU).
- `Switch`: bridge id (priority + lowest-port MAC), event-driven BPDU exchange,
  root election, root/designated/alternate roles, and forwarding gating
  (`OnFrame`/`Emit` drop data on Blocking ports; BPDUs are handled before
  learning). STP is off by default, so non-STP scenes are unchanged.
- CLI: `set-stp <switch> on|off`, `set-bridge <switch> <priority>`,
  `stp-status <switch>`.
- Tests: `tests/stp.txt` (redundant triangle; ping succeeds and `run` converges —
  a storm would never drain the event queue) and `tests/stp_status.txt` (asserts
  `p0 blocking` on SW3). Added a `StpBpdu` round-trip unit test and a guarded
  `timeout` in `run_tests.sh`.
- Verified: `make test` → 71/71 unit checks, 200k fuzz iterations clean, all 7
  scenarios PASS (arp, ping, route, stp, stp_status, trunk, vlan).
- Scope note: convergence is event-driven; periodic Hello/Max-Age timers,
  Listening/Learning forward-delay, and RSTP are deferred to the next sub-step.
- Docs: README features, STP section, commands, Switch API, testing, status updated.

## Phase 26 — ICMP, host auto-ARP, and STP forward delay (2026-11-22)

- Injected a `Scheduler` into `Device` (wired by `Topology`) so hosts and switches
  can schedule timers.
- `EndDevice`: automatic ARP resolution with a bounded pending queue
  (`kMaxPending = 64`); per-ping outstanding table with RTT and a one-shot timeout
  (`kPingTimeout = 50`); handles ICMP Time Exceeded and Destination Unreachable and
  cancels the matching ping by parsing the embedded original IP+ICMP header.
- `Router`: generates ICMP Time Exceeded (TTL <= 1) and Destination Unreachable
  (no route / no egress), and replies to pings addressed to its own interfaces.
- CLI: `ping <device> <target-ip> [ttl]`.
- `Switch`/STP: port state machine Blocking -> Listening -> Learning -> Forwarding
  with per-port forward-delay timers (`kForwardDelay = 15`); a Learning port learns
  but does not forward; `stp-status` prints the live state.
- Tests: `auto_ping`, `ping_timeout`, `ttl`, `unreachable`; the existing `stp` and
  `stp_status` scenarios still pass.
- Verified: 71 unit checks, fuzz clean, 11 scenarios PASS.

## Phase 27 — Lua scripting, CI, and shared command runner (2026-11-22)

- Extracted the CLI interpreter into `topo/CommandRunner`, shared by the
  interactive/file CLI and the Lua bridge.
- Added `script/LuaScript` against the real Lua 5.4 C API: globals `exec(line)`,
  `run()`, and `log(...)`; `.lua` scene files are detected by extension, and
  `--features` reports whether Lua is compiled in.
- `Makefile`: Lua is auto-detected via `pkg-config lua5.4` (`LUA=auto|0|1`, with
  `LUA_CFLAGS` / `LUA_LIBS` overrides and `-DHAVE_LUA`).
- Added `.github/workflows/ci.yml` (gcc/clang matrix; installs `liblua5.4-dev`
  and runs `make test`) and `.clang-tidy`.
- Tests: `tests/lua_ping.lua` (Lua loop + `exec` + `run`); the runner also runs
  `.lua` scenes when Lua is built (feature check) and applies a timeout.
- Verified both build modes: Lua off (`--features` = `core`) and Lua on
  (`--features` = `core lua`), full `make test` -> 71 unit, fuzz clean, 11 `.txt`
  scenarios + `lua_ping.lua` PASS. Local Lua verification used headers extracted
  from `liblua5.4-dev` (CI installs the package normally).
- Scope: STP Hello/Max-Age aging, link-flap reconvergence, and RSTP remain
  (documented in README as planned).

## Phase 28 — Link flap reconvergence, port counters, and tidy (2026-11-22)

- `Link` gained an up/down state (`SetUp`, `IsUp`); transmissions are no-ops when
  down. Devices get `OnLinkUp` / `OnLinkDown` hooks; `Switch` overrides them to
  clear the affected BPDU state, flush the MAC table, re-run the election, and
  re-send BPDUs.
- CLI: `set-link <dev:idx> down|up`.
- Port counters `rx` / `tx` / `drop` (`tx` in `Link::Transmit`, `rx` in
  `Port::Receive`, drops for STP-blocked ingress/egress, VLAN filtering, and
  router drops). CLI: `stats <device>`.
- `Makefile`: `make tidy` (clang-tidy per translation unit); CI gains an advisory
  tidy job.
- Tests: `tests/reconverge.txt` (triangle; flap the active SW1-SW3 link and a
  second ping still succeeds over the alternate path) and `tests/stats.txt`
  (asserts `p0 rx=2 tx=2 drop=0`).
- Verified: 71 unit checks, fuzz clean, 13 `.txt` scenarios + `lua_ping.lua` PASS
  (Lua build).
- Remaining (documented): STP Hello/Max-Age aging, RSTP, pcap export, JSON/YAML
  config, and enforcing clang-tidy.

## Phase 29 — Timers, RSTP mode, pcap, JSON config, and build deps (2026-11-22)

- Bounded time: `run [duration]` advances at most `duration` (default 1000) or
  until the queue is empty; the implicit final drain was removed so periodic
  timers cannot hang a script. `run 50` sets an explicit window.
- STP: periodic Hello BPDUs (`kHello = 2`) now re-arm a `stp-hello` event; keepalive
  BPDUs refresh per-port timestamps and Max-Age (`kMaxAge = 20`) expires stale
  neighbor info. Recompute re-runs when an entry ages out.
- RSTP-style rapid mode: `set-stp-mode <switch> rstp` uses version-2 BPDUs and
  immediate forwarding (no Listener/Learner delay). This is a rapid subset, not
  the full 802.1w proposal/agreement state machine.
- pcap: `Scheduler` gained `TapFrame`/`Now`; `Link::Transmit` taps every frame into
  a `PcapWriter` (standard pcap global header + per-packet records). CLI:
  `pcap <file>` / `pcap off` (prints the captured count).
- JSON config: `topo/JsonConfig` writes/parses a small schema (devices, ports,
  links, stp, routes, gateways) and `load` replays it as commands. CLI: `save` and
  `load`. Fixed a dangling `std::string` reference in the parser (bound `ss.str()`
  temporary) found while testing load.
- Makefile: added `-MMD -MP` header dependency tracking (`.d` files), fixing a
  stale-object vtable crash that appeared only on incremental builds.
- Tests added: `rstp.txt`, `pcap.txt`, `save.txt`, `config_load.txt` (plus
  `tests/config.json`); manual save->load round-trip verified.
- Verified: `make test` (Lua build) -> 71 unit checks, 200k fuzz clean, 16 `.txt`
  scenarios + `lua_ping.lua` PASS.
- Remaining (documented): full 802.1w proposal/agreement; clang-tidy is advisory;
  drop-reason breakdown.

## Phase 30 — Product shell "yanas net" (2026-11-22)

- Branding: name `yanas net`, a red regular-hexagon logo (SVG, rotated 15°),
  version 0.1.0 (`app/Version.hpp`, `VERSION`), plus `--version` and an interactive
  startup banner.
- Embedded local web UI: `./ysn --serve [port]` (loopback only) serves a
  classic desktop-style single-page UI (`web/index.html`, `style.css`, `app.js`,
  `logo.svg`) and a JSON API: `/api/state`, `/api/cmd`, `/api/run`, `/api/step`.
  The server reuses the shared command interpreter and captures stdout into JSON
  responses. Lua is not exposed over HTTP, so the browser cannot execute arbitrary
  code.
- UI: topology canvas (auto-layout; links colored for down / STP-blocked), toolbar
  (add host/switch/router, add port, connect, run/step, ping, STP, save/load),
  live inspector (ports, IP/VLAN, STP state, rx/tx/drop), and a command console.
- Industrial scaffolding: proprietary `LICENSE` placeholder, `CHANGELOG.md`,
  `VERSION`, `make dist` (tarball with binary + web + docs); `dist/` is ignored.
- Tests: `tests/web_test.sh` starts the server and checks static assets + API;
  wired into `run_tests.sh` and CI. Verified all scenarios + web smoke under the
  Lua build (71 unit, fuzz clean).
- Note: this is the product shell/foundation. A fully mature product still needs a
  native installer, a security review/audit, a user manual, and deeper UI/QA; the
  web server is POSIX (WSL/Linux/macOS) — a native Windows (Winsock) port and full
  802.1w remain follow-ups.

## Phase 31 — Native desktop app and logo correction (2026-11-22)

- Product direction corrected: the primary UI is a self-contained native **Win32**
  desktop application (`win/main_win.cpp`, built to `yanasnet.exe` with MinGW-w64
  via `Makefile.win`); it does not depend on a browser or any GUI framework.
- The app embeds `Engine` + `Topology` + `CommandRunner` in-process and draws the
  topology with GDI (grid; links colored for down / STP-blocked; devices by kind;
  selection highlight). Toolbar: add host/switch/router, add port, connect, run,
  step, ping, STP, save, load. Live inspector (ports/IP/VLAN/STP/counters),
  command console (captures stdout), status bar, classic gray desktop styling.
- Logo corrected to a red **six-pointed star** (hexagram), drawn with 12-vertex GDI
  polygons in the app and updated in `web/logo.svg`.
- The loopback JSON/web UI is retained only as an optional POSIX headless/CI
  endpoint (`--serve`); it is no longer the product UI.
- Build/verify: `mingw32-make -f Makefile.win` -> `yanasnet.exe` (458 KB);
  launched with `Start-Process`, ran without crashing for the smoke window, then
  stopped. Core still covered by `make test` (71 unit, fuzz, scenarios, web
  endpoint).
- Next for "mature industrial": code-sign the executable, an installer
  (MSI/Inno), an embedded application icon/manifest, a user manual, and coverage
  gates.

## Phase 32 — Draggable topology nodes (2026-11-22)

- Canvas nodes are now draggable: mouse-down hit-tests and starts a drag
  (`SetCapture`), mouse-move updates the node position with clamping to the canvas,
  mouse-up ends it; links are redrawn from the updated positions.
- Positions live in a name→point map: new devices are auto-placed on a grid while
  moved devices keep their position across refresh/run/commands (stale entries are
  pruned). The drag offset keeps the grab point under the cursor.
- Rebuilt `yanasnet.exe` (MinGW-w64) and smoke-launched (ran 2 s, then stopped).
- Follow-up for a fully industrial build: persist canvas positions in the JSON
  scene format, plus executable icon/manifest, installer, and code signing.

## Phase 33 — Scene files `.yn` and New/Open/Save (2026-11-22)

- Added `Topology::Clear()` so the desktop app can reinitialize. `ClearSession()`
  resets the engine (`Engine::Reset`), clears the topology/queue, pcap, selection,
  and node positions.
- `JsonConfig`: scene save/parse now carries a `layout` array (device → x, y);
  signatures take a `LayoutMap`. The `.yn` file is JSON content (devices, ports,
  links, stp, routes, gateways, layout). `save`/`load` commands updated; the CLI
  ignores layout, the GUI applies it.
- Desktop app File workflow: `New`, `Open...`, `Save`, `Save As...` via the Win32
  common dialogs (`GetOpenFileNameA`/`GetSaveFileNameA`, filter `*.yn`, default
  extension `yn`). `Save` writes the current path (prompting if untitled), `Open`
  reinitializes then replays the scene, and the window title shows the file name.
  Toolbar gains New/Open/Save.
- Migrated the sample scene to `tests/config.yn` (with layout); updated
  `config_load`/`save` scenarios and docs.
- Verified: `make test` (Lua build) all green; rebuilt `yanasnet.exe` (MinGW-w64,
  now links `comdlg32`) and smoke-launched it.
- Remaining for "mature industrial": executable icon/manifest, installer, and code
  signing; positions are saved in `.yn` but there is no undo/dirty-prompt yet.

## Phase 34 — Product-grade CLI (2026-11-22)

- Reworked the CLI entry point into a real product surface: `--help/--version/
  --features`, documented options, and stable exit codes (0 success, 1 runtime/
  script error, 2 usage error).
- File dispatch by extension: `.yn`/`.json` load a scene directly, `.lua` runs a
  Lua script, anything else is a line-command script. `-i/--interactive` enters the
  prompt after loading; `-q/--quiet` suppresses status lines; `--keep-going`
  continues after errors; `--no-lua` hardens against untrusted Lua.
- Script errors now report `file:line: error: ...` (scene commands report the
  command index) and stop at the first error by default.
- `CommandContext` gained `quiet`; `run`/`step`/`trace` honor it. Added `new`
  (reset) and `demo` (sample 2-host + switch ping) commands for onboarding.
- Added `docs/ysn.1` (man page), `make install` (binary + man, honoring
  `PREFIX`/`DESTDIR`), and `docs/` in `make dist`.
- Added `tests/cli_test.sh` (version/help/usage-exit/scene/error-line/quiet),
  wired into `run_tests.sh`/CI. Verified: all unit/fuzz/scenario/web/CLI checks
  pass; `make install DESTDIR=/tmp/...` and `make dist` produce the expected tree.
- Note: the terminal build is now product-grade for technical/automation users
  (stable contract, diagnostics, docs). "Commercial" still also implies support,
  legal, signing, and marketing, which are non-code workstreams.

## Phase 35 — Secure-by-default Lua sandbox (2026-11-22)

- Lua files still run directly, but now in a restricted environment by default:
  only base (minus `dofile`/`load`/`loadfile`/`require`), `string`, `table`,
  `math`, `utf8`, and `coroutine` are opened; `os`, `io`, `package`, and `debug`
  are not loaded, removing the previous arbitrary-code-execution paths.
- Added a per-run instruction budget (50M instructions) via `lua_sethook`
  (`LUA_MASKCOUNT`) and a 4 MiB script-size limit, so runaway/infinite scripts and
  oversized inputs terminate quickly. `--no-lua` still disables Lua entirely.
- Tests: `tests/lua_sandbox.lua` (asserts `os` and `require` are unavailable →
  `sandbox ok`) and `tests/lua_budget.lua` (infinite loop → `instruction budget`,
  exits non-zero in <1 s). Both run in the scenario suite under the Lua build.
- Verified: full gate green (71 unit, fuzz, 17 `.txt` + 3 Lua scenarios, web, CLI).
- Note: this is a capability sandbox for a local simulator, not a hardened
  multi-tenant container; the command set still intentionally allows scene file
  save/load and pcap output.

## Phase 36 — Bundled, statically linked Lua (2026-11-22)

- Vendored Lua 5.4.6 under `third_party/lua/` as a safe subset: core VM + auxlib +
  base/table/string/math/utf8/coroutine. `liolib`, `loslib`, `loadlib`, `ldblib`,
  and `linit` are excluded, so `os`/`io`/`package`/`debug` are not even compiled
  (stronger than runtime blocking).
- Builds link Lua statically: the POSIX `Makefile` compiles the C sources with
  `$(CC)` into `liblua.a` and always defines `HAVE_LUA`; `CMakeLists.txt` builds a
  `yanas_lua` static library; `Makefile.win` compiles the same sources with MinGW
  `gcc` and links `yanasnet.exe`. The system/`pkg-config` Lua dependency is gone
  and CI no longer installs `liblua5.4-dev`.
- Desktop app: File > Run Lua Script... runs a sandboxed scenario and routes its
  output to the console.
- Licensing: added `third_party/lua/LICENSE` and `THIRD_PARTY_NOTICES.md` (MIT);
  `make dist` includes `third_party` and the notice.
- Verified: WSL `make test` green with bundled Lua; `ldd ysn` shows no `liblua`
  (static); Windows `yanasnet.exe` rebuilt with Lua and smoke-launched.
- Note: users need no Lua environment at all.

## Phase 37 — Windows CLI, resources, packaging, and Windows CI (2026-11-22)

- Ported the embedded JSON server from POSIX sockets to a portable layer: POSIX on
  Unix and Winsock2 on Windows (`socket_t`, `StartSockets`, `CloseSock`, `-lws2_32`).
  `ysn.exe --serve` now works on Windows (verified: HTTP 200 from
  `http://127.0.0.1:18081/api/state`).
- Built a second Windows executable: `ysn.exe` (console CLI, bundled Lua,
  `--serve`) alongside `yanasnet.exe` (GUI). Both link the same vendored Lua.
- Windows resources: generated `win/yanas.ico` (16/32/48 six-pointed star),
  `win/yanas.manifest` (DPI aware), and `win/yanas.rc` (icon + VERSIONINFO); the
  GUI loads the icon from the resource. Version info verified via
  `(Get-Item yanasnet.exe).VersionInfo`.
- Packaging/signing: `packaging/build-win.ps1` (both exes + portable ZIP),
  `packaging/yanas-net.iss` (Inno Setup), `packaging/sign.ps1` (signtool), and a
  Windows CI job (MSYS2/MinGW builds both executables and uploads artifacts).
- Build hygiene: POSIX Lua objects now live under `build/lua/` to avoid mixing
  MinGW COFF objects with ELF builds; `make dist` excludes `*.o/*.a` and includes
  `packaging/`, `win/` resources, and both Windows executables when present.
- Verified: WSL `make test` fully green with bundled Lua and the portable server;
  Windows `ysn.exe` (`--version/--features/lua_sandbox/config.yn/--no-lua`) and
  `yanasnet.exe` smoke-launched; portable ZIP contents checked.
- Note: Inno Setup compilation and actual code signing require the external tools
  and a certificate (not available here); the scripts are provided.

## Phase 38 — Terminal-only pivot and CLI editing (2026-11-22)

- Product focus narrowed to the terminal for technical users. The native GUI and
  the loopback web/JSON front end were moved to `legacy/` (kept for reference, not
  built) and removed from the build, CI, docs, and packaging. The Windows console
  CLI (`ysn.exe`) remains; the portable ZIP is CLI-only.
- New editing commands: `remove-device`, `remove-port`, `disconnect`,
  `rename-device`, `set-ip`. `Topology` gained the corresponding operations
  (removing a port also removes its link; router connected routes are rebuilt).
- `state` command prints a JSON snapshot (devices, ports/IP/VLAN/STP state,
  counters, links, time) for automation, replacing the web `/api/state` use case.
- Ctrl-C now interrupts a running simulation cleanly: `Engine` has a
  `shouldStop` hook checked in `Run`/`RunUntil`; the CLI installs a `SIGINT`
  handler, prints `interrupted; now=...`, and keeps the process responsive.
- Build/CI/packaging: Makefile/CMake/`Makefile.win` build only `ysn`(exe);
  Windows resources (icon/version/manifest) remain on the CLI; CI's Windows job
  builds `ysn.exe`; `packaging/build-win.ps1` produces a CLI ZIP.
- Tests: CLI regression extended with `edit-state` (rename + set-ip + absence of
  the old name) and `remove-disconnect` checks. Ctrl-C verified with a busy
  three-switch STP scenario under `timeout -s INT` (`interrupted`).
- Verified: WSL `make test` green (71 unit, fuzz, 17 scenarios + 3 Lua + CLI),
  Ctrl-C interruption, Windows `ysn.exe` build and smoke.

## Phase 39 — Caps, line editing, JSON output, and quality gates (2026-11-22)

- Hard resource caps: `Topology` limits devices (4096), ports (65536, 1024/device),
  and links (65536); `Engine` caps the event queue (5,000,000) and sets `halted`
  (the `run` command reports it); `PcapWriter` caps frames (2M) and bytes (256 MiB,
  reports on `pcap off`); scripts are limited to 16 MiB / 1M lines and scenes to
  100k commands.
- Interactive line editor (`app/LineEditor`): POSIX termios and native Windows
  console implementations with history (`↑`/`↓`), Tab completion (commands + device
  names), Home/End, Ctrl-A/E/U/K, history persisted to `~/.yanas_history`; non-TTY
  falls back to `std::getline`. Windows uses `ReadConsoleInputW` + VT rendering, so
  it works in PowerShell/cmd.
- Structured output: `--json` emits NDJSON (one `{line,cmd,ok,output,error}` per
  command plus a final `{summary,state}`); `--log <file>` mirrors it to a file.
  `StateSnapshot` is exposed from the command layer; Lua `print` now routes through
  the captured stream.
- Quality gates: `make check` = `make test` + `tests/coverage.sh` (gcov aggregate,
  measured ~58%, threshold 55%), `tests/soak.sh` (256 MiB `ulimit -v`, STP
  reconvergence), and `tests/perf.sh` (bench throughput floor 200k events/s).
  `bench` now schedules in chunks to keep memory bounded.
- Build/CI: `WERROR=0` toggle; portable `find -delete` cleanup; CI adds a `check`
  job (coverage/soak/perf) and a macOS job; `make dist` now ships the full source
  tree (core/device/link/engine/topo/app/script/tests, `.github`, etc.).
- Unit tests extended to 137 checks (topology/event caps, engine ordering/trace,
  JSON round-trip, ICMP errors, pcap caps, end-to-end host and router ping).
- Verified locally: `make check` green (137 unit, fuzz, scenarios, CLI; coverage
  ~58%; soak ok; perf ~11M events/s); Windows `ysn.exe` rebuilt and `--json`
  / piped fallback verified.

## Phase 40 — Open source under GPLv3 and project assets (2026-11-22)

- License switched from the proprietary placeholder to the **GNU GPL v3.0 or
  later**: `LICENSE` is now the GPLv3 text, `COPYRIGHT` was added, and
  `SOURCE-CODE.md` documents source availability. Bundled Lua (MIT) is
  GPL-compatible; its notice remains in `THIRD_PARTY_NOTICES.md`.
- Binary distributions now include corresponding source: `make dist` produces the
  source tarball, and `packaging/build-win.ps1` builds a source ZIP and embeds it
  in the Windows CLI ZIP (GPLv3 section 6).
- Added open-source project assets: `examples/` (two hosts, switch/VLAN, router,
  STP, Lua, `.yn` scene), `docs/USER_GUIDE.md` (operator walkthrough),
  `CONTRIBUTING.md`, `SECURITY.md`, and `docs/logo.svg`.
- Tests: `tests/examples.sh` runs every example and is wired into
  `tests/run_tests.sh`/CI, so the examples stay runnable.
- Docs: README license/examples/structure/status updated; man page gains a LICENSE
  section.

## Phase 41 — Diagnostics, traceroute, and topology export (2026-11-22)

- `traceroute`: `EndDevice` sends sequential ICMP echo probes with TTL 1..N,
  reusing the ARP/TTL/ICMP paths. Time Exceeded replies print each hop, timeouts
  print `*`, and an echo reply prints the target and stops. Implemented with a
  one-shot `trace-next` event between probes.
- Diagnostics: `devices`, `links`, `ports <dev>`, `routes <router>`,
  `arp-table <dev>`, `mac-table <switch>` (ages from the logical clock).
- `export dot|svg`: new `topo/Export` writes a Graphviz DOT file or a self-contained
  SVG topology diagram, so the network can be visualized without a GUI.
- Tab completion now completes `dev:idx` port references and `export dot|svg`.
- Tests: `tests/traceroute.txt`, `tests/show.txt`; `cli_test.sh` checks the show
  commands and verifies the DOT/SVG files; `examples/07_traceroute.txt`.
- Verified: `make test` green (144 unit checks, fuzz, 20 scenarios + 3 Lua + CLI +
  7 examples); `make check` coverage 55.6% (floor 55%), soak and perf pass; Windows
  `ysn.exe` rebuilt and `traceroute` / `show` / `export` verified.

## Phase 42 — UDP, terminal map, and scale generator (2026-11-22)

- UDP: added `core/UdpDatagram` (8-byte header + payload) and `IpPacket::kUdp`.
  Hosts can run an echo service (`udp-echo <dev> on|off [port]`) and send datagrams
  (`udp-send <dev> <ip> <dport> <text...>`); replies reuse the ARP/pending path.
- Terminal usability: `map` prints an adjacency map (device kind, ports, links).
- Scale: `generate tree <depth> <fanout>` builds a switch tree with one host per
  leaf (capped for /24 and device limits); `tests/scale.txt` pings across a
  3x3x3 tree (40 switches, 27 hosts).
- Tests: `tests/udp.txt`, `tests/scale.txt`, `examples/08_udp.txt`, plus UDP,
  UDP-echo, and command-layer unit tests (155 checks).
- Docs: README/user guide/man updated for UDP, map, and tree generation.
- Note: this is the first protocol-breadth slice; TCP, DHCP/DNS, ACL/NAT, dynamic
  routing, IPv6, and parallel scenario batches remain follow-ups.

## Phase 43 — Simplified TCP, ACLs, and per-command help (2026-11-22)

- TCP: added `core/TcpSegment` (20-byte header + flags/payload) and
  `IpPacket::kTcp`. Hosts can run a TCP echo service (`tcp-echo`) and a client
  (`tcp-echo-client`) that performs SYN/SYN-ACK/ACK, sends data, receives the echo,
  and closes with FIN. This is a simplified TCP (no retransmission/windowing).
- ACLs: `Router` supports ordered inbound/outbound rules (`acl <router> in|out
  allow|deny <src/p> <dst/p> <any|icmp|tcp|udp>`), evaluated per packet; denied
  packets are dropped and counted.
- UX: `help <command>` prints detailed usage.
- Tests: `tests/tcp.txt`, `tests/acl.txt`, CLI `command-help` check, and unit tests
  for `TcpSegment`, TCP echo end-to-end, and ACL deny (167 checks).
- Docs: README/user guide/man/CHANGELOG updated.
- Remaining roadmap: DHCP/DNS, NAT, dynamic routing (RIP/OSPF-lite), IPv4
  fragmentation, IPv6, full RSTP, `--jobs` parallel scenarios, and the `src/`
  restructure + CMake presets.

## Phase 44 — Retract the "TCP" claim, add impairment and TCP wire groundwork (2026-11-22)

- The simplified transport is now explicitly `tcp-lite` (commands, output, docs)
  and is **not** advertised as TCP. Calling it TCP was misleading; a reliability-
  focused product must not do that.
- Link impairment: `set-link <dev:idx> loss|dup|jitter|clear ...` with a per-link
  deterministic RNG; `tests/loss.txt` (100% loss → ping timeout) and
  `tests/impair_clear.txt` (restore → ping succeeds).
- TCP wire groundwork: `TcpSegment` now carries options and computes/verifies the
  real ones-complement checksum over the IPv4 pseudo-header
  (`ToBytes(src,dst)`, `TryFromBytes(...,src,dst)`).
- Tests: `tests/tcp_lite.txt`; checksum/options unit tests; loss/impair scenarios.
- Next: a real RFC 9293 TCP stack (state machine, retransmission, flow/congestion
  control, options) built internally and exposed only after it passes loss/reorder
  tests; then DHCP/DNS, NAT, dynamic routing, IPv6, full RSTP, and scale/engineering.

## Phase 45 — Real TCP core (internal) (2026-11-22)

- Added `netstack/TcpConnection`: state machine (Closed/Listening/SYN-SENT/
  SYN-RCVD/ESTABLISHED/FIN-WAIT-1/2/CLOSE-WAIT/CLOSING/LAST-ACK/TIME-WAIT) with
  sequence/ack handling, send/receive, out-of-order reassembly, RTO timer with
  exponential backoff and retransmission, and FIN/TIME_WAIT.
- Deliberately **not exposed** in the CLI: `tcp-lite` remains the only user-facing
  transport (clearly experimental, not TCP) until the core passes more tests.
- Tests: two `TcpConnection`s driven over a simulated wire under `Engine` —
  handshake, data transfer, graceful close, and loss-driven retransmission
  (`totalRetransmits > 0`); 175 unit checks. Coverage now includes `netstack`
  (54.7%, floor 54).
- Next: options (MSS/window scale/SACK), congestion control (slow start/CA/fast
  retransmit), zero-window probes, keepalive, then expose `tcp-*` after loss/reorder
  tests; then DHCP/DNS, NAT, dynamic routing, IPv6, full RSTP, scale/engineering.

## Phase 46 — Real TCP exposed in the CLI (2026-11-23)

- Wired `netstack/TcpConnection` into `EndDevice`: hosts now own a deque of TCP
  connections. `HandleIp` tries `HandleTcpStack` first (real TCP) and falls back
  to the deprecated `tcp-lite` path only when no TCP connection/listener matches.
- New commands: `tcp-listen <device> on|off [port]` (real TCP echo service) and
  `tcp-connect <device> <ip> <port> [text...]` (client; sends text after the
  handshake and prints `tcp reply from <ip>:<port> "<text>"`).
- Outgoing segments go through the normal IPv4 path: routing, next-hop ARP with
  pending queue, then Ethernet. Works over a single link and through routers.
- Connection setup uses per-host ephemeral ports (`nextTcpLocalPort`, starting at
  40000); server connections bind the listening port and learn the peer from SYN.
- Tests: three new scenarios — `tcp.txt` (direct link), `tcp_router.txt` (host →
  router → host), `tcp_loss.txt` (30% loss drives retransmission). All 28 `.txt`
  scenarios, 3 Lua scenarios, 12 CLI checks, and 9 examples pass; 175 unit checks.
- `tcp-lite-*` remains available (and deprecated) as a legacy/contrast transport.
- Next: TCP refinements (MSS/WS/SACK, zero-window probes, keepalive), then
  DHCP/DNS, NAT, dynamic routing, IPv6, full RSTP, scale/engineering.

## Phase 47 — DHCP and DNS (2026-11-23)

- Added `core/DhcpMessage` (BOOTP/DHCP subset): fixed header, magic cookie, and
  options 53/54/50/51/1/3/6 with strict bounds checking.
- Added `core/DnsMessage`: header, uncompressed name encoding, compression-pointer
  decoding, A questions/answers, and NXDOMAIN support.
- `EndDevice` now runs a DHCP server (pool scan, per-MAC lease reuse, broadcast
  OFFER/ACK, DNS option) and a DHCP client (DISCOVER/OFFER/REQUEST/ACK, then
  applies IP/prefix, gateway and DNS). UDP is intercepted for ports 67/68 before
  the destination-IP check so a host without an address can bootstrap.
- DNS: `dns-server` enables A-record answers from a case-insensitive table;
  `dns-query` resolves via an explicit server or the DHCP-provided DNS server.
- Commands: `dhcp-server`, `dhcp-client`, `dns-server`, `dns-record`, `dns-query`
  (help, usage and Tab completion updated).
- Tests: new scenarios `dhcp.txt`, `dhcp_dns.txt`, `dns.txt`, `dns_nx.txt`
  (32 `.txt` total); DHCP/DNS codec unit tests raise the unit count to **206**.
- Next: NAT, dynamic routing (RIP/OSPF-lite), IPv6, full RSTP, scale/engineering.

## Phase 48 — Router NAT (2026-11-23)

- Added source NAT/PAT to `Router`: an inside/outside port pair; outbound TCP,
  UDP and ICMP echo traffic is rewritten to the outside address with a unique
  translated port/id, and return traffic is translated back.
- TCP payloads are decoded and re-encoded so the pseudo-header checksum stays
  valid after address/port edits; UDP uses its zero-checksum encoding; ICMP echo
  ids are remapped and restored.
- Inbound port forwarding (`nat-port`) performs DNAT to an inside host and
  creates the reverse mapping, so the outside client sees replies from the
  public address/port. Translation table is capped (`kMaxNat`).
- Commands: `nat <router> on <inside-dev:idx> <outside-dev:idx> | off`,
  `nat-port <router> tcp|udp <public-port> <inside-ip> <inside-port>`, and
  `nat-table <router>` (mappings and forwards); help/completion updated.
- Tests: `nat_tcp`, `nat_udp`, `nat_ping`, `nat_forward`, `nat_table` scenarios
  (37 `.txt` total); coverage 55.6%. Example `11_nat.txt`.
- Next: dynamic routing (RIP/OSPF-lite), IPv6, full RSTP, scale/engineering.

## Phase 49 — RIP v2-lite dynamic routing (2026-11-23)

- Added `core/RipMessage` (command/version header plus 20-byte IPv4/mask/metric
  entries) with strict size and version validation; metrics beyond 16 clamp to
  infinity.
- `Router` runs RIP on UDP 520 over link-local Ethernet/IP broadcast (TTL 1),
  intercepted before normal forwarding so broadcasts never transit the router.
  Updates are sent every 30 time units and immediately when RIP is enabled.
- Learned routes are stored in the route table with `metric`, `dynamic`,
  `learnedFromPort` and `expiresAt`; split horizon skips routes on the source
  port, and dynamic routes expire after 180 units.
- Route selection now breaks equal-prefix ties by metric, so connected/static
  routes (metric 0) win over learned ones.
- Commands: `rip <router> on|off` and `rip-status <router>` (connected, static
  and learned routes with next hop and metric); help/completion updated.
- Tests: `rip.txt` (ping across two routers after convergence) and
  `rip_status.txt` (learned 192.168.2.0/24 via 10.0.0.2 metric 2); RIP codec
  unit tests bring the unit count to **218**; 39 scenarios. Coverage 55.3%.
  Example `12_rip.txt`.
- Next: OSPF-lite, IPv6, full RSTP, scale/engineering.

## Phase 50 — Real OSPFv2 single-area core (2026-11-23)

- Removed the experimental "OSPF-lite" implementation (UDP 89 hop flooding) and
  its commands/tests; it was not RFC 2328 and is no longer exposed as OSPF.
- Added `core/OspfPacket`: RFC 2328 packet header (version/type/length, router
  and area IDs, checksum, authentication), Hello, Database Description, Link
  State Request/Update/Ack, Router-LSA and Network-LSA codecs, packet checksum
  and Fletcher LSA checksum, with strict length/field validation.
- Tests: 31 new checks (266 unit checks total) covering all packet types, LSA
  round-trips, checksum failure detection, malformed lengths and simple-password
  authentication fields.
- Next: per-interface state, Hello timers, neighbor FSM, DR/BDR election, LSDB
  aging/sequence, DD/LSR/LSU exchange, SPF, and the `ospf`/`ospf-status` CLI.
- Step 2: real adjacency path implemented: IP protocol 89 with AllSPFRouters
  multicast (224.0.0.5 / 01:00:5e:00:00:05), Hello timers 10/40, neighbor
  Init/2-Way states, dead-neighbor expiry, and DR/BDR election with a Wait
  timer. `ospf`/`ospf-status` now expose interfaces, DR/BDR and neighbors.
- Tests: `ospf_hello` and `ospf_dr` scenarios confirm 2-Way adjacency and
  BDR/DR assignment; unit count remains 266.
- Step 3: DD/LSR/LSU/LSAck exchange, Router-LSA and Network-LSA origination and
  flooding, LSDB keyed by (type, LS ID, advertising router), and Dijkstra SPF
  with next-hop resolution and route installation. DD uses a compact two-phase
  exchange; LSA sequence numbers only advance on topology change.
- Tests: `ospf` (three-router chain ping), `ospf_full`, `ospf_status`
  (`192.168.3.0/24 via 10.0.0.2 metric 3`) plus `ospf_hello`/`ospf_dr`.
- Added LSDB aging: ages advance every Hello tick, self-originated LSAs refresh
  at 1800s, other LSAs are removed at MaxAge, and same-sequence lower-age LSAs
  refresh peers. Added `ospf-auth <router> none|simple <password>` and an
  auth scenario.
- Windows-first verification: added `tests/run_tests.ps1`, made pcap/save
  scenarios use relative paths, and ran every scenario, Lua test, and example
  against `ysn.exe` in PowerShell (all pass).
- Remaining before calling OSPF complete: multi-area/ABR, LSA types 3-5, MD5
  authentication, and DD/LSU retransmission.
- Next: those OSPF gaps, then IPv6 and full RSTP.

## Phase 51 — Centralized build artifacts (2026-11-23)

- POSIX build now writes all objects and dependency files under
  `build/obj/<layer>/` instead of next to sources; Lua objects/archive remain
  under `build/lua/` and `build/liblua.a`.
- `make clean` removes `build/` and also sweeps any legacy `*.o`/`*.d` left in
  source or `third_party/` directories.
- `Makefile.win` now writes Lua objects to `build/win/lua/` and the resource to
  `build/win/yanas_res.o`; `clean` removes those and any legacy copies.
- `tests/coverage.sh` links and runs gcov against `build/obj/*`, and builds with
  `-j` (default 4) so coverage builds finish reliably on `/mnt/c`.
- Verified: POSIX and MinGW builds leave no `.o`/`.d` outside `build/`;
  coverage passes at 54.9% (threshold 54%); unit and scenario suites pass.

## Phase 52 — TCP/OSPF hardening and Go stress tooling (2026-11-23)

- TCP: SYN/SYN-ACK now carry MSS and window-scale options; MSS is negotiated
  (clamped 536..1460) and send/receive windows are scaled after the handshake.
- TCP reliability: SRTT/RTTVAR RTO estimation (clamped 20..500, Karn rule),
  retransmission of the oldest unacked segment instead of only the last one,
  RST abort handling, partial-ACK trimming, and basic zero-window probes.
- TCP SACK: SACK-permitted in SYN, receiver SACK blocks (up to 3 coalesced
  ranges) on out-of-order/duplicate ACKs, and sender selection of the first
  unsacked hole at the third duplicate ACK.
- TCP lifecycle: unmatched TCP segments now receive an RST (preserving the
  deprecated tcp-lite fallback), clients report resets, and closed connection
  slots are pruned before new connections are created.
- TCP keepalive: optional per-host (`tcp-keepalive`), 300/75/3 idle/interval/
  probe defaults, probe ACK handling, activity tracking, and timeout abort with
  a client/server notification. New `tcp_keepalive` scenario.
- TCP edge cases: zero-window updates are applied even without ACK progress,
  window reopening resumes transmission, persist probes keep retrying, and
  simultaneous open/close transition correctly (unit coverage added).
- TCP operational hardening: per-host 256-connection cap with RST refusal,
  dropped/reset/accepted counters, and `tcp-status` showing state, RTO, cwnd,
  window, unacked bytes and retransmissions. New `tcp_status` scenario.
- TCP timestamps (RFC 7323-style): SYN/ACK negotiation, TSecr echo,
  timestamp-based RTT sampling, deterministic per-endpoint ISN generation, and
  receive-window validation for RST acceptance.
- TCP flow behavior: delayed ACK (second in-order segment or a 2-tick timer,
  immediate for out-of-order/control) and Nagle (small writes wait for an ACK
  while data is outstanding).
- TCP SACK recovery/DSACK: recovery point, one retransmission per detected hole,
  cwnd inflation during recovery, exit on full ACK, and receiver DSACK blocks
  with sender DSACK counters exposed by `tcp-status`.
- TCP SYN backlog/cookies: per-listener backlog (`tcp-backlog`), stateless
  cookie SYN-ACK when half-open space is full, cookie validation with a
  time-bucket secret, and accepted/sent cookie counters. New `tcp_backlog`
  scenario exercises two simultaneous clients with backlog 1.
- Build workflow: `make test`/runners no longer clean `build/`; coverage builds
  in `build/cov/` and leaves the normal build intact.
- OSPF: added per-neighbor LSA retransmission queues cleared by LSAck, DD/LSR
  retransmission timers, and Full-state DD recovery so a lost final DD no longer
  deadlocks the exchange. New `ospf_loss` scenario converges under 30% loss.
- Tooling: added `tools/ynstress` (Go) to run all scenarios in parallel and
  repeat them, checking `.want` output and timing. Go is used only for tooling;
  the simulator hot path stays C++17.
- Tests: 304 unit checks (TCP MSS/WS/SACK/DSACK/timestamps/delayed-ACK/Nagle/
  recovery), 51 scenarios including `ospf_loss`, `tcp_reset`, `tcp_keepalive`,
  `tcp_status` and `tcp_backlog`; PowerShell runner and Go stress run
  (`-repeat 3`) pass; coverage 58.4% (floor 54%).
- Scope discipline: no speculative configuration or proto-feature is added;
  every change must alter observable behaviour and come with a unit or scenario
  test. Go stays in tooling; the deterministic hot path remains C++17.

## Phase 53 — Modular Go tooling and PCAP conformance (2026-11-24)

- Go tools are split into `cmd/` entry points and `internal/` packages:
  `ynstress` (scenario discovery, parallel runner) and `ynpcap` (pcap reader,
  Ethernet/VLAN, IPv4, TCP, OSPF decoders, conformance checks). `make gotest`
  runs their Go tests.
- Added `ynpcap`: validates IPv4/TCP/OSPF checksums, TCP handshake flow and SYN
  options (MSS/WS/SACK/timestamps), OSPF version/type/checksum and LSA checksums;
  exits non-zero on issues.
- IPv4 header checksum is now generated and verified; NAT and forwarding
  recompute it through `IpPacket::ToBytes`.
- Integration check: a 218-frame capture containing OSPF and TCP reported
  `tcp_segments=14 tcp_flows=1 ospf=192 ospf_lsas=10`, all four SYN options
  present, and `issues=0`.
- Tests: 305 unit checks, 51 scenarios, Go `go test ./...` for both tools,
  PowerShell runner and Go stress pass; coverage last measured 58.4%.

## Phase 54 — Live bridge experiment (archived) (2026-11-24)

- Archived to `legacy/live-bridge/`; it is not built, packaged, or part of the
  offline product. The active simulator no longer exposes `--live` or
  `Port::bridge`.
- Original experiment: added `Port::bridge` and `ysn --live` with
  length-prefixed frames, wall-clock stepping, and a modular Go `ynbridge`
  (frame/ysn/bridge/tap) for Linux TAP.
- Real-stack verification (archived): a root TAP run assigned `10.0.0.254/24`,
  pinged the simulated host `10.0.0.1`, completed a 64 KiB Linux TCP echo,
  opened 8 concurrent connections, and confirmed a closed port returns RST;
  `legacy/live-bridge/live_tap.sh` preserves the test.
- Archived `ynbridge` supports bridge impairment (`-loss`, `-dup`, `-seed`) and
  signal shutdown; these are not part of the shipped offline build.
- Tests: 307 unit checks, 51 scenarios, Go tests for active tools, PowerShell
  and Go stress pass; coverage 58.4%.

## Phase 55 — OSPF MD5 authentication (2026-11-24)

- Added `core/Md5` (RFC 1321) with known-vector tests.
- OSPF packets support AuthType 2: checksum is zero, the 64-bit auth field
  carries Key ID/Auth Data Len/sequence, and a 16-byte MD5 digest (over the OSPF
  packet plus the 16-byte key) is appended after the OSPF length.
- Router authentication uses a per-router key ID, 16-byte key and monotonic
  crypto sequence; received MD5 packets verify the digest and reject replayed
  or older sequence numbers per neighbor.
- CLI: `ospf-auth <router> md5 <key-id> <16-byte-key>` (help/completion updated).
- `ynpcap` understands OSPF MD5 packets (auth field, digest presence) and no
  longer flags AuthType 2 as unsupported.
- Tests: `ospf_md5` scenario reaches Full; MD5/OSPF unit vectors; 319 unit
  checks, 52 scenarios; an MD5 OSPF PCAP verifies with `ynpcap -ospf-key`
  (bad key reported), 30 frames/5 LSAs/0 issues; coverage 58.1%.

## Phase 56 — OSPF interface policy and TCP PAWS (2026-11-24)

- OSPF interfaces carry a cost; Router-LSA transit/stub metrics use it, so SPF
  paths and `ospf-status` metrics reflect the configured cost.
- `ospf-cost <router> <dev:idx> <1-65535>` changes an interface cost.
- `ospf-passive <router> <dev:idx> on|off` suppresses Hellos, drops OSPF input on
  the interface and advertises the connected subnet as a stub. Both commands
  persist across OSPF re-enable and update existing interfaces.
- TCP PAWS: segments whose timestamp is older than the recent peer timestamp are
  dropped (RST exempt), preventing stale timestamp replay.
- Tests: `ospf_cost` (route metric 7), `ospf_passive` (`passive=on`, no
  adjacency); 324 unit checks, 54 scenarios; PowerShell and Go stress pass.

## Phase 57 — OSPF multi-area and ABR summaries (2026-11-24)

- OSPF interfaces carry an area (`ospf-area`); Hello/DD/LSR/LSU validate and use
  that area, and flooding is restricted to the matching area.
- LSDB is per-area (`area -> (type, LS ID, adv router)`), with per-area
  Router/Network LSAs and per-area aging; Router-LSAs only include links in
  their area.
- SPF runs per area. ABRs derive reachable networks per area, originate Type 3
  summary LSAs into other areas (backbone rule enforced when area 0 exists),
  and install summary routes via the advertising ABR.
- New `ospf_multiarea` scenario: area 1 -> area 0 -> area 2 with three routers;
  PC1 pings PC2 across areas, and R1 reports the remote route.
- Tests: 328 unit checks, 55 scenarios; PowerShell and Go stress pass;
  coverage 59.1%.

## Phase 58 — OSPF module split and area isolation (2026-11-24)

- Split all OSPF implementation out of `device/Router.cpp` into
  `device/RouterOspf.cpp` (same `Router` class; no API change). Router.cpp keeps
  Layer-3 forwarding/NAT/RIP; OSPF HELLO/DD/LSR/LSU/LSAck, LSDB, SPF, ABR and
  summaries now live in one focused translation unit.
- `ospf-status` adds `neighbors=N`; `ospf_area_isolation` verifies that routers
  on the same link but different areas never form adjacency (`neighbors=0`).
- Tests: 328 unit checks, 56 scenarios; PowerShell and Go stress pass;
  coverage 57.9%.

## Phase 59 — TCP final hardening (2026-11-24)

- `tcp-keepalive` accepts optional `idle/interval/count` parameters; defaults
  remain 300/75/3 and apply to existing and future connections.
- DSACK now undoes a spurious recovery (`cwnd` restored, recovery cleared)
  instead of only counting the event.
- RST acceptance is window-validated; unit coverage checks that an out-of-window
  RST is ignored and an in-window RST closes the connection.
- Tests: 331 unit checks, 56 scenarios; PowerShell and Go stress pass;
  coverage 57.8%.

## Phase 60 — OSPF Type 5 external routes (2026-11-24)

- Added Type 4/5 LSA codecs (ASBR summary metric, external mask/forwarding/
  metric) with checksum coverage.
- ASBR-style `ospf-external <router> <ip/prefix> [metric]` creates Type 5 LSAs;
  they are flooded domain-wide (all areas) and stored in a separate external
  LSDB with the advertising next hop/interface.
- DD/LSR/LSU/LSAck exchange carries external LSAs; external routes are installed
  after intra-area routes, with external routes never overriding intra-area or
  direct routes.
- `ospf-status` reports the external LSA count. New `ospf_external` scenario
  (R1 learns 172.16.0.0/16 via R2, metric 20).
- Tests: 331 unit checks, 57 scenarios; PowerShell and Go stress pass;
  coverage 58.1%.

## Phase 61 — OSPF Type 4 ASBR summaries (2026-11-24)

- Added Type 4 summary ASBR LSA generation on ABRs and installation of ASBR
  reachability per area (`ospfAsbrReach`).
- External Type 5 routes now require ASBR reachability from Router-LSA/Type 4
  rather than the immediate flooding source; next hop comes from the SPF path.
- New `ospf_external_area` scenario: ASBR in area 0, area-only router in area 1
  learns `172.16.0.0/16` via the ABR (`10.1.0.1`, metric 20).
- Tests: 331 unit checks, 58 scenarios; PowerShell and Go stress pass;
  coverage 58.5%.

## Phase 62 — OSPF stub areas (2026-11-24)

- Added `ospf-area-type <router> <area-id> stub|normal`; stub status is per area
  and persists across OSPF re-enable.
- Stub behavior: Type 5 external LSAs are not flooded into or accepted from the
  area; DD headers omit them; area-only routers do not install external routes.
- The ABR advertises a default Type 3 summary (`0.0.0.0/0`) into the stub area;
  `ospf_stub` verifies the area-only router installs the default via the ABR with
  no external LSAs.
- Tests: 331 unit checks, 59 scenarios; PowerShell and Go stress pass;
  coverage 58.5%.

## Phase 63 — OSPF Type 4/5 codec coverage (2026-11-24)

- Added unit round-trips for Summary-ASBR (Type 4) and External (Type 5) LSAs,
  including mask, forwarding address, metric and external-type bit. Coverage
  is 58.5%; unit count 340, scenarios 59.

## Phase 64 — OSPF summary/external withdrawal (2026-11-24)

- Own Type 3 and Type 4 summaries now track desired keys per area and flush
  stale LSAs with MaxAge when networks/ASBR reachability disappear.
- `ospf-external <router> clear` withdraws all configured external routes;
  Type 5 LSAs are flushed domain-wide, peers age them out, and
  `ospf-status` reports `extroutes=0`.
- `ospf_external_clear` scenario validates withdrawal end to end.
- Tests: 340 unit checks, 60 scenarios; PowerShell and Go stress pass;
  coverage 58.9%.

## Phase 65 — OSPF SHA-1/SHA-256 authentication (2026-11-24)

- Added self-contained SHA-1 and SHA-256 plus the RFC 5709 HMAC construction
  (normalized key, Apad trailer, inner/outer hashes), with known-vector tests.
- OSPF crypto authentication is now algorithm-aware: MD5 (16-byte digest),
  SHA-1 (20), SHA-256 (32); AuthType remains the RFC cryptographic value 2 and
  the auth data length identifies the digest size.
- CLI: `ospf-auth <router> md5|sha1|sha256 <key-id> <key>`; MD5 requires a
  16-byte key, SHA keys are 1..64 bytes.
- New `ospf_sha256` scenario reaches Full with matching SHA-256 keys; ynpcap
  understands 16/20/32-byte crypto trailers (MD5 verification when `-ospf-key`
  and a 16-byte digest are present).
- Tests: 352 unit checks, 61 scenarios; PowerShell and Go tests pass;
  coverage 58.6%.

## Phase 66 — OSPF NSSA (2026-11-24)

- `ospf-area-type ... nssa` marks an NSSA; Type 5 LSAs are suppressed in/out of
  the area like stub, while Type 7 external LSAs are allowed.
- NSSA ASBRs without a normal-area interface originate Type 7 only; ABRs with a
  normal interface translate Type 7 LSAs (P-bit set) to Type 5 for the rest of
  the domain. NSSA ABRs also inject a default Type 3 summary.
- Type 7 LSA codec added (mask/forwarding/metric) and routes installed inside the
  NSSA via ASBR reachability.
- New `ospf_nssa` and `ospf_nssa_translate` scenarios verify Type 7 inside the
  NSSA and translated Type 5 outside.
- Tests: 357 unit checks, 63 scenarios; PowerShell and Go stress pass;
  coverage 58.8%.

## Phase 67 — NSSA withdrawal and CI industrialization (2026-11-24)

- Type 7 external LSAs now withdraw when `ospf-external ... clear` is used:
  stale Type 7s are flushed in the NSSA and translated Type 5s are withdrawn
  from the domain. `ospf_nssa_clear` verifies `extroutes=0`.
- CI: Go tests added to the Linux/macOS/Windows jobs; Windows now runs the
  PowerShell scenario suite. `make check` now includes `gotest` before coverage,
  soak, and perf.
- Verified `make check`: unit/fuzz/scenarios, Go tests, coverage 58.8%, soak,
  and 8.7M events/s perf floor; build artifacts preserved.
- Tests: 357 unit checks, 64 scenarios.

## Phase 68 — DHCP relay and DNS CNAME (2026-11-24)

- Added `dhcp-relay <router> <dev:idx> <server-ip>|off`: client broadcasts are
  rewritten with `giaddr`/hops and unicast to the server; server replies to the
  relay address are forwarded as UDP 67→68 broadcasts on the client-facing port.
- DHCP server replies to a relay use unicast to `giaddr`; direct clients keep
  broadcast behavior.
- DNS: multiple A records per name, CNAME chains (CNAME + resolved A answers),
  and `dns-cname <device> <alias> <target>`. DNS answer codec supports A and
  CNAME RDATA.
- New `dhcp_relay` and `dns_cname` scenarios. Tests: 361 unit checks, 66
  scenarios; PowerShell and Go tests pass; coverage 57.0%.

---

## Phase 69 — DHCP lease lifecycle (2026-11-24)

- Clients parse the lease option, renew at 50% (unicast DHCPREQUEST with
  `ciaddr`), rebind at 87.5% (broadcast), and drop the address at expiry.
- Server ACKs renewals to `ciaddr`; relayed replies still use `giaddr`.
- New `dhcp_renew` and `dhcp_expire` scenarios; scenario runners and ynstress
  now run with `-q` and normalize CRLF for multi-line `.want` files.
- Tests: 361 unit checks, 68 scenarios; PowerShell and Go tests pass;
  coverage 57.2%.

---

## Phase 70 — DHCP server lease database (2026-11-24)

- Server leases now carry an expiry and are reclaimed lazily on Discover/Request;
  offers hold for 60s and ACKs install the configured lease.
- Added `dhcp-lease-time <device> <seconds>` (1..604800) and
  `dhcp-release <device>` (broadcast DHCPRELEASE, relay-compatible).
- Unknown or expired DHCPREQUESTs receive NAK instead of being silently dropped.
- New `dhcp_release` and `dhcp_reclaim` scenarios (release and expiry reclaim
  of a single-address pool).
- Tests: 361 unit checks, 70 scenarios; PowerShell and Go tests pass;
  coverage 57.3%; `make check` green with build artifacts preserved.

---

## Phase 71 — DNS TTL and client cache (2026-11-24)

- DNS server answers now use a configurable TTL (`dns-ttl`, 0..86400s).
- Clients cache positive A results (including CNAME-resolved names) until the
  minimum answer TTL; cache hits print `dns: cached <name> -> <ip>` and avoid
  network traffic. Expired entries are dropped lazily on lookup.
- Added `wait [duration]` for deterministic clock advancement during idle
  scenario periods; wired into help/autocomplete.
- New `dns_cache` scenario covers cache hit, TTL still valid, and expiry.
- Tests: 361 unit checks, 71 scenarios; PowerShell and Go tests pass;
  coverage 57.5%; `make check` green with build artifacts preserved.

---

## Phase 72 — DNS PTR/MX and typed cache (2026-11-24)

- Added PTR answers derived from A records through an `unordered_map`
  reverse index (O(1) average per lookup); MX records via `dns-mx`.
- `dns-query` accepts an optional qtype (`A|PTR|MX`, or 1/12/15) and the cache
  is keyed by (name, qtype), so A/PTR/MX responses coexist without collisions.
- DNS codec encodes/decodes PTR (name RDATA) and MX (preference + exchange).
- New `dns_ptr` and `dns_mx` scenarios; `dns_mx` also covers typed cache hits.
- Unit tests: PTR/MX round-trip and TTL/preference checks (371 checks total).
- Tests: 371 unit checks, 73 scenarios; PowerShell and Go tests pass;
  coverage 58.3%; `make check` green with build artifacts preserved.

---

## Phase 73 — DNS negative caching (2026-11-24)

- DNS codec now round-trips authority records and SOA RDATA (mname/rname,
  serial/refresh/retry/expire/minimum), with a shared record decoder.
- NXDOMAIN replies include an SOA authority record; the TTL and MINIMUM use
  `dns-negative-ttl` (0 disables negative caching).
- Clients cache NXDOMAIN per (name, qtype) for `min(SOA TTL, MINIMUM)` and
  print `dns: cached <name> -> NXDOMAIN` on hits; positive responses clear any
  stale negative entry.
- New `dns_negative_cache` scenario covers hit and expiry; SOA round-trip unit
  checks added (378 checks total).
- Tests: 378 unit checks, 74 scenarios; PowerShell and Go tests pass;
  coverage 58.4%; `make check` green with build artifacts preserved.

---

## Phase 74 — DNS resolver reliability (2026-11-24)

- Clients keep a resolver list (`dns-resolver`, DHCP installs one), retry each
  server according to `dns-retry <timeout> <attempts>`, then fail over to the
  next server. Exhaustion reports `dns: <name> -> timeout`.
- Responses are accepted only from the current server, with matching ID, port,
  question name and qtype; stale/forged responses cannot satisfy a query.
- NODATA is distinguished from NXDOMAIN, printed explicitly, and cached with
  the same SOA-derived negative TTL in a typed negative-cache entry.
- New `dns_failover`, `dns_timeout` and `dns_nodata` scenarios.
- Engine events support cancellation: cancelled timers are dropped without
  advancing the logical clock; a unit test covers the behavior.
- Documentation repositioned from introductory wording to operator and
  engineering terminology.
- Tests: 381 unit checks, 77 scenarios; PowerShell and Go tests pass;
  coverage 58.2%; `make check` green with build artifacts preserved.

---

## Phase 75 — DNS EDNS0, truncation and TCP fallback (2026-11-24)

- DNS messages carry an OPT pseudo-record (EDNS0) with a 1232-byte client UDP
  advertisement; the codec round-trips OPT class/version/flags.
- UDP server truncates responses above the advertised/512-byte limit, sets TC,
  and retains the question (and OPT) for retry. TCP responses are never truncated.
- Clients automatically fall back to DNS-over-TCP on TC, using the real TCP stack;
  the server listens on TCP port 53 alongside UDP 53 and frames messages with
  the standard 2-byte length prefix.
- TCP exchanges use `appRx` stream buffering, validate the response ID/question,
  close after the response, and have an application watchdog.
- New `dns_tcp` scenario: 60 A records force UDP truncation, then TCP returns the
  complete RRset.
- Tests: 384 unit checks, 78 scenarios; PowerShell and Go tests pass;
  coverage 58.1%; `make check` green with build artifacts preserved.

---

## Phase 76 — DNS zones, SOA/NS and delegation (2026-11-24)

- Authoritative zones are declared with `dns-zone`; SOA and NS records are
  configurable (`dns-soa`, `dns-ns`) and queries accept `NS`/`SOA` types.
- Servers in zoned mode answer only within their zones, return NODATA vs
  NXDOMAIN with the zone SOA, and emit referrals for delegated subzones.
- Referrals carry NS authority records and A glue in the additional section;
  clients follow glue up to eight levels and print the referral hop.
- Flat record mode remains the default when no zones are declared, preserving
  existing scenes.
- DNS codec now round-trips NS records and general additional-section records.
- New `dns_zone` scenario covers apex NS/SOA, delegation and glue-based
  resolution through a child authoritative server.
- Tests: 390 unit checks, 79 scenarios; PowerShell and Go tests pass;
  coverage 58.1%; `make check` green with build artifacts preserved.

---

## Phase 77 — DNS wildcards (2026-11-24)

- Wildcard owners (`*.zone`) resolve A, CNAME and MX records for names without
  an exact node; the longest matching wildcard ancestor wins and exact names
  always take precedence.
- Answers use the queried owner name; wildcard CNAMEs are followed to the target.
- Wildcards are zone-scoped in zoned mode and also work in flat mode. Missing
  types under an existing wildcard return NODATA (not NXDOMAIN).
- New `dns_wildcard` scenario covers wildcard A, exact-name precedence, wildcard
  CNAME and wildcard MX, plus NODATA for an absent type.
- Tests: 390 unit checks, 80 scenarios; PowerShell and Go tests pass;
  coverage 58.3%; `make check` green with build artifacts preserved.

---

## Phase 78 — DNS delegation without glue (2026-11-24)

- Referral glue is now limited to in-bailiwick nameserver addresses; an
  out-of-bailiwick NS target is returned without glue.
- Clients resolve a glue-less NS hostname through an internal A query (no user
  output/cache pollution), then restart the original query at the resolved
  address. Loop depth stays bounded and failure reports the original name.
- Added `dns_noglue` scenario with parent/child zones and an out-of-bailiwick NS.
- Tests: 390 unit checks, 81 scenarios; PowerShell and Go tests pass;
  coverage 58.4%; `make check` green with build artifacts preserved.

---

## Phase 79 — DNS cache bounds and TTL clamps (2026-11-24)

- Replaced separate positive/negative maps with one cache using an
  `unordered_map` + intrusive LRU list: O(1) lookup, touch and eviction.
- Positive and negative (NXDOMAIN/NODATA) entries share a configurable capacity
  (`dns-cache-size`, 1..65536); expired entries are removed lazily and capacity
  changes evict from the LRU tail immediately.
- Added TTL clamps (`dns-ttl-bounds <min> <max>`) applied to positive and
  SOA-derived negative TTLs; TTL 0 still disables caching.
- New `dns_cache_lru` and `dns_ttl_bounds` scenarios; tests: 390 unit checks,
  83 scenarios; PowerShell and Go tests pass; coverage 58.5%; `make check`
  green with build artifacts preserved.

---

## Phase 80 — DNS AXFR zone transfer (2026-11-24)

- Added AXFR (type 252) authoritative export over TCP: SOA, apex NS, A, CNAME,
  MX and delegated NS records, bracketed by opening/closing SOA.
- UDP AXFR requests are REFUSED; TCP requests use the existing DNS listener and
  length-prefixed stream framing.
- Clients use `dns-axfr <device> <server-ip> <zone>` and print each transferred
  record plus begin/complete markers; transfers stop at the second SOA.
- New `dns_axfr` scenario covers a complete zone export.
- Tests: 390 unit checks, 84 scenarios; PowerShell and Go tests pass;
  coverage 58.7%; `make check` green with build artifacts preserved.

---

## Phase 81 — AXFR source ACL (2026-11-24)

- AXFR is denied by default; `dns-axfr-allow <device> <ip>...` permits specific
  client addresses, `any` allows all and `none` clears the allow list.
- Unauthorized AXFR requests receive REFUSED over TCP; the client reports failure.
- New `dns_axfr_acl` scenario verifies denied and allowed transfers; the existing
  transfer scenario opts in with `any`.
- Tests: 390 unit checks, 85 scenarios; PowerShell and Go tests pass;
  coverage 58.8%; `make check` green with build artifacts preserved.

---

## Phase 82 — TSIG-authenticated AXFR (2026-11-24)

- Added reusable HMAC-MD5/SHA-1/SHA-256 and TSIG RR encode/decode, signing and
  constant-time verification, including request-MAC chaining for responses.
- AXFR requests are signed when a client key is configured; servers verify key,
  algorithm, original ID and time fudge, optionally require TSIG, and sign each
  response/transfer chunk.
- Added `dns-tsig <device> <key> <secret> [md5|sha1|sha256]` and
  `dns-tsig-require <device> on|off`; bad/unsigned transfers fail.
- New `dns_tsig` scenario covers unsigned, bad-secret and valid transfers.
- Tests: 398 unit checks, 86 scenarios; PowerShell and Go tests pass;
  coverage 57.9%; `make check` green with build artifacts preserved.

---

## Phase 83 — DNS dynamic UPDATE (2026-11-24)

- Added RFC 2136 opcode UPDATE over UDP and TCP, including zone section,
  prerequisite section and update section encoding (`noRdata` RRset deletes).
- Authoritative zones support A/CNAME/MX additions, RRset/type deletes and
  all-record deletes with in-zone validation; prerequisites cover exists/not
  exists and RRset presence.
- Updates are denied by default; `dns-update-allow` provides per-zone source
  ACLs. TSIG signing/verification is reused, with required-TSIG enforcement.
- Added `dns-update-add` and `dns-update-del` client commands with response
  diagnostics (`ok`, `refused`, `notauth`, `formerr`, `prereq`, etc.).
- New `dns_update` and `dns_update_auth` scenarios; tests: 403 unit checks,
  88 scenarios; PowerShell and Go tests pass; coverage 57.8%; `make check`
  green with build artifacts preserved.

---

## Phase 84 — Per-RRset DNS TTLs (2026-11-24)

- Authoritative records now carry per-(name,type) TTLs for A/CNAME/MX/NS;
  static `dns-record`/`dns-cname`/`dns-mx` accept an optional TTL.
- UPDATE additions install the supplied TTL and deletes remove the RRset TTL;
  queries, CNAME chains, wildcard answers, glue and AXFR all use stored TTLs.
- New `dns_update_ttl` scenario proves an update TTL overrides the zone default:
  a 100s dynamic record expires while the zone TTL is 300s.
- Tests: 403 unit checks, 89 scenarios; PowerShell and Go tests pass;
  coverage 58.0%; `make check` green with build artifacts preserved.

---

## Phase 85 — Value-dependent UPDATE prerequisites (2026-11-24)

- Prerequisite processing now supports class IN value-dependent checks for A,
  CNAME and MX: the RRset must exist and contain the exact RDATA; TTL must be 0.
- Missing names return NXDOMAIN; missing RRsets or values return NXRRSET.
- Added `dns-update-check <device> <server-ip> <zone> <name> <ip>` to send an
  A prerequisite-only UPDATE and inspect the result.
- New `dns_update_prereq` scenario covers satisfied, value-mismatch and missing
  name prerequisites.
- Tests: 403 unit checks, 90 scenarios; PowerShell and Go tests pass;
  coverage 58.1%; `make check` green with build artifacts preserved.

---

## Phase 86 — DNS AAAA and IPv6 address values (2026-11-25)

- Added a self-contained IPv6 value type with compressed/full parsing, embedded
  IPv4 support, canonical formatting and malformed-input rejection. This is a
  DNS data-plane type; IPv6 packet routing remains a separate stack effort.
- DNS codec supports AAAA (type 28, 16-byte RDATA); clients query `AAAA`, print
  `AAAA <address>` and cache A/AAAA independently.
- Added `dns-aaaa <device> <name> <ipv6> [ttl]`; AAAA participates in wildcard
  matching, per-RRset TTLs, zone scope and AXFR export.
- New `dns_aaaa` scenario covers exact and wildcard AAAA plus cache hits; AXFR
  scenario now exports AAAA.
- Tests: 423 unit checks, 91 scenarios; PowerShell and Go tests pass;
  coverage 58.5%; `make check` green with build artifacts preserved.

---

## Phase 87 — Primary/secondary zones and NOTIFY (2026-11-25)

- UPDATE now bumps the zone SOA serial and sends NOTIFY to configured targets.
- Added `dns-secondary <device> <zone> <primary-ip>`: creates a secondary zone,
  performs an initial AXFR, and installs the transferred SOA/NS/A/AAAA/CNAME/MX
  records with their RRset TTLs.
- Added `dns-notify-target` and manual `dns-notify`; NOTIFY responses are
  opcode-correct and unauthorized zones are REFUSED.
- Secondary refresh reuses AXFR internally without printing individual records;
  it prints `secondary <zone> updated serial <n>` on each successful refresh.
- New `dns_secondary` scenario: initial sync, UPDATE serial 1→2, NOTIFY, refresh
  and authoritative queries from the secondary.
- Tests: 423 unit checks, 92 scenarios; PowerShell and Go tests pass;
  coverage 58.6%; soak and perf green; build artifacts preserved. (The monolithic
  `make check` hit the previous 850s wrapper limit during the slower coverage
  rebuild; coverage/soak/perf were run separately to completion.)

---

## Phase 88 — Secondary SOA refresh/expire timers (2026-11-25)

- Secondary zones now schedule refresh using the transferred SOA refresh value;
  each periodic refresh is a full AXFR and resets the expiration deadline from
  the SOA expire value.
- Failed refreshes retry at the SOA retry interval. Once the expiration deadline
  passes without a successful refresh, the secondary marks the zone expired and
  answers SERVFAIL until a successful NOTIFY/refresh.
- NOTIFY-triggered transfers and timer-triggered transfers share the same
  generation-guarded timer state; active transfers defer timer starts.
- New `dns_secondary_timer` and `dns_secondary_expire` scenarios cover periodic
  refresh and expiry/SERVFAIL behavior.
- Tests: 423 unit checks, 94 scenarios; PowerShell and Go tests pass;
  coverage 58.8%; soak and perf green; build artifacts preserved.

---

## Phase 89 — IXFR journal and incremental transfer (2026-11-25)

- Authoritative updates now snapshot zone RRsets before/after changes and
  journal bounded (64-entry) deleted/added records keyed by SOA serial.
- Added IXFR server responses over TCP: up-to-date single SOA, serial-chain
  incremental deletes/adds, and AXFR fallback when journal coverage is missing.
- Added the `dns-ixfr <device> <server> <zone> <serial>` diagnostic client over
  TCP with TSIG/ACL reuse and SOA/A/AAAA/CNAME/MX/NS output.
- Secondary refresh remains AXFR for now; integrating IXFR into the secondary
  refresh path is the next step.
- New `dns_ixfr` scenario covers a serial 1→2 incremental transfer and an
  up-to-date serial 2 query.
- Tests: 423 unit checks, 95 scenarios; PowerShell and Go tests pass;
  coverage 59.0%; soak and perf green; build artifacts preserved.

---

## Phase 90 — Secondary IXFR refresh (2026-11-25)

- Secondary refresh now sends IXFR using the current local serial after its
  initial AXFR, applies serial-chain deletes/adds, and reports up-to-date zones.
- AXFR fallback remains automatic when the primary journal cannot cover the
  requested serial; timers and NOTIFY use the same generation-guarded refresh
  path.
- Updated `dns_secondary` and `dns_secondary_timer` expectations for incremental
  refresh/up-to-date diagnostics.
- Tests: 423 unit checks, 95 scenarios; PowerShell and Go tests pass;
  coverage 58.8%; soak and perf green; build artifacts preserved.

---

## Phase 91 — TCP CUBIC congestion control (2026-11-26)

- Added a selectable congestion-control mode on `TcpConnection`: Reno remains
  the default; CUBIC-style loss epochs track W_max/K, use beta=0.7 reduction,
  cubic growth with a Reno-friendly fallback, and retain existing recovery/SACK
  behavior.
- Added `tcp-congestion <device> reno|cubic`; the setting is applied to new
  accepted, active, DNS-over-TCP and transfer connections.
- Added `tcp_cubic` scenario and a loss-path unit test covering CUBIC state
  initialization and retransmission success.
- Tests: 427 unit checks, 96 scenarios; PowerShell and Go tests pass;
  coverage 58.8%; soak and perf green; build artifacts preserved.

---

## Phase 92 — TCP Tail Loss Probe (2026-11-26)

- Added Tail Loss Probe scheduling when unacked data exists in Established:
  PTO uses SRTT + 4·RTTVAR (fallback RTO), clamped before RTO, and is
  generation-guarded/cancelled on ACK/progress, RTO and abort.
- A TLP probe retransmits the highest unacked segment, increments probe/
  retransmit counters, and lets the normal ACK/RTO path complete recovery.
- Added `tcp-tlp <device> on|off`, applied to all new TCP connection paths, with
  a `tcp_tlp` scenario and unit test.
- Tests: 430 unit checks, 97 scenarios; PowerShell and Go tests pass;
  coverage 58.9%; soak and perf green; build artifacts preserved.

---

## Phase 93 — TCP PRR-style recovery pacing (2026-11-26)

- Added recovery pacing with delivered/out accounting and a per-recovery send
  credit; new-data sends are capped by PRR credit while recovery retransmits
  continue independently.
- ACK progress adds proportional credit; recovery exit/RTO/abort reset live
  state, while `prrAcked` retains a monotonic diagnostic counter.
- Added `tcp-prr <device> on|off`, a `tcp_prr` scenario and a loss-path unit test.
- Tests: 433 unit checks, 98 scenarios; PowerShell and Go tests pass;
  coverage 58.9%; soak and perf green; build artifacts preserved.

---

## Phase 94 — Efficiency and code audit (2026-11-26)

- TCP ACK processing now trims/erases unacked segments in place via map node
  extraction instead of rebuilding and copying the whole map on every ACK.
- TCP connections now use stable list storage plus a tuple hash index
  (`localPort`, `remoteIp`, `remotePort`), replacing per-packet O(connections)
  scans; the last-hit fast path remains.
- Removed the per-packet full closed-connection sweep; cleanup now runs on
  accept/cookie/connect/status paths where capacity or reporting matters.
- Switch MAC learning now uses an `unordered_map` with a MAC/VLAN hash; the
  diagnostic `mac-table` output sorts keys to retain deterministic display.
- Router longest-prefix lookup now rebuilds a compact binary prefix trie on
  route-table changes; steady-state forwarding is O(32) instead of O(routes).
- ARP pending sends now use a next-hop counter index instead of scanning the
  pending vector for every UDP/TCP/ICMP send.
- TCP setup is centralized in `NewTcpConnection`, removing repeated scheduler,
  option, callback and keepalive initialization from six creation paths.
- Audit candidates left for later (not implemented): event arena allocation and
  splitting `EndDevice.cpp` by DNS/DHCP domains.
- Tests: 433 unit checks, 98 scenarios; PowerShell and Go tests pass;
  coverage 59.5%; soak and perf green; build artifacts preserved.

---

## Phase 95 — OSPF default origination and redistribution (2026-11-26)

- Added `ospf-default-originate` and `ospf-redistribute` for connected/static
  routes, with metric and Type 1/Type 2 selection.
- External LSA origination now merges manual, default and redistributed routes
  with duplicate suppression; Type 5/Type 7 paths and withdrawals reuse the
  existing external LSDB machinery.
- Added route-change refresh: static route changes while OSPF is enabled
  re-originate externals; defaults/redistribution apply immediately.
- New `ospf_default` (default route ping) and `ospf_redistribute` (learned static
  external route) scenarios.
- Tests: 433 unit checks, 100 scenarios; PowerShell and Go tests pass;
  coverage 59.6%; soak and perf green; build artifacts preserved.

---

## Phase 96 — OSPF area range summaries (2026-11-26)

- Added `ospf-summary <router> <area> <prefix> [not-advertise] | clear`.
- Area ranges aggregate matching component networks into one Type 3 LSA with
  the maximum component metric and suppress the covered component summaries;
  `not-advertise` suppresses both the range and its components.
- Range changes regenerate summaries immediately and withdraw stale LSAs via
  the existing desired/flush path.
- New `ospf_summary` scenario verifies a /23 aggregate and component suppression.
- Tests: 433 unit checks, 101 scenarios; PowerShell and Go tests pass;
  coverage 59.7%; soak and perf green; build artifacts preserved.

---

## Phase 97 — TCP RACK-style loss detection (2026-11-26)

- Track per-segment send timestamps and derive a RACK RTT/reorder window.
- On duplicate ACKs and SACK blocks, retransmit the oldest uncovered hole when
  its send time exceeds the reorder window; retransmissions update timestamps
  and avoid duplicate hole selection.
- Added `tcp-rack <device> on|off`, applied to all new TCP connection paths, with
  a `tcp_rack` scenario and loss-path unit test.
- Tests: 436 unit checks, 102 scenarios; PowerShell and Go tests pass;
  coverage 59.8%; soak and perf green; build artifacts preserved.

---

## Phase 98 — TCP pacing (2026-11-26)

- Added optional pacing based on `cwnd × MSS / SRTT`; paced sends schedule a
  generation-guarded follow-up event instead of emitting the whole cwnd burst.
- Pacing is disabled by default to preserve existing burst behavior; enable with
  `tcp-pacing <device> on`.
- Applies to all new active/passive and DNS-over-TCP connection paths.
- Added `tcp_pacing` scenario and a paced bulk-transfer unit test.
- Tests: 438 unit checks, 103 scenarios; PowerShell and Go tests pass;
  coverage 59.9%; soak and perf green; build artifacts preserved.

---

## Phase 99 — TCP ephemeral port lifecycle (2026-11-26)

- Active TCP connections now allocate local ports from a bounded cursor range
  (`tcp-port-range`, default 40000..65535), skipping ports already used by any
  connection; exhaustion reports `tcp: no local port`.
- Existing default first port remains 40000 for compatibility with diagnostics.
- Added `tcp-port-range` and a dual-connection `tcp_ports` scenario verifying
  collision-free 40000/40001 allocation.
- Tests: 438 unit checks, 104 scenarios; PowerShell and Go tests pass;
  coverage 59.9%; soak and perf green; build artifacts preserved.

---

## Phase 100 — TCP ECN (2026-11-26)

- Added IPv4 ECN bits (Not-ECT/ECT/CE) to the packet codec and equality.
- TCP negotiates ECN using SYN ECE/CWR and SYN-ACK ECE; data uses ECT(0).
- Receivers echo CE using ECE ACKs and clear after CWR; senders reduce
  congestion state once per CE episode and set CWR on the next data segment.
- Added router `ecn-mark <router> <dev:idx> on|off` for deterministic CE marking.
- `tcp-status` now reports `ecn=` and `ce=` per connection.
- New `tcp_ecn` scenario and ECN negotiation unit test.
- Tests: 441 unit checks, 105 scenarios; PowerShell and Go tests pass;
  coverage 59.8%; soak and perf green; build artifacts preserved.

---

## Phase 101 — TCP MSS and link MTU (2026-11-26)

- Link objects now carry an MTU (`set-link ... mtu 576..1500`).
- TCP connections derive an MSS limit from the ingress/egress link MTU and
  clamp the negotiated peer MSS; a 576-byte link yields MSS 536.
- Active, passive and SYN-cookie paths apply the limit; IP fragmentation remains
  outside this increment.
- `tcp-status` now reports `mss=`.
- Added `tcp_mtu` scenario and MTU/MSS verification.
- Tests: 441 unit checks, 106 scenarios; PowerShell and Go tests pass;
  coverage 59.9%; soak and perf green; build artifacts preserved.

---

## Phase 102 — IPv4 fragmentation and reassembly (2026-11-26)

- `IpPacket` now carries identification, the MF flag and fragment offset; the
  codec preserves these fields across encode/decode and equality checks.
- Egress links split IPv4 datagrams larger than the configured link MTU into
  MTU-sized fragments with 8-byte-aligned payloads, a per-link IP ID, and the
  original TTL/ECN and Ethernet/VLAN framing.
- Ingress ports reassemble fragments by source/destination, IP ID and protocol
  using bounded per-port buffers that are pruned after 300 seconds; complete
  datagrams re-enter the normal device receive path.
- Added direct-link and router-transit fragmentation scenarios with a 553-byte
  UDP payload over a 576-byte link; added fragment codec unit checks.
- ICMP Packet Too Big / DF-based PMTU discovery was not modeled in this
  increment; Phase 103 adds DF and ICMP Fragmentation Needed reporting.
- Tests: 449 unit checks, 108 scenarios; PowerShell and Go tests pass;
  coverage 58.9% (floor 54%); soak and perf green; build artifacts preserved.

---

## Phase 103 — DF and ICMP Fragmentation Needed (2026-11-26)

- `IpPacket` now carries the Don't Fragment flag through encode/decode and
  equality checks; link fragmentation is skipped for DF datagrams.
- Routers check the egress link MTU before forwarding: oversized DF datagrams
  are dropped and answered with ICMP Destination Unreachable / Fragmentation
  Needed (code 4) carrying the next-hop MTU and quoting the original packet.
- `IcmpMessage` models the next-hop MTU field for code 4 while preserving the
  existing echo id/sequence encoding.
- `udp-send <dev> <ip> <dport> df <text...>` sets DF, and endpoints print
  `icmp frag needed from <router> mtu=<bytes>` when the report arrives.
- Added `fragment_df` scenario and DF/ICMP codec unit checks. TCP path-MTU
  adaptation (reacting to ICMP reports by reducing MSS/segment size) remains
  future work.
- Tests: 453 unit checks, 109 scenarios; PowerShell and Go tests pass;
  coverage 59.0% (floor 54%); soak and perf green; build artifacts preserved.

---

## Phase 104 — TCP path MTU discovery (2026-11-26)

- TCP data segments set DF. Segment sizing subtracts IP/TCP headers and the
  timestamp option so a full-size segment fits the current path MTU.
- `TcpConnection` tracks `pathMtu`; local egress-MTU changes refresh the path
  MSS before sending, and ICMP Fragmentation Needed reports lower it.
- On a path-MTU decrease, unacked bytes are rewound to `sndUna`, the send
  buffer is re-pumped with the smaller segment size, and stale RTO/TLP/pacing
  state is cleared.
- Endpoints identify the affected connection from the quoted IP/TCP ports in
  the ICMP report and print `icmp frag needed from <router> mtu=<bytes>`.
- Added `tcp-send <device> <text...>` for established connections and
  `pmtu=` in `tcp-status`.
- Added the `tcp_pmtu` scenario (1500-byte send after a 576-byte egress link
  change) and a path-MTU unit test.
- Tests: 461 unit checks, 110 scenarios; PowerShell and Go tests pass;
  coverage 59.1% (floor 54%); soak and perf green; build artifacts preserved.

---

## Phase 105 — Drop-reason observability (2026-11-26)

- Port drop counters now carry fixed-slot reasons: link-down, loss, mtu, acl,
  ttl, no-route, no-egress, arp-pending, fragment, stp, vlan, parse, and
  resource.
- Links, routers, switches, and the fragment reassembler count reasons at the
  existing drop sites without changing forwarding decisions.
- Added `drop-stats <device>`, which prints per-port totals plus non-zero
  reason counts; the total still matches the `stats` `drop=` value.
- Added a combined ACL/MTU scenario (`drop_stats`) and drop-reason unit checks.
- Tests: 466 unit checks, 111 scenarios; PowerShell and Go tests pass;
  coverage 59.1% (floor 54%); soak and perf green; build artifacts preserved.

---

## Phase 106 — TCP scope and status clarification (2026-11-26)

- Documented TCP against the product's actual goal: a deterministic offline
  simulator with byte-accurate behavior, not a live-wire or production stack.
- README now states that live-stack interoperability, TAP bridging, and
  replacing an OS TCP stack are out of scope; the live bridge stays archived.
- Reworked the roadmap item into offline PCAP conformance against reference
  captures (no live networking) and added a simulator-scope TCP status section.
- Clarified the same scope in the operator guide and man page.
- No code or test changes; 466 unit checks and 111 scenarios remain green.

---

## Phase 107 — Offline TCP PCAP conformance gate (2026-11-26)

- `ynpcap` now parses IPv4 DF and ECN codepoints and tracks TCP data segments,
  repeated sequence numbers, SACK blocks, ECN/CE, and DF usage.
- Added MSS-fit validation: a data payload larger than the peer's advertised
  MSS is reported as a conformance issue.
- Added the `tcp_pcap` scenario (lossy handshake/data capture) and the
  `make pcapcheck` gate; `make check` now includes it.
- Added PowerShell `pcapcheck` support to `Makefile.win`.
- Tests: 466 unit checks, 112 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 59.1% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 108 — TCP basic PMTU growth re-probing (2026-11-26)

- TCP connections now track the negotiated `peerMss` separately from the
  path-limited MSS, allowing segment size to grow back after path recovery.
- Added a `pmtuCeiling` from the local egress MTU, a 60-second hold, and a
  growth probe that runs only when new data is queued; the probe raises
  `pathMtu` toward the ceiling and restores `mss` up to `peerMss`.
- A failed growth probe still falls back through ICMP Fragmentation Needed and
  re-segments unacked data at the lower MSS.
- Added the `tcp_pmtu_grow` scenario (shrink to 576, restore to 1500, wait,
  send new data) and path-MTU growth unit checks.
- Tests: 470 unit checks, 113 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 59.1% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 109 — IPv6 host addressing, NDP, and ping6 (2026-11-26)

- Added `Ipv6Packet` (40-byte header codec) and ICMPv6 messages with
  pseudo-header checksums, echo request/reply, and Neighbor Solicitation/
  Advertisement with source/target link-layer options.
- Ports can carry an optional IPv6 address (`set-ip6`), and `ping6` resolves
  the target through Neighbor Discovery and prints ICMPv6 echo replies.
- Ethernet now recognizes the IPv6 EtherType; hosts accept solicited-node
  multicast frames for NDP while keeping existing ARP/IPv4 behavior unchanged.
- Added `ipv6_ping` scenario and IPv6 packet/ICMPv6/NDP codec unit checks.
- Scope is intentionally host-only on one shared or switched segment; IPv6
  routing, extension headers, and IPv6 fragmentation remain future work.
- Tests: 484 unit checks, 114 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 58.4% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 110 — IPv6 scene persistence and diagnostics (2026-11-26)

- `.yn` save files now include each port's IPv6 address; load replays
  `set-ip6` after creating the port.
- `state` JSON includes `ip6` (or null) per port, and `ports <device>` prints
  an `ip6=` field.
- Added the `ipv6_persist` scenario (save, reset with `new`, load, `ping6`) and
  extended the JSON round-trip unit checks to assert `set-ip6` is emitted.
- Cleanup scripts now remove the IPv6 test scene and capture artifacts.
- Tests: 486 unit checks, 115 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 58.4% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 111 — IPv6 routing and forwarding (2026-11-26)

- Added `Ipv6Subnet` with 128-bit prefix normalization, containment, ordering,
  and `addr/prefix` parsing.
- Ports now carry an IPv6 prefix (`set-ip6 ...[/prefix]`, default 64); routers
  install connected IPv6 routes automatically when addresses are configured.
- Added IPv6 static routes and gateways (`add-route6`, `set-gateway6`) plus the
  `routes6` diagnostic. IPv6 routes and gateways round-trip through
  `save`/`load`.
- Routers forward IPv6 with longest-prefix lookup, hop-limit decrement, and NDP
  next-hop resolution; pending packets are queued until Neighbor Advertisements
  arrive. Routers also answer NS for their own addresses and ICMPv6 echo.
- Added the `ipv6_route` scenario (PC1 -> R1 -> PC2 with `ping6` and `routes6`)
  and IPv6 subnet unit checks.
- OSPFv3 and IPv6 extension headers/fragmentation remain future work.
- Tests: 492 unit checks, 116 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 58.3% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 112 — IPv6 diagnostics and error reporting (2026-11-26)

- Added `nd6-table <device>` for host and router IPv6 neighbor caches.
- Routers now return ICMPv6 Destination Unreachable when no IPv6 route/egress
  exists and Time Exceeded when the hop limit reaches zero, quoting the original
  IPv6 packet.
- Endpoints print `icmp6 unreachable from ...` and `icmp6 time exceeded from
  ...`; the IPv6 echo path is unchanged.
- Added `ipv6_unreachable` and extended `ipv6_route` with an `nd6-table` check.
- Tests: 492 unit checks, 117 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 58.3% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 113 — IPv6 ping timeouts and pending cleanup (2026-11-26)

- Added per-`ping6` outstanding state and a timeout event; unanswered probes
  print `ping6 timeout from <target> seq=<n>`.
- Timeouts/ICMPv6 errors remove matching pending NDP echo entries and
  outstanding probe state.
- ICMPv6 Destination Unreachable / Time Exceeded now parse the quoted echo
  request to cancel the matching probe instead of leaving it to time out.
- Added the `ipv6_timeout` scenario and kept existing IPv6 route/error scenarios.
- Tests: 492 unit checks, 118 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 58.4% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 114 — IPv6 traceroute (2026-11-26)

- Added `traceroute6 <device> <ipv6> [max-hops]` using hop-limited ICMPv6 Echo
  Requests and per-hop Time Exceeded reports.
- Tracks hop sequence numbers, prints `hop N: <router>`, target with `(target)`,
  and `*` on timeout; schedules the next hop and stops at target/max hops.
- Reused NDP resolution plus pending echo state; timeout and error paths clear
  the matching hop state.
- Added the `ipv6_traceroute` scenario (PC1 -> R1 -> PC2).
- Tests: 492 unit checks, 119 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 58.4% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 115 — IPv6 ACLs (2026-11-26)

- Added ordered IPv6 ACLs with `acl6 <router> in|out allow|deny <src6/p>
  <dst6/p> <proto|any>`.
- Inbound rules are checked before local/forward processing; outbound rules are
  checked before forwarding. Matching drops increment the `acl` drop reason.
- Protocol selectors accept `any`, `icmp`/`icmpv6` (next header 58), `tcp`, and
  `udp`.
- Added the `ipv6_acl` scenario (deny PC1->PC2 ICMPv6, verify timeout and
  `drop-stats`).
- Tests: 492 unit checks, 120 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 58.5% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 116 — ACL persistence (2026-11-26)

- `.yn` save files now include ordered IPv4 and IPv6 ACL rules (direction,
  action, source/destination prefixes, protocol).
- `load` replays `acl`/`acl6` commands after ports/routes/gateways, preserving
  rule order for first-match semantics.
- Extended `ipv6_acl` to save, reset, and reload its ACL before probing, and
  added `acl_persist` for IPv4 ACL round-trip.
- Cleanup scripts remove the new saved-scene artifacts.
- Tests: 492 unit checks, 121 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 58.5% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 117 — IPv6 drop accounting and pending aging (2026-11-26)

- IPv6 router drops now record fixed reasons: parse, acl, no-route, no-egress,
  ttl, and resource (pending-queue exhaustion).
- `AgePending6` prunes queued IPv6 packets older than `kPendingTimeout` and
  increments `droppedPending6`.
- Extended `ipv6_unreachable` to assert `no-route=1` through `drop-stats`.
- Tests: 492 unit checks, 121 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 58.5% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 118 — NAT persistence (2026-11-26)

- `.yn` save files now include NAT enablement with inside/outside port refs and
  static port-forward entries (`proto`, public port, inside IP/port).
- `load` replays `nat` and `nat-port` after topology/routing/gateway/ACL setup.
- Added `nat_persist` (save, `new`, load, TCP DNAT) and cleanup for the saved
  scene.
- Tests: 492 unit checks, 122 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 58.6% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 119 — IPv6 state JSON diagnostics (2026-11-26)

- `state` now emits each host/router's `nd6` neighbor cache, IPv6 default
  gateway (when configured), and each router's `routes6` table.
- Added unit checks for the new state fields and preserved existing JSON shape
  for IPv4 fields.
- Tests: 497 unit checks, 122 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 58.6% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 120 — OSPF router ID configuration (2026-11-27)

- Added `ospf-router-id <router> <id>`; the configured ID overrides the
  highest-interface-IP default for LSAs, neighbor matching, and status.
- Added `ospf_router_id` scenario and retained the existing OSPF suite.
- Tests: 497 unit checks, 123 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 58.6% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 121 — Switch port mirroring (SPAN) (2026-11-27)

- Added `span <switch> <src-dev:idx> <dst-dev:idx> | off`.
- Frames received on the source port are copied to the monitor port through
  normal egress VLAN/STP handling; the original forwarding path is unchanged.
- Added the `span` scenario (source port 0 -> monitor port 2 with a ping) and
  verified monitor-port counters.
- Tests: 497 unit checks, 124 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 58.6% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 122 — SPAN persistence (2026-11-27)

- `.yn` save files now include switch SPAN source/destination port refs; load
  replays `span` after ports/links are created.
- Extended the `span` scenario to save, reset with `new`, reload, and verify the
  monitor counter; cleanup removes the saved scene.
- Tests: 497 unit checks, 124 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 58.6% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 123 — BGP wire codec groundwork (2026-11-27)

- Added `BgpMessage` with the 19-byte BGP header and OPEN, UPDATE, KEEPALIVE,
  and NOTIFICATION encode/decode.
- UPDATE supports IPv4 NLRI and withdrawn prefixes plus ORIGIN, AS_PATH,
  NEXT_HOP, LOCAL_PREF, and MED path attributes; oversized attributes use the
  extended-length flag.
- Added unit checks for all message types, path attributes, prefix parsing, and
  invalid markers. BGP sessions, TCP port 179, route propagation, and best-path
  selection remain future work.
- Tests: 508 unit checks, 124 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 57.9% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 124 — BGP configuration and local RIB (2026-11-27)

- Added BGP control-plane configuration: enable/disable, local AS, router ID,
  neighbors, and local networks.
- Added `bgp-path` offline path injection for deterministic RIB testing and a
  local best-path selector (local-pref, AS-path length, origin, MED, eBGP,
  router ID/peer tie-break).
- Added `bgp-status` with neighbors, path count, and selected RIB.
- Added the `bgp_config` scenario and BGP selection unit checks. BGP-over-TCP
  sessions and UPDATE propagation remain future work.
- Tests: 512 unit checks, 125 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 58.1% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 125 — BGP-over-TCP sessions (2026-11-27)

- Routers now run a minimal TCP/BGP endpoint: listeners on port 179 plus active
  sessions selected deterministically by lower local interface IP.
- OPEN/validation, KEEPALIVE handshake, Established state, and UPDATE exchange
  feed received prefixes into the local BGP RIB/best-path selector.
- `bgp-status` reports OpenSent/OpenConfirm/Established sessions; the
  `bgp_session` scenario verifies a two-router eBGP session and reciprocal RIBs.
- Periodic keepalive/hold timers, withdrawal processing, BGP route installation,
  and policy remain future work. NAT forwarding on non-179 router TCP ports was
  kept unchanged.
- Tests: 512 unit checks, 126 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 57.8% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 126 — BGP route installation and withdrawal (2026-11-27)

- Selected BGP paths are now installed as `bgp` routes in the forwarding table;
  best-path changes replace prior BGP routes and `BgpSelect` is re-run on
  connected-route rebuilds.
- UPDATE withdrawals and peer reset/teardown remove matching paths; duplicate
  advertisements from the same peer replace the old path rather than stacking.
- Existing RIP/OSPF cleanup paths preserve BGP routes.
- Extended `bgp_session` with hosts and a cross-AS ping; the test now verifies
  end-to-end forwarding over BGP-learned routes.
- Tests: 512 unit checks, 126 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 57.7% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 127 — BGP keepalive and hold timers (2026-11-27)

- Established BGP sessions schedule a 30-second KEEPALIVE timer and track the
  last received message; 90 seconds of silence tears the session down and
  withdraws its routes.
- Timer events are generation- and router-guarded so configuration restarts or
  session teardown cannot touch stale session pointers.
- Added the `bgp_hold` scenario (session established, link down, hold expiry,
  RIB/route withdrawal).
- Tests: 512 unit checks, 127 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 57.8% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 128 — Code-health refactor (2026-11-27)

- Moved BGP session/TCP transport out of `Router.cpp` into
  `device/RouterBgp.cpp`; Router.cpp dropped from about 1.47k to 1.15k lines.
- Removed the inactive OSPF virtual-link scaffolding left from an abandoned
  attempt (unused fields, helpers, branches, and virtual-link packet paths).
- Consolidated duplicated solicited-node IPv6 address/MAC helpers into
  `Icmpv6Message` (`NdpSolicitedNode`/`NdpSolicitedMac`).
- No protocol behavior changes; all existing scenarios and unit checks remain
  green. Full-source line count is unchanged in aggregate, but large
  translation units and dead paths are reduced.
- Tests: 512 unit checks, 127 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 57.2% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 129 — Device subfolder decomposition (2026-11-27)

- Moved DNS implementation out of `EndDevice.cpp` into
  `device/end/EndDeviceDns.cpp`; EndDevice.cpp fell from roughly 5.35k to 2.01k
  lines. DNS helpers and retry/secondary events now live beside the DNS code.
- Added `device/end/*.cpp` discovery to Makefile/Makefile.win and coverage
  object/gcov collection; CMake already globbed recursively.
- No protocol behavior changes; all existing scenarios and unit checks remain
  green.
- Tests: 512 unit checks, 127 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 56.3% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 130 — Router implementation subfolder (2026-11-27)

- Moved `RouterOspf.cpp`, `RouterDhcp.cpp`, and `RouterBgp.cpp` under
  `device/router/`; includes, Makefiles, and coverage discovery were updated.
- This groups Router-domain implementations while keeping the shared
  `Router.hpp/.cpp` interface stable. No behavior changes.
- Current largest source units: `EndDeviceDns.cpp` (3.36k), `TopoCommand.cpp`
  (2.32k), `RouterOspf.cpp` (2.04k), `EndDevice.cpp` (2.01k),
  `TcpConnection.cpp` (1.51k).
- Tests: 512 unit checks, 127 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 56.3% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 131 — BGP reconnect and passive relisten (2026-11-27)

- Active BGP sessions now schedule a bounded 30-second reconnect after hold
  expiry/reset; passive listeners relisten on the same local address.
- Reconnect events carry router/session generations so stale events cannot
  touch rebuilt sessions; learned paths are withdrawn immediately on failure.
- Added `bgp_reconnect`: establish, link down, hold expiry, link up, automatic
  session recovery, and successful forwarding over restored BGP routes.
- Tests: 512 unit checks, 128 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 56.3% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 132 — BGP local-preference and MED policy (2026-11-27)

- Added per-neighbor inbound `local-pref` policy and per-prefix outbound MED.
- Received paths retain the wire local-pref so policy changes can be reapplied;
  `bgp-local-pref` re-runs best-path selection immediately.
- Outbound UPDATEs include configured MED attributes.
- Added the two-provider `bgp_localpref` scenario selecting the higher
  local-preference path.
- Tests: 512 unit checks, 129 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 56.1% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 133 — BGP configuration persistence (2026-11-27)

- `.yn` save files now include BGP enablement, local AS/router ID, neighbors,
  networks, inbound local-preference, and outbound MED settings.
- Load replays BGP config before `bgp on`, then starts sessions through the
  normal path.
- Extended `bgp_session` to save, `new`, reload, re-establish the session, and
  verify cross-AS forwarding.
- Tests: 512 unit checks, 129 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 56.1% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 134 — BGP prefix filters (2026-11-27)

- Added ordered per-neighbor inbound/outbound BGP prefix filters
  (`bgp-filter <router> <neighbor> in|out allow|deny <prefix>`); the first
  exact-prefix match wins and the default is allow.
- Inbound filters remove matching paths and rerun best-path selection; outbound
  filters suppress matching local-network advertisements.
- BGP filter configuration persists through `save`/`load`.
- Added the `bgp_filter` scenario (deny one provider's path, select the other)
  and cleaned its saved-scene artifact.
- Tests: 512 unit checks, 130 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 56.1% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 135 — BGP AS-path filters (2026-11-27)

- Added ordered per-neighbor inbound AS-path allow/deny filters
  (`bgp-as-filter <router> <neighbor> allow|deny <asn>`); first ASN match wins,
  default allow.
- Inbound filters remove matching paths and rerun best-path selection; filters
  persist through `save`/`load`.
- Added the `bgp_as_filter` scenario (deny one provider's AS path after a
  local-preference preference, verify the other path is selected).
- Tests: 512 unit checks, 131 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 56.1% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 136 — BGP AS-path prepend (2026-11-27)

- Added `bgp-prepend <router> <prefix> <count>` to prepend the local ASN to
  outbound advertisements (0..10 repetitions).
- Prepended paths participate in normal AS-path length best-path selection and
  persist through `save`/`load`.
- Added the two-provider `bgp_prepend` scenario selecting the unprepended path.
- Tests: 512 unit checks, 132 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 56.0% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 137 — BGP communities (2026-11-27)

- Added COMMUNITIES path-attribute encode/decode (type 8) with equality and
  codec unit checks.
- Added outbound per-prefix community attachment (`bgp-community`) and ordered
  per-neighbor inbound community allow/deny filters
  (`bgp-community-filter`); first matching community wins, default allow.
- Filters are applied to received paths and re-applied on policy changes;
  configuration persists through `save`/`load`.
- Added the two-provider `bgp_community` scenario selecting the unfiltered path.
- Tests: 514 unit checks, 133 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 56.0% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 138 — BGP policy tests and parser fuzzing (2026-11-27)

- Added unit checks for BGP prefix, AS-path, and community filter decisions and
  for inbound policy removing a stored path.
- Extended `fuzz_parsers` to BGP, IPv6/ICMPv6, UDP/TCP, DHCP, DNS, and OSPF
  parsers (200k deterministic iterations, ASan/UBSan clean).
- No protocol behavior changes.
- Tests: 522 unit checks, 133 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 56.0% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 139 — BGP per-neighbor prefix limit (2026-11-27)

- Added `bgp-max-prefix <router> <neighbor> <max>`; excess new prefixes are
  dropped while existing prefixes from that peer can still be refreshed.
- The limit persists through `save`/`load`.
- Added the `bgp_maxprefix` scenario (two advertised prefixes, limit one) and
  verified RIB size remains bounded.
- Tests: 522 unit checks, 134 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 56.0% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 140 — BGP administrative neighbor shutdown (2026-11-27)

- Added `bgp-shutdown <router> <neighbor> on|off`; shutdown withdraws that
  peer's paths, rebuilds sessions without it, and suppresses passive accepts.
- The state persists in the BGP neighbor config through `save`/`load`.
- Added `bgp_shutdown` scenario verifying `paths=0 rib=0` after shutdown.
- Tests: 522 unit checks, 135 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 55.9% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 141 — LLDP neighbor discovery (2026-11-28)

- Added the `core/Lldp` codec for chassis-ID, port-ID, TTL, and system-name
  TLVs, with EtherType `0x88CC` and destination `01:80:c2:00:00:0e`.
- Hosts, switches, and routers consume LLDP before MAC filtering and advertise
  every 30 s while enabled (`lldp <device> on|off`); TTL is 120 s.
- `lldp-table <device>` prints learned chassis/port pairs and hides expired
  entries.
- Added the `lldp` scenario and codec round-trip/fuzz coverage.
- Tests: 528 unit checks, 136 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 55.5% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 142 — LLDP persistence and state diagnostics (2026-11-28)

- `save` writes the names of LLDP-enabled devices under the scene's `lldp`
  array; `load` restores their advertising through the normal `lldp` command.
- `state` now includes each device's `lldp` flag and active
  `lldpNeighbors` (port, chassis, port ID, expiry).
- Added the `lldp_persist` scenario (save → new → load → advertise → learn).
- Tests: 528 unit checks, 137 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 55.5% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 143 — eBGP transit path propagation (2026-11-28)

- Selected eBGP best paths are now re-advertised to other eBGP neighbors,
  prepending the local AS and rejecting any received AS_PATH that already
  contains the local AS.
- Each session tracks the prefixes it advertised; local or learned prefixes
  that stop being selected are withdrawn downstream. Outbound filters and
  existing prepend/MED/community policy apply to propagated paths.
- iBGP sessions keep the previous local-network-only behavior, avoiding
  reflection loops without route-reflector support.
- Added `bgp_transit` (three-router chain learns and pings end to end) and
  `bgp_transit_withdraw` (link loss withdraws the path downstream) scenarios.
- Tests: 528 unit checks, 139 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 55.6% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 144 — BGP route reflection (2026-11-28)

- Added `bgp-reflector <router> on|off` and
  `bgp-rr-client <router> <neighbor> on|off`; both persist through
  `save`/`load`.
- BGP ORIGINATOR_ID and CLUSTER_LIST attributes are encoded/decoded; reflected
  routes append the local cluster ID, preserve the originator, and are rejected
  on originator/cluster loops.
- Reflection rules: client→client and client↔non-client are reflected,
  non-client→non-client is not; source peers never receive their own path.
- Added the `bgp_rr` scenario: two iBGP clients and one eBGP peer around a
  reflector, with save/load, learned RIB entries, and end-to-end ping.
- Added codec unit checks for ORIGINATOR_ID/CLUSTER_LIST.
- Tests: 531 unit checks, 140 scenarios; Linux/Windows scenario suites and Go
  tests pass; coverage 55.4% (floor 54%); soak and perf green; build artifacts
  preserved.

---

## Phase 145 — Direct Lua topology API (2026-11-28)

- Added a `topo` table to the Lua sandbox: `add_device`, `add_port`,
  `add_route`, `connect`, `devices`, `device`, `routes`, `bgp`, and `now`.
  Scripts now build and inspect scenes through typed calls instead of only
  emitting command strings.
- `run([seconds])` advances the engine by a bounded duration; `exec` remains for
  commands not yet covered by the direct API.
- Ports expose MAC/IP/IPv6/VLAN fields; device queries expose kind and ports;
  router queries expose routes and BGP path/RIB summaries.
- Added `tests/lua_api.lua` (builds a link via `topo`, queries it, runs, pings)
  and updated `examples/05_lua.lua` to the direct style.
- Tests: 531 unit checks, 140 scenarios plus the Lua suite; Linux/Windows
  scenario suites and Go tests pass; coverage 55.4% (floor 54%); soak and perf
  green; build artifacts preserved.

---

## Phase 146 — OSPF virtual links (2026-11-28)

- Added `ospf-virtual-link <router> <transit-area> <remote-router-id>` and
  `... clear`, persisted in the scene as `ospfVlinks`.
- Virtual interfaces carry backbone Hellos as unicast OSPF through the transit
  area, form point-to-point Full adjacencies without DR election, and originate
  Type 4 router links. Remote-prefix routes resolve through the transit
  interface's physical next hop to avoid recursive loops.
- OSPF unicast to a local router ID is accepted while transit routers forward
  non-local OSPF packets normally.
- `ospf-status` labels virtual interfaces as `vlink:<router-id>`.
- Added the `ospf_vlink` scenario (two ABRs, transit area, backbone prefix
  exchange, end-to-end ping).
- Tests: 531 unit checks, 141 scenarios plus the Lua suite; Linux/Windows
  scenario suites and Go tests pass; coverage 55.3% (floor 54%); soak and perf
  green; build artifacts preserved.

---

## Phase 147 — VRRP first-hop redundancy (2026-11-28)

- Added `vrrp <router> <dev:idx> <vrid> <vip> [priority]`, per-port `off`, and
  `clear`, plus `vrrp-status`; configuration persists as `vrrp` in scenes.
- Implemented VRRPv2 advertisements (IP protocol 112, 224.0.0.18, group MAC),
  priority election with master-down takeover, virtual MAC ownership, ARP
  replies for the virtual IP, and gratuitous ARP on takeover.
- Master routers answer ICMP echo to the virtual IP and forward transit traffic
  received on the virtual MAC; link down/up resets the group state machine.
- `state` includes VRRP groups, state, and current master.
- Added `core/VrrpPacket` codec tests/fuzz and the `vrrp_failover` scenario
  (two LANs, two groups, master link loss, takeover, save/load, restored ping).
- Tests: 537 unit checks, 142 scenarios plus the Lua suite; Linux/Windows
  scenario suites and Go tests pass; coverage 54.7% (floor 54%); soak and perf
  green; build artifacts preserved.

---

## Phase 148 — Port security and storm control (2026-11-28)

- Added `port-security <switch> <dev:idx> max <count> [shutdown|drop]`, per-port
  `off`, `clear`, and `port-security-status`; secure MACs and violation counters
  are per port.
- Added `storm-control <switch> <dev:idx> broadcast|multicast <pps>`, per-port
  `off`, `clear`; token buckets drop excess broadcast/multicast frames.
- Added `security` and `storm` drop reasons to `drop-stats`.
- Security/storm configuration persists in scenes; `state` exposes per-port
  security/storm counters.
- Added `port_security` (two-switch uplink MAC-limit violation/shutdown with
  save/load) and `storm_control` (broadcast rate limiting) scenarios.
- Tests: 537 unit checks, 144 scenarios plus the Lua suite; Linux/Windows
  scenario suites and Go tests pass; coverage 54.7% (floor 54%); soak and perf
  green; build artifacts preserved.

---

## Phase 149 — LACP link aggregation (2026-11-28)

- Added `lacp <switch> <dev:idx> <key> [active|passive]`, per-port `off`,
  `clear`, and `lacp-status`; configuration persists as `lacp` in scenes.
- Added the LACP slow-protocol codec (actor/partner TLVs, state bits) with unit
  and fuzz coverage.
- Members exchange LACP PDUs, sync per key, hash unicast egress across synced
  members, and send a single copy per channel when flooding. Frames arriving on
  unsynced members are dropped (`lacp` drop reason).
- Link down/up clears member sync and flushes learned MACs; remaining members
  keep forwarding. LACP member ports bypass per-port STP states.
- Added the `lacp_failover` scenario (dual-link channel, save/load, member link
  loss, continued ping).
- Tests: 542 unit checks, 145 scenarios plus the Lua suite; Linux/Windows
  scenario suites and Go tests pass; coverage 54.5% (floor 54%); soak and perf
  green; build artifacts preserved.

---

## Phase 150 — STP portfast and BPDU guard (2026-11-28)

- Added `set-stp-portfast <switch> <dev:idx> on|off` and
  `set-stp-bpdu-guard <switch> <dev:idx> on|off|recover`.
- Portfast edge ports skip Listening/Learning and forward immediately; a
  received BPDU on a non-guarded portfast port clears the edge flag.
- BPDU guard err-disables the port on an external BPDU, counts the event, and
  drops subsequent traffic (`bpdu-guard` reason); `recover` re-enters STP.
- `stp-status` reports portfast/guard/err-disabled; configuration persists as
  `stpPorts`; `state` exposes the flags.
- Added the `stp_guard` scenario (portfast host port, guarded switch port,
  save/load, err-disable).
- Tests: 542 unit checks, 146 scenarios plus the Lua suite; Linux/Windows
  scenario suites and Go tests pass; coverage 54.6% (floor 54%); soak and perf
  green; build artifacts preserved.

---

## Phase 151 — IPv6 router advertisements and SLAAC (2026-11-28)

- Added `ra <router> <dev:idx> on|off` with periodic (30 s) and RS-triggered
  router advertisements, `ra-status`, and `slaac <device> <dev:idx> on|off`.
- Hosts send router solicitations, process RA prefix information, form an
  EUI-64 interface address, install a default gateway, and cache the router's
  link-layer address.
- Added the `core/RouterAdvert` builder/parser with unit and fuzz coverage.
- RA/SLAAC configuration persists as scene `ra`/`slaac` arrays; `state` exposes
  the per-port SLAAC flag.
- Added the `slaac` scenario (router advertisement, host autoconfiguration,
  save/load, ping6 through the learned default gateway).
- Tests: 548 unit checks, 147 scenarios plus the Lua suite; Linux/Windows
  scenario suites and Go tests pass; coverage 54.4% (floor 54%); soak and perf
  green; build artifacts preserved.

---

## Phase 152 — DHCP snooping and dynamic ARP inspection (2026-11-28)

- Added `dhcp-snooping <switch> on|off`, per-port `trust`, `arp-inspection
  <switch> on|off`, and `dhcp-snooping-status`.
- Snooping tracks DHCP client ports, records lease bindings from trusted
  Offer/ACK messages, and drops server replies arriving on untrusted ports.
- ARP inspection validates sender IP/MAC/port against snooped bindings on
  untrusted ports; valid leases keep forwarding, unbound senders are dropped
  (`dhcp-snooping` reason).
- Configuration persists as `dhcpSnooping`/`dhcpTrust`; bindings age by lease.
- Added the `dhcp_snooping` scenario (trusted DHCP server, client binding,
  valid ping, unbound static host ARP dropped).
- Tests: 548 unit checks, 148 scenarios plus the Lua suite; Linux/Windows
  scenario suites and Go tests pass; coverage 54.2% (floor 54%); soak and perf
  green; build artifacts preserved.

---

## Phase 153 — BGP community semantics and route targets (2026-11-28)

- `bgp-community` and `bgp-community-filter` accept well-known names plus
  `ASN:VALUE`; NO_EXPORT/NO_EXPORT_SUBCONFED block eBGP propagation and
  NO_ADVERTISE blocks all peers, while `internet` is a no-op.
- Added BGP extended-community (attribute 16) encoding/decoding and route-target
  configuration/filtering (`bgp-route-target`,
  `bgp-route-target-filter`).
- Propagated selected paths carry their communities and route targets; outbound
  policy merges per-prefix attachments, and learned ext communities are stored
  on paths.
- Scene persistence stores well-known names and route-target values.
- Added `bgp_community_semantics` (no-export stops downstream propagation,
  save/load) and `bgp_route_target` (route-target attach/filter denial) plus
  codec/filter unit checks.
- Tests: 563 unit checks, 150 scenarios plus the Lua suite; Linux/Windows
  scenario suites and Go tests pass; coverage 54.2% (floor 54%); soak and perf
  green; build artifacts preserved.

---

## Phase 154 — Policy-based routing (2026-11-28)

- Added ordered `pbr <router> <src/p> <dst/p> <proto|any> <next-hop>` rules,
  `pbr <router> clear`, and `pbr-status`.
- Matching transit packets use the explicit next hop (with recursive lookup);
  non-matching traffic keeps longest-prefix routing. The rule loop runs only
  when at least one rule is configured.
- Rules persist as scene `pbr` entries; `save`/`load` restores them.
- Added the `pbr` scenario: two equal paths, source/destination match steers
  traceroute through 10.0.13.3 instead of the routed path, with save/load.
- Tests: 563 unit checks, 151 scenarios plus the Lua suite; Linux/Windows
  scenario suites and Go tests pass; coverage 54.3% (floor 54%); soak and perf
  green; build artifacts preserved.

---

## Phase 155 — IGMP snooping and IPv4 multicast (2026-11-28)

- Added `igmp-join`/`igmp-leave`, `multicast-send`, `igmp-snooping`, and
  `igmp-status`; hosts maintain group membership and send/receive multicast UDP.
- Implemented IGMPv2 report/leave encoding with checksum, switch snooping per
  VLAN/group, member-only data forwarding, and report propagation.
- Hosts accept IPv4 group frames only for groups they joined; snooping state and
  group membership persist in scenes.
- Added `igmp_snooping` (one joined receiver, one non-member, member-only
  delivery, save/load) and IGMP codec unit/fuzz coverage.
- Tests: 567 unit checks, 152 scenarios plus the Lua suite; Linux/Windows
  scenario suites and Go tests pass; coverage 54.1% (floor 54%); soak and perf
  green; build artifacts preserved.

---

## Phase 156 — SNMPv2c GET agent (2026-11-28)

- Added `snmp <device> on <community>|off`, `snmp-status`, and
  `snmp-get <host> <agent-ip> <community> <oid>`.
- Implemented a BER codec for SNMP GetRequest/GetResponse with integer, octet
  string, null, and OID values.
- Agents answer system (`sysDescr`, `sysName`, `sysUpTime`) and ifTable
  (`ifNumber`, `ifDescr`, `ifOperStatus`, `ifInOctets`, `ifOutOctets`) OIDs over
  UDP 161; manager replies print the requested value.
- SNMP configuration persists in scenes; disabled agents add no packet-path
  work beyond the enabled check.
- Added codec unit/fuzz coverage and the `snmp` scenario (agent query, ifNumber,
  save/load).
- Tests: 575 unit checks, 153 scenarios plus the Lua suite; Linux/Windows
  scenario suites and Go tests pass; coverage 57.8% project-only (floor 54%;
  system/third-party headers excluded); soak and perf green; build artifacts
  preserved.

---

## Phase 157 — QoS DSCP marking (2026-11-30)

- Added `qos-mark <router> <dev:idx> <dscp|off>` and `qos-status`.
- Extended `IpPacket` to carry DSCP (high 6 bits of TOS) alongside ECN, with
  round-trip unit coverage.
- Routers apply the egress port mark after NAT/ACL processing; unmarked ports
  add only one boolean check. Received UDP output reports `dscp=<value>`.
- Marks persist as scene `qosMarks`; `state` exposes the per-port mark.
- Added the `qos_mark` scenario (router egress mark visible at the receiver,
  save/load).
- Tests: 578 unit checks, 154 scenarios plus the Lua suite; Linux/Windows
  scenario suites and Go tests pass; coverage 57.8% project-only (floor 54%);
  soak and perf green; build artifacts preserved.

---

## Phase 158 — QoS egress policing (2026-11-30)

- Added `qos-police <router> <dev:idx> <pps|off>` and extended `qos-status` with
  mark, police rate, and drop counters.
- Egress routers enforce a token bucket only on policed ports; excess packets
  are dropped with the `qos` drop reason. DSCP marking remains independent.
- Police configuration persists as scene `qosPolice`; `state` exposes the rate
  and drop counter.
- Added the `qos_police` scenario (three same-time datagrams, one forwarded,
  two dropped, save/load).
- Tests: 578 unit checks, 155 scenarios plus the Lua suite; Linux/Windows
  scenario suites and Go tests pass; coverage 57.8% project-only (floor 54%);
  soak and perf green; build artifacts preserved.

---

## Phase 159 — QoS DSCP remark maps (2026-11-30)

- Added `qos-remark <router> <dev:idx> <from-dscp> <to-dscp> | clear` and
  extended `qos-status` with remark maps.
- Egress mark is applied first, then an optional per-port DSCP map rewrites the
  class; policing follows. Empty maps add only one map-empty check.
- Remark maps persist as scene `qosRemarks`.
- Added the `qos_remark` scenario (mark 46 → remark 34, receiver diagnostics,
  save/load).
- Tests: 578 unit checks, 156 scenarios plus the Lua suite; Linux/Windows
  scenario suites and Go tests pass; coverage 57.8% project-only (floor 54%);
  soak and perf green; build artifacts preserved.

---

## Phase 160 — DHCPv6 IA_NA client/server (2026-11-30)

- Added the DHCPv6 message codec (message type, 24-bit transaction ID, generic
  option TLVs) with unit/fuzz coverage.
- Added `dhcp6-server <device> on <start6> <end6> <prefix> [dns6] | off`,
  `dhcp6-client <device> [port-index]`, `dhcp6-lease-time`, and
  `dhcp6-status`.
- Clients use DUID-LL/client-ID options over UDP 546/547; servers allocate and
  retain IA_NA bindings, return IAADDR + DNS, and persist their pool config.
- Added IPv6 UDP handling in hosts specifically for DHCPv6 ports; no per-packet
  cost outside those ports.
- Added the `dhcp6` scenario (server pool, client lease, ping6, save/load).
- Tests: 584 unit checks, 157 scenarios plus the Lua suite; Linux/Windows
  scenario suites and Go tests pass; coverage 57.6% project-only (floor 54%);
  soak and perf green; build artifacts preserved.

---

## Phase 161 — QoS egress shaping (2026-11-30)

- Added `qos-shape <router> <dev:idx> <pps|off>` and queue depth/drop counters
  in `qos-status`.
- Shaped egress queues hold immutable frames and drain through a periodic event
  at the configured packet rate; unshaped ports keep the direct send path.
- ARP/NDP pending flushes now use the same egress path, so shaping also applies
  to packets resolved after the first send attempt.
- Shaping configuration persists as scene `qosShape`.
- Added the `qos_shape` scenario (three datagrams, queue depth 2 at the first
  drain, eventual delivery in order).
- Tests: 584 unit checks, 158 scenarios plus the Lua suite; Linux/Windows
  scenario suites and Go tests pass; coverage 57.4% project-only (floor 54%);
  soak and perf green; build artifacts preserved.

---

## Phase 162 — QoS strict-priority shaping (2026-11-30)

- Added `qos-priority <router> <dev:idx> <dscp|clear>`; shaping ports now keep
  high/low queues and drain high-priority DSCP classes first.
- Added `udp-send ... [df] [dscp <n>] <text...>` so tests and scripts can
  generate classified traffic.
- `qos-status` reports priority classes plus combined queue depth; `qosPriority`
  persists in scenes.
- Added the `qos_priority` scenario (low sent first, high DSCP drains first,
  receiver reports `dscp=46`).
- Tests: 584 unit checks, 159 scenarios plus the Lua suite; Linux/Windows
  scenario suites and Go tests pass; coverage 57.4% project-only (floor 54%);
  soak and perf green; build artifacts preserved.

---

## Phase 163 — BGP aggregate-address (2026-11-30)

- Added `bgp-aggregate <router> <prefix> [summary-only] | clear`.
- Aggregates are generated only when a contributing local network or selected
  path exists for that peer; `summary-only` removes contributing specifics from
  the advertisement.
- Aggregate next-hop is self and AS-path policy uses the existing local-AS
  prepend; outbound filters/communities can target the aggregate prefix.
- Aggregates persist inside the BGP scene object.
- Added the `bgp_aggregate` scenario (two /24s summarized to one /23, save/load).
- Tests: 584 unit checks, 160 scenarios plus the Lua suite; Linux/Windows
  scenario suites and Go tests pass; coverage 57.5% project-only (floor 54%);
  soak and perf green; build artifacts preserved.

---

## Phase 164 — Static multicast routing (2026-11-30)

- Added `mroute <router> <group> <in-dev:idx> <out-dev:idx...> | clear` and
  `mroute-status`.
- Routers forward IPv4 multicast only when the ingress port matches the static
  input interface, decrement TTL, and emit the frame to the listed output
  interfaces with the derived multicast MAC.
- `multicast-send` now uses a routable TTL (64); IGMP reports remain TTL 1.
- Mroute entries persist in the scene and are keyed by group for constant-time
  lookup; non-multicast traffic is unaffected.
- Added the `mroute` scenario (host join, routed multicast, save/load,
  `mroute-status`).
- Tests: 584 unit checks, 161 scenarios plus the Lua suite; Linux/Windows
  scenario suites and Go tests pass; coverage 57.4% project-only (floor 54%);
  soak and perf green; build artifacts preserved.

---

## Phase 165 — VRF static routing (2026-12-02)

- Added `vrf <router> create <name>`, `vrf <router> <dev:idx> <name|default>`,
  `vrf-route <router> <vrf> <dst/p> <next-hop>`, and `vrf-status`.
- Each VRF has a separate connected + static route table; ingress traffic uses
  the ingress port's VRF for route lookup and VRF-scoped egress selection.
- The default VRF keeps the existing route table/trie path; configured VRFs use
  small per-VRF tables, so non-VRF forwarding adds no overhead.
- VRF names, assignments, and static routes persist in scenes.
- Added the `vrf` scenario (VRF isolation, save/load, in-VRF ping succeeds,
  cross-VRF ping is unreachable).
- Tests: 584 unit checks, 162 scenarios plus the Lua suite; Linux/Windows
  scenario suites and Go tests pass; coverage 57.3% project-only (floor 54%);
  soak and perf green; build artifacts preserved.

---

## Phase 166 — Full RIP v2 (2026-12-02)

- RIP updates now carry RFC 2453 route tags and next-hop entries; non-zero
  next hops override the source address when installing learned routes.
- Updates are sent to the RIP multicast group (224.0.0.9 / 01:00:5e:00:00:09)
  instead of broadcast; request handling still replies to the ingress port.
- Split horizon now uses poison reverse: routes learned from a port are
  advertised back with metric 16 instead of being silently omitted.
- Added triggered updates: local route changes and newly learned/changed RIP
  routes schedule a quick update (1 s) instead of waiting for the 30 s timer;
  unchanged updates do not re-trigger, preventing update storms.
- Removed the "lite" label from RIP and VRF documentation; both ship as their
  full feature sets.
- Tests: 584 unit checks, 162 scenarios plus the Lua suite; Linux scenario suite
  passes; build artifacts preserved.

---

## Phase 167 — IEEE 802.1w RSTP (2026-12-02)

- Added RSTP BPDU flags: topology change, proposal, agreement, learning,
  forwarding, and port-role bits (root/designated/alternate).
- Topology-change BPDUs flush the MAC table and propagate while the 2 × Hello
  timer runs, so reconvergence does not leave stale forwarding entries.
- Superior proposals trigger synchronization of the other non-edge ports
  (discarding) and an agreement reply; designated ports move to forwarding on
  agreement, while root ports transition immediately.
- Added a bounded fallback (2 × Hello) for designated ports whose peer does not
  run RSTP, preserving convergence with legacy/edge links.
- Steady-state forwarding ports are not reset by later BPDUs, preventing control
  churn; all RSTP work happens only on topology changes/BPDU receipt, so the
  frame forwarding path is unchanged.
- `stp-status` continues to show state; new `rstp_failover` scenario exercises
  initial convergence, link-down failover, and link-up restoration.
- Tests: 590 unit checks, 163 scenarios plus the Lua suite; Linux/Windows
  scenario suites and Go tests pass; coverage 57.4% project-only (floor 54%);
  fuzz 200k iterations clean; soak green; perf 10.3M events/s.

---

## Phase 168 — OSPFv3 for IPv6 (2026-12-02)

- Added OSPFv3 packet and LSA codecs: version-3 header, Hello, Database
  Description, Link State Request/Update/Ack, Router-LSA, Intra-Area-Prefix-LSA,
  Inter-Area-Prefix-LSA, and AS-External-LSA with prefix encoding/checksums.
- Implemented IPv6 Hello/adjacency discovery, DR/BDR election, Network-LSAs,
  neighbor liveness, DBD header comparison, LSR/LSU exchange, acknowledgements,
  and LSDB flooding.
- Added stub/NSSA area policy: suppression of AS-External LSAs in stub/NSSA,
  ABR default Type 3 routes, Type 7 origination/translation, and normal-area
  external propagation rules.
- Added backbone virtual links through a transit area, using a configured remote
  IPv6 endpoint, unicast Hello/DBD/LSU exchange, NDP resolution, and Router-LSA
  point-to-point links.
- OSPFv3 packet checksums now include the IPv6 pseudo-header. LSA age is
  tracked, local LSAs refresh at 1800 seconds, and stale remote LSAs are removed
  with MaxAge at 3600. Router-LSA V/E/B flags and virtual-link type-4 links are
  emitted for standard LSDB compatibility. Link-LSAs are originated per
  interface, exchanged only on that link, and stored in a link-scope LSDB.
- SPF models router and transit-network nodes, computes IPv6 shortest paths and
  installs OSPFv3 routes with next-hop and egress information; connected/static
  routes keep priority and OSPFv3 routes are withdrawn/replaced on convergence.
  AS-External type 1/2 metrics, default-originate, and connected/static
  redistribution are supported. Local LSAs that are no longer originated are
  withdrawn with MaxAge, and received MaxAge LSAs are removed and re-flooded so
  stale routes disappear.
- Added `ospf6`, `ospf6-status`, `ospf6-router-id`, `ospf6-area`, `ospf6-cost`,
  `ospf6-passive`, `ospf6-external`, `ospf6-default-originate`, and
  `ospf6-redistribute`; ABRs with multiple areas originate Type 3 summaries.
- Persisted OSPFv3 router IDs, interface areas/costs/passive state, and enabled
  state in `.yn` scenes; added OSPFv3 parser fuzzing.
- Added `ospf6`, `ospf6_multiarea`, `ospf6_persist`, `ospf6_external`, and
  `ospf6_broadcast` scenarios covering routing, link failover, multi-area
  summaries, DR/BDR failover, save/load, AS-External routes, and static
  redistribution.
- Tests: 633 unit checks, 168 scenarios plus the Lua suite; Linux/Windows
  scenario suites and Go tests pass; coverage 57.9% project-only (floor 54%);
  fuzz 200k iterations clean; soak green; perf 10.1M events/s.

---

## Phase 169 — OSPFv3 stub/NSSA and virtual links (2026-12-02)

- Added `ospf6-area-type <router> <area-id> stub|nssa|normal`; area policy is
  persisted with scenes.
- Stub/NSSA areas suppress AS-External LSAs; ABRs inject a Type 3 default route
  into the area so internal routers can reach external destinations.
- NSSA routers originate Type 7 AS-External LSAs inside the area; ABRs translate
  Type 7 to Type 5 into normal areas and withdraw translations when the Type 7
  disappears.
- ABRs originate Type 4 Inter-Area-Router LSAs so external ASBRs remain
  reachable from other areas; SPF consumes Type 4 for external next-hop lookup.
- Added `ospf6-virtual-link <router> <transit-area> <remote-router-id>
  <remote-ipv6>`: virtual backbone adjacencies exchange unicast OSPFv3 over the
  transit area, resolve the remote IPv6 next hop with NDP, and add point-to-point
  Router-LSA links to area 0.
- Added `ospf6_stub`, `ospf6_nssa`, `ospf6_vlink`, `ospf6_type4`, and
  `ospf6_refresh` scenarios. Hardening covers Type 7 withdrawal, virtual-link
  failure/recovery, 3600-second LSA refresh, and malformed/corrupted LSA tests.
- Efficiency: OSPFv3 LSU flooding batches up to 32 LSAs per neighbor, and
  ARP/NDP pending-queue aging is throttled to once per 10 ticks while flush
  paths still re-check expiry.
- Tests: 650 unit checks, 173 scenarios plus the Lua suite; Linux/Windows
  scenario suites and Go tests pass; coverage 58.1% project-only (floor 54%);
  fuzz 200k iterations clean; soak green; perf 9.7M events/s.

---

## Phase 170 — CLI comfort aliases and discovery (2026-12-02)

- Added aliases `?`/`h` (help), `ls` (devices), `ll` (links), `q` (quit), and
  `show <command>`.
- `show` understands common shorthand: `show ip route R1`,
  `show ipv6 route R1`, `show arp PC1`, `show nd R1`, `show mac SW1`,
  `show int R1`, and `show status`.
- Usage and semantic errors append a `(try 'help <command>')` hint.
- `help <prefix>` lists matching commands, `help topics` groups commands by
  area, and unknown commands suggest the closest command name.
- Added `guide`/`wizard` templates: `two-host`, `switch`, `ospf6`, `bgp`;
  each builds a ready-to-run lab and prints the next-step hint.
- Added `doctor` health checks (missing addresses, unconnected ports, OSPFv3
  with no neighbors, BGP with no peers) and `version`/`show version`.
- Added Lua lab helpers (`lab.two_hosts`, `lab.switch_lan`, `lab.vlan`,
  `lab.ospf6`, `lab.bgp`, `lab.nat`, `lab.vrrp`, `lab.reset`, `lab.list`) and
  direct APIs for IPv6 addresses, gateways, static IPv6 routes, and OSPFv3.
- Added command-specific examples to `help <command>`.
- Added CLI regression checks for aliases, typo suggestions, guides, help
  topics, and error hints; added `tests/lua_lab.lua`,
  `tests/lua_lab_bgp.lua`, `tests/lua_lab_nat.lua`,
  `tests/lua_lab_vlan.lua`, and `tests/lua_lab_vrrp.lua`.
- Added `packaging/verify-release.sh`, `packaging/verify-release.ps1`, and
  `docs/RELEASE.md` for checksum, archive-content, and release-checklist
  verification.
- Started the coverage sprint: added IPv6 subnet edge-case tests and expanded
  guide/lab regression coverage.
- Tests: 923 unit checks, 173 scenarios plus the Lua labs; Linux 217 and Windows
  195 checks pass; coverage 58.2% project-only; fuzz 200k clean; soak green;
  perf 11.3M events/s.

---

## Phase 171 — MP-BGP IPv6 unicast (2026-12-02)

- Extended `BgpMessage` with MP_REACH_NLRI/MP_UNREACH_NLRI (AFI 2/SAFI 1),
  IPv6 next hops, IPv6 withdrawn/NLRI prefixes, and round-trip codec tests.
- Added `Bgp6Path`/`Bgp6Selected`, IPv6 RIB selection, route6 installation and
  withdrawal, and IPv6 advertisement/withdrawal over existing BGP sessions.
- Added `bgp-network6 <router> <ipv6/prefix>` and IPv6 RIB reporting in
  `bgp-status` (`networks6`, `rib6`).
- Persisted `bgp6Networks` in `.yn` scenes.
- Added the `bgp6` scenario (two routers, IPv6 LANs, save/load, ping6).
- Tests: 932 unit checks, 174 scenarios plus the Lua labs; Linux 218 and Windows
  196 checks pass; coverage 58.0% project-only; fuzz 200k clean; soak green;
  perf 12.2M events/s.

---

## Phase 172 — VRRPv3 for IPv6 (2026-12-02)

- Added `Vrrp6Packet` with version-3 advertisements, IPv6 virtual addresses,
  and IPv6 pseudo-header checksums.
- Implemented VRRPv3 interface state, priority election, advertisements,
  master-down takeover, virtual MAC ownership, gratuitous neighbor
  advertisements, and NS replies for the virtual IPv6 address.
- Added `vrrp6` / `vrrp6-status`, `.yn` persistence, and the `vrrp6` scenario
  (master election, link failure takeover, recovery, ping6 to the virtual IP).
- Tests: 939 unit checks, 175 scenarios plus the Lua labs; Linux 219 and Windows
  197 checks pass; coverage 57.8% project-only; fuzz 200k clean; soak green;
  perf 11.4M events/s.

---

## Phase 173 — DHCPv6 prefix delegation (2026-12-02)

- Added IA_PD support to the DHCPv6 engine: option 25 (IA_PD) and option 26
  (IAPREFIX) exchange, per-client delegated-prefix bindings, and configurable
  base prefix, delegated length (48/56/64), and pool count.
- Added `dhcp6-pd-server`, `dhcp6-pd-client`, and `dhcp6-pd-status`, with `.yn`
  persistence.
- Added the `dhcp6_pd` scenario (Solicit/Advertise/Request/Reply, persistence,
  delegated-prefix status on both peers).
- Tests: 939 unit checks, 176 scenarios plus the Lua labs; Linux 220 and Windows
  198 checks pass; coverage 57.8% project-only; fuzz 200k clean; soak green;
  perf 11.5M events/s.

---

## Phase 174 — IPv6 multicast and MLD (2026-12-02)

- Added IPv6 host multicast groups with `join-group6` / `leave-group6`,
  MLDv1 reports/done, MLD query responses, and `multicast6-send`.
- Added MLDv1/v2 snooping switches (`mld-snooping` / `mld-status`) that track
  group-to-port membership, prune IPv6 multicast flooding, and parse MLDv2
  group records.
- Added static IPv6 multicast routing (`mroute6` / `mroute6-status`) with
  hop-limit decrement, multicast-MAC rewrite, `.yn` persistence, and
  `mld6-status` receive counters.
- Added `mld6` and `mroute6` scenarios; extended the Icmpv6 unit coverage with
  MLDv1/MLDv2 round-trips.
- Tests: 945 unit checks, 178 scenarios plus the Lua labs; Linux 222 and Windows
  200 checks pass; coverage 57.7% project-only; fuzz 200k clean; soak green;
  perf 11.5M events/s.

---

## Phase 175 — SNMPv2c SET and traps (2026-12-02)

- Extended the SNMP codec to multi-varbind PDUs with OID-valued varbinds,
  TimeTicks, and the SNMPv2-Trap PDU.
- Added SNMP SET for writable system MIB objects (sysName, sysContact,
  sysLocation) with community validation and error responses; exposed the new
  system objects through GET and `snmp-status`.
- Added local configuration (`snmp-name`, `snmp-contact`, `snmp-location`),
  remote `snmp-set`, and `snmp-trap` emission to managers over UDP 162, with
  `.yn` persistence.
- Added the `snmp_v2` scenario (GET/SET/trap plus persistence) and codec unit
  coverage for SET and trap varbinds.
- Tests: 953 unit checks, 179 scenarios plus the Lua labs; Linux 223 and Windows
  201 checks pass; coverage 57.6% project-only; fuzz 200k clean; soak green;
  perf 11.0M events/s.

---

## Phase 176 — SNMPv3 USM (2026-12-02)

- Added the SNMPv3 message codec (HeaderData, USM security parameters, ScopedPDU)
  and engine discovery/Report handling.
- Implemented USM noAuthNoPriv and authNoPriv with RFC 3414 password-to-key
  expansion, engine-localized keys, HMAC-MD5-96 and HMAC-SHA-96, and
  authentication verification.
- Added `snmp-v3`, `snmp-v3-status`, `snmp-get3`, and `snmp-set3`, with
  per-agent users/auth/passwords and `.yn` persistence.
- Added the `snmp_v3` scenario (MD5 GET/SET, SHA-1 GET, noAuth GET, save/load)
  and codec/key-localization unit coverage.
- Tests: 968 unit checks, 180 scenarios plus the Lua labs; Linux 224 and Windows
  202 checks pass; coverage 57.0% project-only; fuzz 200k clean; soak green;
  perf 10.6M events/s.

---

## Phase 177 — OSPFv3 IPsec AH (2026-12-02)

- Added an IPsec Authentication Header codec (transport mode, next-header 89,
  SPI, sequence, HMAC-MD5-96 / HMAC-SHA-96 / HMAC-SHA-256-128).
- Added `ospf6-auth` for per-interface MD5/SHA-1/SHA-256 keys and SPIs; OSPFv3
  Hellos and LSAs are wrapped in AH, verified on ingress, and dropped on
  authentication failure.
- Extended `ospf6-status` with the active algorithm/SPI and persisted auth
  configuration in `.yn` scenes.
- Added `ospf6_ipsec` (MD5 adjacency + ping + save/load) and
  `ospf6_ipsec_fail` (mismatched keys suppress adjacency) scenarios, plus AH
  codec/tamper unit coverage.
- Tests: 985 unit checks, 182 scenarios plus the Lua labs; Linux 226 and Windows
  204 checks pass; coverage 56.7% project-only; fuzz 200k clean; soak green;
  perf 9.4M events/s.

---

## Phase 178 — TCP PLPMTUD (2026-12-02)

- Implemented RFC 8899-style Packetization Layer PMTU Discovery: when enabled,
  large transfers emit binary-search probe segments, confirm upward growth from
  cumulative ACKs, and roll back on probe timeout; ICMP black-hole feedback
  pins the search ceiling and falls back to the base MSS.
- Added `tcp-plpmtud` and `plpmtud=` diagnostics in `tcp-status`; raised the
  supported link MTU range to 9000 bytes for jumbo-frame labs and lifted the
  1460-byte MSS clamp to the link-derived MSS.
- Preserved the legacy instant PMTU growth path when PLPMTUD is disabled.
- Added the `tcp_plpmtud` scenario (jumbo link, 200 KB transfer, validated
  growth to ~8.7 KB) plus existing PMTU decrease/growth regression scenarios.
- Tests: 985 unit checks, 183 scenarios plus the Lua labs; Linux 227 and Windows
  205 checks pass; coverage 56.6% project-only; fuzz 200k clean; soak green;
  perf 9.9M events/s.

---

## Phase 179 — SNMPv3 authPriv (2026-12-02)

- Added a compact AES-128 implementation and AES-128-CFB encryption for the
  ScopedPDU, with RFC 3414 privacy-key localization, 8-byte salt handling, and
  authPriv flag/IV construction.
- Extended `snmp-v3` with the `priv` keyword and added `snmp-get3 ... priv` and
  `snmp-set3p`; `snmp-v3-status` reports `priv=on|off`, with `.yn` persistence.
- Added AES known-answer/CFB unit tests and authPriv codec round-trip/tamper
  tests; added the `snmp_v3_priv` scenario (privacy GET/SET plus save/load).
- Tests: 994 unit checks, 184 scenarios plus the Lua labs; Linux 228 and Windows
  206 checks pass; coverage 56.6% project-only; fuzz 200k clean; soak green;
  perf 12.2M events/s.

---

## Phase 180 — PIM-SM IPv4 shared trees (2026-12-02)

- Added a PIMv2 codec (Hello, Register, Register-Stop, Join/Prune, Assert) and
  `pim`/`pim-status` with a static RP.
- Implemented Hello neighbor discovery, IGMP-report-triggered Join propagation
  toward the RP, join-state maintenance with Join/Prune counters, source-DR
  Register encapsulation, RP decapsulation, and shared-tree multicast
  forwarding with TTL decrement.
- Persisted PIM enablement/RP in `.yn` scenes and added `pim_sm` (2-router
  Register path + prune + save/load) and `pim_sm_join` (3-router Join
  propagation + Register) scenarios.
- Added PIM codec round-trip/checksum unit coverage.
- Tests: 1000 unit checks, 186 scenarios plus the Lua labs; Linux 230 and Windows
  208 checks pass; coverage 56.1% project-only; fuzz 200k clean; soak green;
  perf 7.5M events/s.

---

## Phase 181 — PIM-SM for IPv6 (2026-12-02)

- Added a PIMv2-over-IPv6 codec with 16-byte encoded addresses and
  `pim6`/`pim6-status` static-RP configuration.
- Implemented IPv6 Hello discovery, MLDv1/v2-report-triggered Join/Prune
  propagation, source-DR Register encapsulation, RP decapsulation, shared-tree
  forwarding, and `.yn` persistence.
- Added the `pim6_sm` scenario (IPv6 Register path, prune, save/load) and PIMv6
  codec unit coverage.
- Tests: 1005 unit checks, 187 scenarios plus the Lua labs; Linux 231 and Windows
  209 checks pass; coverage 55.6% project-only; fuzz 200k clean; soak green;
  perf 12.9M events/s.

---

## Phase 182 — PIM-SM Register-Stop and SPT switch (2026-12-02)

- Split wildcard `(*,G)` and source-specific `(S,G)` Join/Prune state for both
  IPv4 and IPv6 PIM-SM, with separate output-port maps and propagation keys.
- RP now joins the source tree on the first Register and sends Register-Stop to
  the source DR; the DR suppresses further Registers and forwards natively.
- Last-hop DRs switch to the shortest-path tree by sending an `(S,G)` Join
  toward the source and pruning the shared-tree branch.
- Extended `pim-status`/`pim6-status` with `regstops` and `spt` counters.
- Regression: 1005 unit checks, 187 scenarios; Linux 231 and Windows 209 pass.
  (Coverage/perf unchanged from Phase 181 within measurement noise.)

---

## Phase 183 — PIM-SM BSR/CRP dynamic RP (2026-12-02)

- Extended PIM Bootstrap payloads for IPv4/IPv6 and added candidate-BSR and
  candidate-RP configuration (`pim-bsr`/`pim-crp`, `pim6-bsr`/`pim6-crp`).
- Added `pim ... auto` / `pim6 ... auto`, Bootstrap flooding with BSR
  priority/IP election, RP-set learning, longest-lived rejoin on RP changes,
  and dynamic RP selection for Register/Join/SPT paths.
- Added `pim_sm_bootstrap` and `pim6_sm_bootstrap` scenarios for dynamic RP
  election plus end-to-end delivery.
- Regression: 1005 unit checks, 189 scenarios; Linux 233 and Windows 211 pass.
  Remaining PIM-SM granularity: Assert election and refresh/timeout timers.

---

## Phase 184 — PIM-SM Assert, refresh timers, PIM6 checksum (2026-12-02)

- Added Assert message parsing/sending, loser suppression, and periodic PIM
  tick processing for IPv4 and IPv6.
- Join/Prune state now records per-port expiry, refreshes propagated joins every
  60 seconds, and expires stale state after 180 seconds.
- Added Hello-priority DR election, neighbor holdtime expiry, and DR-gated
  Join/Register origination for IPv4/IPv6.
- Switched PIMv6 checksums to the IPv6 pseudo-header (source, destination,
  length, next-header) and updated all Hello/Bootstrap/Join/Register sends.
- Regression: 1005 unit checks, 189 scenarios; Linux 233 and Windows 211 pass.

---

## Phase 185 — PIM-SM RPF, group masks, CRP-Adv, null Register (2026-12-06)

- Added source-specific RPF ingress checks for native multicast data in IPv4 and
  IPv6; packets arriving on the wrong interface are dropped as no-route, while
  shared-tree forwarding is unchanged.
- Extended candidate-RP advertisements and Bootstrap entries with a group prefix
  and length. RP election now picks the longest matching prefix, then the
  highest priority, then a deterministic hash of the group and RP address.
- `pim-crp`/`pim6-crp` accept an optional `[group/prefix|default]`, append to the
  local RP set, and persist the resulting entries.
- Added Candidate-RP-Advertisement (PIM type 8); a candidate RP unicasts it to
  the elected BSR, which merges it into its RP set and re-floods Bootstrap.
- Assert payloads are interpreted as a 32-bit metric, with the higher sender
  address as tie-breaker; only the losing forwarder suppresses data.
- PIM ticks send null Registers for stopped source/group state to refresh the RP.
- `pim-status`/`pim6-status` now list RP-set entries and the selected RP per
  group mask; persistence covers BSR and candidate-RP configuration.
- Avoided consuming IPv6 link-local control traffic (ND) in multicast forwarding,
  which is required for unicast Candidate-RP advertisements.
- Added `pim_sm_rp_mask` and `pim6_sm_rp_mask` scenarios.

---

## Phase 186 — PIM-SM reload correctness, per-interface Assert, TCP corpus (2026-12-06)

- Persisted `pim`/`pim6` "auto" mode as `auto` instead of `0.0.0.0`/`::`, so
  dynamic-RP scenes reload without a parse error.
- Candidate RPs now send Candidate-RP-Advertisement immediately when a
  Bootstrap/BSR is learned and re-check on the PIM tick; previously a non-BSR
  candidate configured before the BSR was elected was never merged, so a saved
  and reloaded scene lost its dynamic RP.
- Added `pim_sm_reload` and `pim6_sm_reload` scenarios that save, reload, and
  prove dynamic RP/CRP forwarding.
- PIM Assert loser state is keyed by `(group, ingress interface)` for IPv4 and
  IPv6; forwarding suppresses data only on the losing interface.
- Added the `tests/corpus` reference capture corpus (deterministic scenario,
  stored SHA-256, stored `ynpcap` verdict) and `tests/pcap_corpus.sh`, invoked
  by `make pcapcheck`.
- Added RFC 9293 unit regressions for RST validation in SYN-SENT, PAWS
  exemption for RST, and explicit zero-window gating.
- Regression: 1025 unit checks, 237 scenario/example/Lua runs, `make pcapcheck`
  with the corpus, and 55.7% line coverage against the 54% threshold.

---

## Phase 187 — UX polish (2026-12-02)

- Added `history [n]` and `clear` shell commands, context-aware error hints for
  unknown devices/ports/routes, and help-text/autocomplete updates.
- Added context-aware Tab completion for `help`, `guide`, `show`, and
  `tcp-congestion`, plus `cls`/`hist` aliases.
- Added `about`/`info` identity command, `search <keyword>`/`find` usage-text discovery and
  `cheatsheet`/`quickstart`/`cheat` quick reference.
- Regression: 1025 unit checks, 191 scenarios; Linux 237 and Windows 215 pass.

---

## Phase 188 — Modularization and coverage (2026-12-06)

- Extracted shared `core/Checksum` (Internet checksum + IPv6 pseudo-header),
  `core/Ber` (SNMP BER/TLV helpers), `device/router/PimRpUtil.hpp`, and
  `device/router/PimNbrUtil.hpp`; replaced duplicated codecs, RP selection, and
  PIM neighbor/DR election logic.
- Fixed the coverage harness source lookup and added `app/` objects; coverage is
  now measured against actual project lines.
- Added codec/edge unit tests; coverage rose from the old harness result to
  **81.4% (20044/24626 project lines)**.
- Added ByteIO and PIM utility/codec unit coverage; regression: 1270 unit
  checks, 191 scenarios; Linux 237 and Windows 215 pass.
- Decided against a full PIM state-machine template: the IPv4/IPv6 message and
  port types differ enough that the refactor would add risk without much gain.
  Shared neighbor/DR, RP selection, checksum, and BER helpers cover the low-risk
  duplication.
- Engineering fixes: configurable coverage test timeout, `make coverage-fast`,
  gcov artifact cleanup, and no longer deleting tracked PIM reload fixtures.

---

## Phase 189 — CMake presets, CTest, CI (2026-12-06)

- Added `CMakePresets.json` (default/ninja/mingw), CMake install rules, and a
  CTest `unit` target; Windows CMake build and CTest verified.
- Added a CMake/Ninja CI job and made unit-test temp paths cross-platform.
- Added ByteIO/PIM utility coverage; 1260 unit checks pass.

---

## Phase 190 — Coverage gate raised to 78% (2026-12-06)

- Raised the default coverage gate from 54% to 78% (current standard-mode
  coverage 81.4%); `make coverage-fast` keeps a 70% floor because its 3s test
  timeout intentionally truncates long scenarios.
- Updated README quality-gate documentation.

---

## Phase 191 — Parallel scenario runner (2026-12-06)

- Added `tests/run_tests_parallel.sh -j N` and `make test-parallel`, using
  isolated per-worker copies of `tests/` to avoid save/load races.
- Added `tests/run_tests_parallel.ps1 -Jobs N` (isolated worker copies) and
  switched Windows CI to it; verified 215 PASS / 0 FAIL.
- Verified `-j 4` and `make test-parallel JOBS=2`: 237 PASS / 0 FAIL.

---

## Phase 192 — Secret-handling warning (2026-12-06)

- `save` now warns when a scene contains plaintext SNMPv3/IPsec credentials;
  SECURITY.md documents the plaintext-scene caveat.

---

## Phase 193 — CTest scenario gate (2026-12-06)

- Added a Unix CTest `scenarios` test that runs the parallel scenario suite,
  so the CMake CI job exercises the same acceptance path as `make test`.

---

## Phase 194 — Parallel make test (2026-12-06)

- `make test` now runs the parallel scenario suite (`JOBS=N` supported),
  removing the duplicate sequential scenario pass.

---

## Phase 195 — Shared PIM Bootstrap codec (2026-12-06)

- Moved PIM Bootstrap payload encode/decode into `PimRpUtil` with IPv4/IPv6
  address traits; RouterPim/RouterPim6 now share the wire format.
- Added Bootstrap codec unit coverage; 1270 unit checks pass.

---

## Phase 196 — Redacted scene saving (2026-12-06)

- Added `save <file> redact`, replacing SNMPv3/IPsec credentials with
  REDACTED for sharing; plaintext-save warning remains.

---

## Phase 197 — 0.1.0 release gate (2026-12-06)

- Full release verification: 1270 unit checks, 237 Linux and 215 Windows
  scenarios, coverage 81.6% (20105/24646, floor 78%), fuzz 200k, soak, perf,
  pcap corpus/conformance, and Linux/Windows archive checksum verification.

---

## Phase 198 — Engineering closure (2026-12-06)

- CMake presets export `compile_commands.json` for clang-tidy/local tooling.
- Closed remaining engineering options with documented decisions: keep layer
  directories (no `src/` move), advisory clang-tidy, no event pool absent a
  workload that needs it.

---

## Phase 199 — Windows setup installer (2026-12-06)

- Added `packaging/build-installer.ps1` and a self-contained WinForms setup with
  license/notice acceptance, install-folder picker, optional per-user PATH
  update, uninstall registration, and `--silent <dir>` mode.
- Verified silent install, installed `ysn --version`, and uninstall script.

---

## Phase 200 — ysn rename and data ISO (2026-12-06)

- Renamed the executable/command `netsim` -> `ysn` (`ysn.exe`) across Make,
  CMake, Windows build, tests, docs, packaging, and the installer; the
  product/package name remains yanas net.
- Added `packaging/build-iso.ps1` (IMAPI2 data ISO) and verified the ISO is
  non-bootable, contains installer/portable/source/docs/checksums, and the
  renamed installer installs and uninstalls `ysn.exe` correctly.

---

## Phase 201 — Docker, CI action, adoption docs (2026-12-06)

- Added Dockerfile/compose, a composite GitHub Action, and a GHCR publishing
  workflow; documented Docker/CI, positioning/comparison, and support options.

---

## Phase 202 — Deterministic state digest and golden tests (2026-12-06)

- Added `--digest` and `--expect-digest <hex>` hashing the canonical final
  state JSON; verified identical digests on Linux and Windows.
- Added `tests/golden/corpus.txt`, `tests/golden.sh`, `tests/golden.ps1`,
  `make golden`, CMake CTest golden, and Windows CI golden step.

---

## Phase 203 — ASCII topology tree (2026-12-06)

- Added `draw [root]`/`tree`/`topology`, an ASCII device/link tree with
  interface addresses and cycle marking; added `tests/draw.txt`.

---

## Phase 204 — One-command report (2026-12-06)

- Added `--report` and the `report` command: ASCII topology, protocol inventory,
  route/neighbor/group counts, and the deterministic digest in one screen.
- Added `tests/report.txt`; 192 scenarios, Linux 239 and Windows 217 pass.

---

## Phase 205 — Project init scaffolding (2026-12-06)

- Added `ysn init [dir]` with `basic`/`ospf6`/`multicast` templates,
  README/.gitignore/.ysn-project files, and `--force` overwrite control.
- Added Scaffold unit coverage; 1276 unit checks pass.

---

## Phase 206 — Topology linting (2026-12-06)

- Added `LintTopology` and `--check`/`check`/`lint`/`--strict`: duplicate
  IP/MAC detection, dead ports, gateway/subnet checks, unreachable route
  next hops, protocol-without-neighbor warnings, and disconnected components.
- Added `tests/lint.txt`; 193 scenarios, Linux 240 and Windows 218 pass.

---

## Phase 207 — Deterministic event trace (2026-12-06)

- Engine trace callback now includes event sequence; added `--trace <file>`
  writing JSONL (time, seq, event) for debugging and CI evidence.

---

## Phase 208 — Trace golden verification (2026-12-06)

- Trace files now open in binary mode; Linux and Windows produce identical
  JSONL event traces for the same scenario.
- Added `tests/golden/traces.txt`, `tests/golden/trace.sh`, and
  `tests/golden/trace.ps1`; `make golden`/CI verify state and trace hashes.

---

## Phase 209 — Event queue internals (2026-12-06)

- Replaced the priority_queue wrapper with a vector-backed binary heap:
  safe Pop move-out, no const_cast, explicit Reserve/SiftUp/SiftDown.
- Added equal-time sequence ordering and empty-queue coverage; 1283 unit checks.

---

## Phase 210 — Parallel CLI batch execution (2026-12-06)

- Added `ysn --jobs N file1 file2...`: runs scenarios in parallel child
  processes, captures output, prints in input order, and fails the batch if any
  child fails. Verified on Linux and Windows.

---

## Phase 211 — P1 quality pass (2026-12-06)

- Replaced the broad clang-tidy profile with focused high-value checks and
  warnings-as-errors; the CI tidy job is now blocking.
- Fixed the remaining clang-tidy findings in TopoCommand.
- Extended fuzz parsing to SnmpV3/PIM/PIM6/IPsecAH/VRRP6 and added a
  deterministic malformed-input unit sweep plus Lint coverage (1297 unit checks).
- Added UX/CLI smoke and a broad command smoke test, parser malformed sweeps,
  Lint/Pcap edge tests; coverage is now 82.4% (20774/25222). Target 85% remains.
- Fixed an exception-safety bug in the test Capture helper (stdout rdbuf could
  be left dangling); 1297 unit checks pass.
- Coverage target remains 85%; the current standard measurement is 81.6%.

## Phase 212 — Coverage gate at 85% (2026-12-09)

- Coverage now counts project `.cpp` files only and drops duplicate gcov `File`
  entries caused by headers being re-emitted for every object; headers were
  inflating the denominator with uninstrumentable template lines.
- Added link-impairment tests (`SetLoss`/`SetDup`/`SetJitter`/`SetMtu`/`SetUp`/
  `ClearImpair` plus loss and duplication paths), drop-reason name coverage, and
  command-smoke coverage for generator/parser error paths, export, pcap, and
  save/load.
- Added CLI branches to the coverage run: batch with one file, digest mismatch,
  unknown option, missing file, invalid job count, interactive input, and
  `--no-lua`.
- Coverage is now 85.4% (20680/24225 project lines); the default gate is 85%
  and `make coverage-fast` uses a 84% floor. Unit checks: 1333.
- Final gate: 241 Linux / 219 Windows scenarios, golden state/trace 4/4 each,
  fuzz 200k clean, clang-tidy clean, pcap conformance, soak, and perf
  (9.7M events/s, floor 200k) all pass; Windows CTest 1/1.

## Phase 213 — Final performance pass (2026-12-09)

- Removed per-frame `shared_ptr` copies in the `OnFrame`/`Send`/`Transmit`/
  `Emit`/`Flood` paths by taking `const FramePtr &`; the frame is consumed
  synchronously, so no ownership transfer was required.
- Pre-sized PIM/PIM6 Bootstrap payload vectors and removed a temporary string
  concatenation in the Windows batch command builder.
- Tightened `JsonConfig` JSON value storage (`uint8_t` tag) and command string
  assembly; `clang-tidy -checks='-*,performance-*'` is clean.
- Re-verified: 1333 unit checks, 241 Linux / 219 Windows scenarios, golden
  state/trace, fuzz 200k, focused tidy, coverage 85.4% (20680/24225).

## Phase 214 — 0.1.0 IPv6 and DHCPv6 completeness (2026-12-10)

- IPv6 fragmentation/reassembly is now end-to-end: source hosts emit RFC 8200
  fragment headers, routers forward fragments instead of reassembling, oversized
  egress packets return ICMPv6 Packet Too Big, and endpoints reassemble with
  bounded buffers while caching the reported path MTU.
- Added general IPv6 unicast forwarding for non-ICMP traffic (UDP and fragment
  headers), so IPv6 UDP and large datagrams traverse routers.
- Added a DHCPv6 relay agent (`dhcp6-relay`) with Relay-Forward/Relay-Reply,
  Interface-ID/client link-layer options, IA_NA and IA_PD forwarding, and
  bounded pending state with expiry.
- New scenarios: `ipv6_fragment`, `ipv6_pmtu`, `dhcp6_relay`, `dhcp6_pd_relay`;
  unit tests cover the fragment codec/reassembly and relay message codec.
- Added `ping6 ... [payload-bytes]` and a 56-byte ICMPv6 echo payload.
- Final verification: 1368 unit checks; 245 Linux / 223 Windows scenarios;
  golden state/trace 4/4 on both platforms; CMake/CTest 1/1; fuzz 200k clean;
  focused and performance clang-tidy clean; pcap/soak/perf pass (11.05M
  events/s, floor 200k); coverage 85.4% (21069/24669, floor 85%).
- A clean copy of the tree (no build/dist artifacts) builds and passes the
  Linux scenario and golden suites. Silent installer install/uninstall and ISO
  mount/install were exercised successfully on Windows.

---

## Phase 215 — Code signing preparation (2026-12-10)

- Added a truthful signing-status document (`CODE_SIGNING.md`) and linked the
  0.1.0 unsigned status from the README and release notes.
- Added inactive SignPath artifact configurations for a possible future
  `ysn.exe`/installer signing setup, plus a dormant GitHub Actions workflow.
  No account was created and no application was submitted.
- Added PE metadata to the C# installer (product, company, versions), which is
  useful regardless of whether signing is enabled later.
- The 0.1.0 packages are unsigned; signing is deferred to 1.0.0.

---

## Phase 216 — Interactive line editor UX (2026-12-10)

- Replaced the single-line `\r\x1b[K` redraw with a terminal-width-aware
  horizontal input window that never writes beyond the terminal line, never
  moves the cursor up, and never clears below the input. This keeps history
  context intact and avoids wrapped-line cursor jumps.
- Parsed complete ANSI CSI/SS3 sequences on Unix so Ctrl/Alt/Shift+arrow,
  Home/End, Delete and Page keys cannot leak bytes such as `;5D` into the
  command buffer.
- Added word navigation and deletion (Ctrl/Alt+Left/Right, Ctrl+W,
  Ctrl+Backspace), Ctrl+L screen clear, Ctrl+P/N history, and draft restoration
  when moving past the newest history entry.
- Completion output now redraws the input cleanly below its candidate list.
- Added an interactive key hint and documented terminal scrollback behavior.

## Phase 217 — Start 0.2.0 development branch (2026-12-13)

- Created `release/0.1.0` at the 0.1.0 beta commit and `v0.1.0-beta` tag, so the
  released version remains frozen and reproducible.
- Created `0.2.0` as the development branch; the GitHub `main` branch remains
  the 0.1.0 release until the 0.2.0 line is ready.
- Bumped `VERSION` and Windows PE metadata to 0.2.0.
- 0.2.0 scope: simulator foundation first — scale/performance, queue and buffer
  models, fault injection, traffic matrices, observability, and experiment
  tooling. Data-center-specific topologies and ECMP/PFC/RoCE remain deferred.

---

## Phase 218 — Command catalog (2026-12-13)

- Added `topo/CommandCatalog.{hpp,cpp}` as the single source for 256 command
  names/usages, including aliases used by completion.
- CommandRunner help, prefix help, search, and command suggestions now read the
  catalog; the interactive completer no longer carries a second command list.
- Added catalog unit coverage (unique names, lookup, prefix completion).
- Verified: 1908 unit checks, Linux scenarios/golden, Windows 223 scenarios.

---

## Phase 219 — Typed topology/experiment spec (2026-12-14)

- Added `topo/ExperimentSpec.{hpp,cpp}` with typed `DeviceSpec`, `PortSpec`,
  `LinkSpec`, `SwitchSpec`, `RouteSpec`, and `ExperimentSpec`;
  `AppendTopologyCommands` is the single serializer for the topology prefix.
- `ParseConfigJson` now parses devices/ports/links/STP/routes/routes6 into
  `ExperimentSpec` and emits the same commands through the typed serializer,
  removing duplicated string assembly for the topology/switch/routing portions.
- Added spec serialization unit coverage. Verified 1921 unit checks, Linux
  scenarios/golden, Windows 223 scenarios.

---

## Phase 220 — Per-port queue foundation (2026-12-15)

- Added per-port egress FIFO queue state and drain scheduling to `Port`:
  configurable service rate, packet/byte capacity, ECN marking threshold,
  queue drops, depth/byte/ECN counters and drain events driven by the
  deterministic scheduler.
- Added `port-queue <dev:idx> on <pps> <packets> [bytes] [ecn-bytes] | off` and
  `queue-status <dev:idx>`; defaults remain disabled for backward compatibility.
- Added unit tests (capacity, bytes, ECN) and `tests/port_queue` scenario;
  verified 1949 unit checks and Linux/Windows scenarios.

---

## Phase 221 — Deterministic UDP flow and sink (2026-12-15)

- Added deterministic UDP flow scheduling to `EndDevice`: fixed count/size/interval
  packets via scheduler event, with stop and status commands.
- Added counters-only UDP sink (`udp-sink`/`udp-sink-status`) so large traffic
  experiments do not print every datagram.
- Added `udp-flow`, `udp-flow-stop`, `udp-flow-status`; unit and scenario tests.
  Verified 1971 unit checks, Linux/golden and Windows 225 scenarios.

---

## Phase 222 — Queue latency metrics (2026-12-15)

- Port queue entries now carry enqueue timestamps; drains record per-packet
  queueing delay into `queueDelaySum` and `queueDelayMax`.
- `queue-status` reports `delay_sum`/`delay_max`; updated queue unit/scenario
  checks. Verified 1975 unit checks.

---

## Phase 223 — Queue configuration in typed spec and JSON (2026-12-16)

- Added `QueueSpec` to `ExperimentSpec`; `AppendTopologyCommands` serializes
  `port-queue` configuration with packet/byte capacity and ECN threshold.
- JSON `portQueues` is parsed into the typed spec and written back by
  `SaveTopologyJson`, enabling queue configurations to round-trip.
- Added unit coverage for queue serialization and JSON save/parse round-trip.
  Verified 1977 unit checks, Linux/golden and Windows 225 scenarios.

---

## Phase 224 — Nanosecond time base (2026-12-17)

- Added `core/TimeUnits.hpp` (header-only): `kNano/kMicro/kMilli/kSecond`,
  `Nanos/Micros/Millis/Seconds`, `ParseDuration` (bare number = nanoseconds,
  suffix `ns|us|ms|s`), `ParseSecondsOrSuffixed` (bare number = seconds) and
  `FormatDuration`.
- The engine tick is now one nanosecond. The 19 device/netstack time constants
  and the bare time literals at scheduling call sites (LLDP 30 s, BGP
  keepalive/reconnect 30 s, PIM 60 s, LACP 1 s, QoS shaping 1 s, RIP trigger
  1 s, port-queue drain 1 s) are expressed through `Seconds()`.
- Wire-valued protocol fields keep their seconds form: OSPF/OSPFv3 hello and
  dead intervals (`kOspfHelloSeconds`/`kOspfDeadSeconds`), VRRP advert interval
  and master-down (`kAdvertIntervalSec`/`kMasterDownSec`), LSA age steps, TCP
  timestamp clock (milliseconds) and SYN-cookie bucket (`now / Seconds(30)`).
- `now` arithmetic that assumed "ticks are seconds" was converted: ARP/ND/LLDP
  expiry, DHCP lease and offer timers, switch DHCP snooping bindings, DNS
  secondary/SOA/cache-expiry timers, DNS TSIG time-signed, SNMPv3 engine time,
  QoS and storm-control token buckets, BGP hold timer, LACP timeout.
- Scenario-facing time arguments keep their previous meaning: `run`/`wait`
  bare numbers are seconds, `connect ... [delay]` and `set-link ... jitter`
  bare numbers are seconds (default 1 s) with `ns|us|ms|s` suffixes available;
  Lua `run(seconds)` and `topo.connect(..., delay)` behave the same. Typed-spec
  link delays serialize as `<ns>ns` so save/load round-trips exactly.
- pcap timestamps now convert ticks to seconds/microseconds.
- Recomputed the 4 golden state digests, the golden trace hashes and the 8
  scenario `.want` files that assert raw `time=` / `delay_sum=` / `interval=`
  values.
- Verified: 2009 unit checks, 214 Windows scenarios, golden state 4/4, golden
  trace 4/4, Go tool tests.

---

## Phase 225 — Link rate and wire serialization (2026-12-17)

- `Link` gained `rateBps` (default 10 Gbps, `0` = unlimited), per-direction
  wire occupancy (`busyUntil[2]`, full duplex) and `SerializationTicks()`:
  wire bytes = 8 (preamble/SFD) + 14 (header) + payload + 4 (802.1Q tag)
  + 4 (FCS), serialization = bits x 1e9 / rate (1500 B at 10G = 1220 ns,
  at 100G = 122 ns, at 400G = 30 ns).
- `Link::Transmit` now starts a frame at `max(now, busyUntil[dir])`, advances
  the busy axis by the serialization time and schedules delivery at
  `start + serialization + propagation + jitter`. With `rateBps == 0` the
  previous immediate-transmit behaviour is unchanged.
- New command `set-link <dev:idx> rate <bps|10g|25g|100g|400g>` (catalog,
  usage and error text updated); typed spec gained `LinkSpec.rateBps`, JSON
  `links[].rate` round-trips it, and `AppendTopologyCommands` emits
  `set-link ... rate` only when the rate differs from the default.
- Scenario timing fixes caused by the new sub-microsecond serialization:
  `dhcp_release` waits one second after the release before the next client
  binds (the smaller DISCOVER frame now overtakes the RELEASE), `qos_shape`
  samples one second later, and the PIM reload scenarios wait one more join
  propagation second.
- Recomputed the ping `time=` values in 8 `.want` files and the golden state
  and trace hashes.
- Added `TestLinkRate` (rate math at 10G/25G/100G/400G, VLAN-tagged size,
  busy-axis serialisation, full-duplex independence, unlimited rate) and the
  `link_rate` scenario (10G vs 100G ping RTT 86 ns vs 8 ns).
- Verified: 2020 unit checks, 215 Windows scenarios, golden state 4/4, golden
  trace 4/4.

---

## Phase 226 — Byte-served port queue (2026-12-17)

- The port egress queue no longer has its own packet rate: the service rate is
  the link rate. `Port::SetPortQueue(on, capacityPackets, capacityBytes,
  ecnThreshold)` replaces the pps argument with an on/off switch, and
  `QueueSpec`/JSON `portQueues` drop the `pps` field.
- `Port::ScheduleQueueDrain` now waits for the link's free time
  (`Link::FreeAt(port)`) instead of a one-second tick; `Port::DrainQueue`
  transmits while the wire is free, clears the queue byte counter per frame,
  records the queuing delay and re-arms against the busy axis, so frames are
  released back-to-back at exactly the serialization pace.
- `port-queue <dev:idx> on <bytes> [packets] [mgmt tail-drop] [ecn <bytes>]
  [ecn-mode threshold] | off` replaces the old `<pps> <packets> [bytes]
  [ecn-bytes]` syntax; `queue-status` reports enabled/capacity/capbytes plus
  the existing counters and the ECN threshold. `red`/`wred` and `red-prob`
  values are rejected for now.
- `queue-status` output and the `port_queue` scenario `.want` were updated for
  the new grammar and byte-driven timings (queue delay 45 ns per 57-byte wire
  frame at 10G); `TestPortQueue` now expects the link-rate drain (36 ns for a
  46-byte wire frame).
- Verified: 2020 unit checks, 215 Windows scenarios, golden state 4/4, golden
  trace 4/4.

---

## Phase 227 — Queue management: RED, WRED and ECN marking probabilities (2026-12-17)

- `Port` gained an active-queue-management state: `queueMgmt`
  (tail-drop/red/wred), an EWMA queue size (`queueAvgBytes`, weight 1/16,
  reset when the queue empties), a `QueueRedProfile{minBytes, maxBytes, maxP}`,
  per-DSCP WRED profiles, a fixed-seed `mt19937` seeded from the port MAC and
  a `queueRedDrops` counter.
- Enqueue now runs the AQM decision before the ECN threshold path: the RED
  probability is 0 below `minBytes`, ramps linearly to `maxP` at `maxBytes`
  and is 1.0 at or above `maxBytes`; WRED picks the profile matching the frame
  DSCP (IPv4 header / IPv6 traffic class) and falls back to the plain RED
  profile. The draw is deterministic for a given scene.
- `ecn-mode red-prob` turns the RED draw into CE marking for ECT traffic and
  keeps dropping for non-ECT traffic; the previous `threshold` mode is
  unchanged.
- `port-queue` accepts `mgmt tail-drop|red|wred` and `ecn-mode
  threshold|red-prob`, plus `port-queue <dev:idx> red <q> <min> <max> <max-p> |
  clear` and `port-queue <dev:idx> wred <q> <dscp> <min> <max> <max-p> | clear`
  (queue index must be 0 until the multi-queue step).
- `udp-send` gained an `ecn <n>` option (and `SendUdp` an `ecn` parameter) so
  scenarios can generate ECT traffic.
- `queue-status` now reports mgmt, ecn mode, avg, RED thresholds/max-p and RED
  drops alongside the existing counters.
- Tests: `TestQueueAqm` (below/inside/above thresholds, deterministic repeat,
  ECN marking vs dropping, WRED per-DSCP selection) plus the `queue_red`,
  `queue_wred` and `queue_ecn` scenarios.
- Verified: 2032 unit checks, 218 Windows scenarios, golden state 4/4, golden
  trace 4/4.

---

## Phase 228 — Multi-queue ports: SP/WRR scheduling and DSCP/PCP classification (2026-12-17)

- `Port` now owns a vector of `PortQueue` entries (up to 8) instead of a single
  FIFO; each queue carries its own capacity, ECN threshold/mode, management
  algorithm, RED/WRED profiles, EWMA average, seeded RNG, counters and delays.
  `EnsureQueue`/`ConfigurePortQueue` create and configure a queue on demand,
  seeding each queue RNG from the port MAC and the queue index.
- Classification: `queueClassByDscp` / `queueClassByPcp` maps (PCP first for
  tagged frames, then DSCP) select the egress queue, defaulting to queue 0.
- Scheduling: `queueSched` selects strict priority (highest non-empty queue, the
  default) or weighted round robin; WRR charges each visit a quantum of
  weight x 1500 bytes and advances the cursor when the credit runs out.
- Commands: `port-queue <dev:idx> prio <q> on ...`, `port-sched <dev:idx>
  sp | wrr <w0> [w1 ...]`, `port-class <dev:idx> <dscp> <q> | pcp <pcp> <q> |
  clear`; `red`/`wred` now take the queue index instead of requiring 0;
  `queue-status` prints one header plus a line per queue.
- JSON `portQueues` entries and `QueueSpec` gained `queue`, `mgmt`, `ecnMode`
  and the RED profile so the whole port queue configuration round-trips.
- Tests: `TestQueueSched` (per-queue classification, SP ordering, WRR credit
  and drain), regenerated `port_queue`/`queue_red`/`queue_wred`/`queue_ecn`
  `.want` files and new `queue_priority_sp` / `queue_wrr` scenarios.
- Verified: 2048 unit checks, 220 Windows scenarios, golden state 4/4, golden
  trace 4/4.

---

## Phase 229 — Switch fabric delay/speedup and NIC rate (2026-12-17)

- `Switch` gained `fabricDelay` (per-frame forwarding delay, 0 = cut-through)
  and `fabricSpeedup` (0 = non-blocking; otherwise the internal fabric serves
  at speedup x the egress link rate through a switch-wide busy axis).
  `Emit` now applies the fabric delay (and the fabric serialization wait) by
  scheduling a `switch-fabric` event that runs the previous logic as `EmitNow`.
- `Device` gained a virtual `EgressRateLimit()` (default 0); `EndDevice`
  returns its new `nicRateBps` cap. `Link` uses the larger of the link
  serialization and the NIC serialization so an attached NIC rate throttles the
  sender's wire occupancy (and therefore its port queue pacing).
- New commands `switch-delay <switch> <duration>`, `switch-speedup <switch>
  <ratio>` and `set-nic <device> rate <bps|10g|25g|100g|400g>` (catalog
  updated).
- Tests: `TestSwitchFabric` (fabric delay adds 2x its value to a ping RTT,
  speedup below 1 slows forwarding, NIC cap slows egress), plus the
  `switch_delay` (172 ns -> 2172 ns) and `nic_rate` (86 ns -> 4363 ns)
  scenarios.
- Verified: 2059 unit checks, 222 Windows scenarios, golden state 4/4, golden
  trace 4/4.

---

## Phase 230 — Hardware fault model (2026-12-17)

- `Port` gained hard-failure state (`portDown`, `deviceDown`); a failed port
  drops every frame it tries to send or receive under the new
  `DropReason::PortDown` / `DropReason::DeviceDown` counters and notifies its
  owner through the existing `OnLinkDown`/`OnLinkUp` hooks so STP, LACP and
  the MAC table react the same way they do for a link flap.
- Commands: `set-port <dev:idx> down|up`, `set-device <name> down|up`,
  `fault at <time> <dev:idx|device> down|up` (a `fault-at` event scheduled on
  the engine clock; the time accepts duration suffixes), `fault list`,
  `fault clear` (cancels the scheduled events), and `fault-stats <device>`.
- Probabilistic failure: `set-port <dev:idx> mtbf <seconds> [mttr <seconds>]`
  samples an exponential inter-arrival time from a per-port fixed-seed RNG,
  takes the port down, and (with MTTR) brings it back and resamples; `mtbf 0`
  stops the timer. Counters `faultInjected` / `faultRandom` / `faultRecovered`
  are reported by `fault-stats`.
- `Topology` keeps the scheduled `faults` list (cleared with the scene).
- Tests: `TestFaultModel` (port down/up, device down/up, drop reasons, MTBF
  failure and recovery) plus the `port_down`, `device_down`, `fault_at` and
  `mtbf_failover` scenarios.
- Verified: 2078 unit checks, 226 Windows scenarios, golden state 4/4, golden
  trace 4/4.

---

## Phase 231 — Hardware state in scenes, snapshots and the typed spec (2026-12-17)

- JSON scenes now carry `switchHw` (fabric delay/speedup), `nicRates`,
  `queueSched` (WRR weights), `queueClasses` (DSCP/PCP to queue) and `faults`
  (timed fault schedule); parsing them back emits `switch-delay`,
  `switch-speedup`, `set-nic`, `port-sched`, `port-class` and `fault at <ns>ns`
  commands so a saved scene restores the full hardware configuration.
- The per-port queue block gained `queue`, `mgmt`, `ecnMode`, `redMin`,
  `redMax` and `redMaxP` (queue index included), and `QueueSpec` mirror
  fields; `LinkSpec.rateBps`, `SwitchSpec.fabricDelay/fabricSpeedup` and
  `PortSpec.nicRateBps` extend the typed spec and serialize to the matching
  commands.
- The `state` JSON snapshot now reports link `rate`, per-port `nicRate`,
  `portDown`/`deviceDown`, queue count/enabled/drop total, switch
  `fabricDelay`/`fabricSpeedup` and the scheduled fault count; golden state
  digests were recomputed.
- Added the `hw_persist` scenario (save/load round-trip of link rate, switch
  hardware, NIC rate, two queues with RED, WRR scheduling, DSCP classing and a
  timed fault) and added its generated file to the test-runner cleanup list.
- Verified: 2078 unit checks, 227 Windows scenarios, golden state 4/4, golden
  trace 4/4.

---

## Phase 232 — Hardware documentation and the 0.2.0 gate (2026-12-17)

- README gained a "Hardware modeling (0.2.0)" section (time base, link rate and
  serialization, port queues/RED/WRED/ECN, multi-queue scheduling and
  classification, switch fabric and NIC, fault model, persistence) and a table
  of contents entry; CHANGELOG lists the whole 0.2.0 hardware line; the user
  guide gained a hardware-modeling chapter with a runnable example and a
  command reference table (its example was executed to confirm the output).
- Corrected the scenario counts recorded in phases 224-231: the suite runs
  214 scenarios at the 0.2.0 baseline and 227 after this phase (the earlier
  notes over-counted).
- Final gate on the official artifact (`win\build.ps1` -> `ysn.exe`):
  2078 unit checks / 0 failed, 227 scenarios PASS (parallel and serial
  runners), golden state 4/4, golden trace 4/4, `go test ./...` clean.
- Still open for a later release (0.3.0): DCN workload generation, metric
  aggregation, topology generators with equal-budget comparison, ECMP,
  PFC/DCQCN/RoCE, and the Linux-only parts of `make check` (coverage/soak/perf)
  which this Windows workstation cannot run without WSL.

---

## Phase 233 — Hot-path pass (refactor/perf round, Step P) (2026-12-17)

- `Port::QueueClassFor` became `Port::QueueClassIndex(frame, dscp)` and the
  classification tables are no longer `std::map`: `PortClassTable` holds
  `std::array<int8_t,64> dscp` / `std::array<int8_t,8> pcp` (filled with -1,
  plus an `any` flag) so classification is one indexed load instead of an
  ordered-map lookup, and the DSCP is parsed at most once per frame and reused
  for the WRED profile lookup (a `0xFF` sentinel marks "not parsed").
- The NIC cap is cached on the port (`Port::nicRateBps`); `set-nic` goes
  through the new `EndDevice::SetNicRate`, which propagates to existing ports,
  and `Topology::AddPort` seeds new ports from `Device::EgressRateLimit()`, so
  `Link::Transmit` reads a plain field instead of making a virtual call per
  frame. `state` JSON reports the cached value.
- Tried and **rejected**: draining the port queue inline when the wire is free
  (to remove the per-frame `PortQueueEvent` allocation). It changes the model —
  a same-timestamp burst no longer piles up in the queue — and the unit tests
  caught it immediately (16 failures). The event-based drain is kept.
- Measured (min of 3 runs, same machine, cmake build):

  | Case | before | after |
  | --- | --- | --- |
  | `bench 500000` | 7.32M events/s | 7.52M events/s |
  | load, no queue (2000 frames) | 34.5 ms | 33.0 ms |
  | load, one queue | 40.4 ms | 38.0 ms |
  | load, two queues + WRR + DSCP class | 41.9 ms | 40.7 ms |

  Expectation for the remaining work: the structural steps (module split,
  `Port` field grouping, unit split) are for maintainability; the algorithmic
  win already landed here is the dispatch change planned in Step T (up to 229
  string compares per command becomes one hash lookup).
- Verified: 2083 unit checks, 227 Windows scenarios, golden state 4/4, golden
  trace 4/4.

---

## Phase 234 — TopoCommand split into command modules with a dispatch table (2026-12-17)

- `topo/TopoCommand.cpp` went from one 5300-line `ExecuteCommand` with 229
  `if/else if (cmd == …)` branches to a dispatcher: a function-local static
  `std::unordered_map<std::string, TopoCmdHandler>` built once from five
  registration functions, so command lookup is one hash instead of up to 229
  string compares. Unknown commands still throw `unknown command '<name>'`.
- Handlers moved verbatim (bodies unchanged apart from `cmd` → `t[0]` and the
  `[[maybe_unused]]` parameter annotation) into per-topic modules:
  `topo/CmdCore.cpp` (25 names: topology, addressing, queries, export/map/
  generate), `topo/CmdL2.cpp` (25: VLAN/STP/SPAN/LLDP/LACP/port security/
  storm/snooping), `topo/CmdL3.cpp` (85: routes, ping/traceroute, RA/SLAAC,
  VRRP/PBR/mroute/PIM/VRF/RIP/OSPF/OSPFv6/BGP/ACL/NAT), `topo/CmdServices.cpp`
  (86: SNMP/DHCP/DHCPv6/DNS/TCP/UDP/multicast sources/QoS),
  `topo/CmdHardware.cpp` (12: the 0.2.0 hardware model).
- Shared parsers/formatters moved out of the old anonymous namespace into
  `topo/TopoCmdHelpers.cpp` behind `topo/TopoCommandInternal.hpp`
  (`TopoCmdEntry`, the five `RegisterTopo*Commands`, `ParsePortRef`,
  `ParseLinkRate`, `MakeMac`, `GenerateTree`, `ParseIpPrefix`, the name
  formatters and `FaultAtEvent`).
- Registry check: all 229 branch names are registered plus the four extra names
  that used to live in merged `cmd == "a" || cmd == "b"` branches
  (`set-stp-bpdu-guard`, `snmp-location`, `igmp-leave`, `join-group6`).
- Verified: 2083 unit checks, 227 Windows scenarios, golden state 4/4, golden
  trace 4/4 — all unchanged.

---

## Phase 235 — Port fields grouped into named sub-structs (2026-12-17)

- The 118 flat `Port` fields are grouped into eight value structs:
  `Counters` (rx/tx/drop/dropByReason), `Qos` (mark, tokens, remark, shape,
  priority), `QueueSet` (enabled, list of `PortQueue`, sched, weights, WRR
  cursor/credit, `ClassTable`, drain flag), `Stp`, `Security`, `Storm`, `Lacp`
  and `Fault` (down/deviceDown, MTBF/MTTR, RNG, counters). Top-level `Port`
  now holds 23 fields; everything else is `p->stp.state`, `p->queue.list[i]`,
  `p->lacp.key`, `p->counters.rx`, `p->qos.mark`, … (~610 call sites rewritten
  mechanically across device/, link/, topo/ and the unit tests; the two legacy
  sources were updated for consistency though they are not part of the build).
- `Port::ClassTable` (DSCP/PCP → queue) now lives in `queue.classes`, and
  `Port::CountDrop` writes `counters.drop` / `counters.dropByReason`.
- Behaviour is unchanged: 2083 unit checks, 227 Windows scenarios, golden
  state 4/4, golden trace 4/4.

---

## Phase 236 — unit_tests split by topic (2026-12-17)

- `tests/unit/unit_tests.cpp` (5634 lines, one translation unit) became:
  `unit_tests.hpp` (CHECK harness, `g_pass`/`g_fail` as inline variables,
  `Capture`/`TmpPath` helpers and every helper type the tests share, all
  `inline` so each TU may include it), `unit_main.cpp` (entry point),
  `unit_core.cpp` (36 tests: values, packets, checksums, hashes, time units),
  `unit_engine.cpp` (15: engine, topology builder, command runner/smoke,
  catalog, lint, export, scaffold), `unit_hardware.cpp` (10: port queues, AQM,
  scheduling, fault model, switch fabric, link rate/impair), `unit_routing.cpp`
  (32: OSPF/OSPFv6, PIM/PIMv6, BGP, RIP, VRRP, LLDP, LACP, SNMP, ACL, IPsec),
  `unit_netstack.cpp` (33: TCP suite, DNS, DHCP/DHCPv6, SNMPv3).
- `CMakeLists.txt` globs `tests/unit/*.cpp` (`CONFIGURE_DEPENDS`) and the
  Makefile uses `$(wildcard tests/unit/*.cpp)` instead of the single file.
- Test order inside a group follows the original `main()` order; duplicate
  calls (`TestPortQueue`, `TestUdpFlow`, `TestDropReasons`) are kept, so the
  suite still reports 2083 passed / 0 failed, `-Wall -Wextra` clean.

---

## Phase 237 — JsonConfig hardware sections share two helpers (2026-12-17)

- Added `JsonArray` (writer: `arr.Item() << …` handles the comma) and
  `ForEachJsonEntry(root, key, fn)` (reader: type-checked array iteration) to
  the JsonConfig internals; the six 0.2.0 sections (`switchHw`, `nicRates`,
  `queueSched`, `queueClasses`, `faults`) now use them instead of repeating the
  `first`-flag skeleton. Emitted JSON is byte-identical (scene round-trip test
  and the tracked `.yn` artifacts are unchanged).
- Verified: 2083 unit checks, 227 Windows scenarios, golden state 4/4, golden
  trace 4/4.

---

## Phase 238 — Fault model depth: repeating faults, flaps, device MTBF (2026-12-17)

- `fault every <period> <target> down|up [<count>]` schedules a
  `FaultRepeatEvent` that re-arms itself every `period` (duration syntax, bare
  = ns) and stops after `<count>` firings (0 = unlimited).
- `fault flap <dev:idx> <down> <up>` alternates an up/down bounce through
  `FaultFlapEvent` (first event fires after `<up>`), counting each transition
  as injected/recovered.
- `set-device <name> mtbf <seconds> [mttr <seconds>]` runs the exponential
  MTBF sampling with `Port::Fault::deviceWide`, so the sampled failure takes
  the whole device down (`SetDeviceDown`) instead of one port.
- Cancellation moved from a raw `Event*` to a shared `FaultCancel` token that
  every one-shot/repeat/flap event checks; `fault clear` flips it and drops the
  list. `fault list` prints the original line for `at` entries and
  `kind/period/count` for the repeating ones; scenes persist/replay the new
  kinds through the `faults` section.
- New unit test `TestFaultRepeat` (16 checks) drives every/flap/clear/device
  MTBF end to end. Verified: 2099 unit checks, 227 Windows scenarios.

---

## Phase 239 — Link/port metrics: utilisation, per-queue served/avg delay (2026-12-17)

- `Link` accumulates per direction `busyTicks` (serialisation time), `frames`,
  `bytes` and `drops`; `Transmit` updates them per frame and counts the
  link-down / loss / MTU / BER drop paths.
- New command `link-stats [<dev:idx>]` prints, per link and direction,
  `util=% frames= bytes= drops= busy=` (utilisation = busy time over elapsed
  time, so a saturated link reads ~100 %).
- `Port::PortQueue` gained a `served` counter; `queue-status` now ends each
  queue line with `served=… avg-delay=…` (delaySum / served).
- `state` JSON reports the four link counters per port (`linkBusyNs`,
  `linkFrames`, `linkBytes`, `linkDrops`); golden state digests were recomputed
  for that, and the seven queue `.want` snapshots were regenerated for the two
  new fields — nothing else in them changed.
- New unit test `TestLinkMetrics` (14 checks). Verified: 2113 unit checks,
  227 Windows scenarios, golden state 4/4, golden trace 4/4.

---

## Phase 240 — Gentle RED and shared switch buffer pool (2026-12-17)

- Queue management keywords grow to `tail-drop | red | wred | red-gentle |
  wred-gentle` (`Port::QueueRedGentle` / `QueueWredGentle`). Gentle modes cap
  the drop probability at `maxP` instead of jumping to 1.0 once the average
  reaches `max`; the existing `red`/`wred` curves are unchanged.
- `switch-buffer <switch> <bytes>` gives a switch a byte pool shared by every
  port queue on it (`Device::TryReserveBuffer` / `ReleaseBuffer`, overridden in
  `Switch`). Enqueue reserves, dequeue and queue-flush release; when the pool
  cannot cover a frame the port drops it (`queue.drops`, `DropReason::Qos`).
  `0` switches the pool off.
- New unit test `TestGentleRedAndSharedBuffer` (7 checks) compares gentle vs
  standard drops under the same profile and drives the pool to exhaustion.
- Verified: 2123 unit checks, 227 Windows scenarios, golden state 4/4, golden
  trace 4/4.

---

## Phase 241 — Physical layer: per-link BER and FCS drops (2026-12-17)

- `set-link <dev:idx> ber <rate>` (0..1e-2, 0 = clean) sets a per-link bit
  error rate; `Link::Transmit` draws one uniform sample per frame with
  `P(error) = 1 - (1-ber)^bits` from the link's deterministic RNG, and drops
  the frame into the new `DropReason::Fcs` (name `fcs`), counting it in
  `link->drops` and `drop-stats`. `set-link … clear` resets the BER with the
  other impairments.
- New unit test `TestLinkBer` (7 checks) drives traffic over a 5e-3 BER link,
  checks `dropByReason[Fcs]`/`link->drops`, and verifies the range check.
- Verified: 2130 unit checks, 227 Windows scenarios, golden state 4/4, golden
  trace 4/4.

---

## Phase 242 — Repository language sweep and 0.2.0 push (2026-12-17)

- Rule: every file in this repository is written in English. A scan over
  `git ls-files` for CJK ideographs and fullwidth punctuation found three
  leftovers — the branch table in `README.md` and the titles of
  `docs/0.2.0-REFACTOR.md` and `docs/0.2.0-REFINE.md`. All three were
  translated; the re-scan reports zero tracked files with CJK content.
  No source, test, scenario, build or workflow file was affected.
- Verified after the edit: 2130 unit checks, 227 Windows scenarios, golden
  state 4/4, golden trace 4/4 (docs-only change, binary unchanged).
- Pushed branch `0.2.0` (22 commits ahead of `origin/0.2.0`) to
  `origin` (`https://github.com/yagma-tunita/yanas-net-dcn.git`).

---

## Phase 243 — Shared buffer pool visibility (2026-12-17)

- `queue-status <dev:idx>` now appends ` pool=<used>/<size>` when the port
  belongs to a switch that has a buffer pool configured; ports without a pool
  print exactly what they printed before, so no scenario snapshot changed.
- `state` JSON emits `bufferUsed` / `bufferBytes` per port under the same
  condition (only when the switch has a pool), so the golden state digests are
  untouched.
- `TestGentleRedAndSharedBuffer` gained two checks for the `pool=` output.
- Verified: 2132 unit checks, 227 Windows scenarios, golden state 4/4, golden
  trace 4/4.

---

## Phase 244 — Sync the 0.2.0 documentation with what is implemented (2026-12-17)

- 0.2.0 is not finished yet, so the docs were brought up to date with the
  already-implemented behaviour instead of closing the release:
  - `README.md` "Hardware modeling (0.2.0)": documents `set-link … ber` and the
    `fcs` drop reason, `mgmt red-gentle|wred-gentle`, `served=`/`avg-delay=` in
    `queue-status`, the new "Link and queue metrics" subsection (`link-stats`,
    `state` link counters), `switch-buffer` with `pool=<used>/<size>`, plus
    `fault every`, `fault flap` and `set-device … mtbf`.
  - `docs/USER_GUIDE.md` §9: command reference table gains `set-link … ber`,
    `link-stats`, `switch-buffer`, `fault every`, `fault flap`,
    `set-device … mtbf` and the gentle management keywords; the prose explains
    gentle RED, BER, `served`/`avg-delay`, `pool=` and the `state` fields; the
    runnable example was extended (and executed to confirm the output).
  - `CHANGELOG.md` 0.2.0: added the refinement, metrics and internal clean-up
    bullets; the unimplemented "experiment tooling" bullet was moved to a
    "Deferred to the next release" line.
- No source, test or scenario file changed. Verified: 2132 unit checks, 227
  Windows scenarios, golden state 4/4, golden trace 4/4.

---

## Phase 245 — IEEE 802.1Qbb priority flow control (PFC) (2026-12-17)

- New codec `core/PfcFrame.{hpp,cpp}`: payload is 2-byte opcode `0x0101`,
  2-byte priority-enable vector and 8 x 16-bit quanta (20 bytes), encoded with
  the existing `ByteIO` helpers; `TryFromBytes` rejects short payloads and a
  wrong opcode.
- `Port` gained `PfcState pfc` (`enabled`, `prioMask`, `xoffBytes`, `xonBytes`,
  `pauseTicks`, `pausedUntil[8]`, `xoffActive[8]`, `sent`, `received`) plus
  `IsPaused()` and `SendPfcPause()`. `Send` emits XOFF once a queue's bytes
  reach `xoff` and XON when it falls back to `xon`; the Pause frame is an
  ordinary link frame (EtherType `0x8808`) so it is serialized, delayed and can
  be lost like any other frame.
- `Receive` handles MAC-control frames first: each enabled priority either
  clears its pause (quanta 0) or pauses for `quanta * 512` bit times at the
  link rate. `PickQueue` skips paused queues and `DrainQueue` re-arms itself at
  the earliest pause expiry, so paused frames stay queued instead of dropping.
- New command `pfc <dev:idx> on|off | xoff <bytes> | xon <bytes> |
  pause <duration> | status`, registered in the hardware module and the
  command catalog.
- Tests: `TestPfcFrame` (unit_core, 9 checks) and `TestPfcFlow` (unit_hardware,
  14 checks: thresholds, XOFF/XON emission counters, pause applied on the peer,
  status line, no drops while paused). Verified: 2155 unit checks, 227 Windows
  scenarios, golden state 4/4, golden trace 4/4, `-Wall -Wextra` clean.

---

## Phase 246 — PFC and switch buffer persistence, queue metrics in state (2026-12-17)

- `.yn` scenes now round-trip the shared switch buffer: the `switchHw` entry
  gains `"buffer"` when a pool is configured and the reader replays
  `switch-buffer <dev> <bytes>`; without a pool the entry is byte-identical to
  before.
- New `.yn` section `"pfc"` (`port`, `xoff`, `xon`, `pause`) is written for
  every port with PFC enabled and replayed as `pfc <port> on|xoff|xon|pause`.
- `state` JSON: `queueStats` (depth, bytes, drops, redDrops, ecnMarks, served,
  delaySum, delayMax) is emitted per queue when a port has queues enabled, and
  `pfcEnabled`/`pfcSent`/`pfcReceived` are emitted for ports that have PFC
  enabled or have sent/received pause frames — so scenes without queues or PFC
  keep their previous state bytes and the golden digests stay untouched.
- New scenario `tests/pfc_pause.txt` + `.want`: switch buffer, PFC thresholds,
  `pfc … status`, `save`/`new`/`load` round-trip, `queue-status` showing
  `pool=0/4000` after the reload, `link-stats`. `tests/netsim_pfc_saved.yn` is
  gitignored like the other scene artifacts.
- Verified: 2155 unit checks, 228 Windows scenarios (was 227), golden state
  4/4, golden trace 4/4, `-Wall -Wextra` clean.

---

## Deferred work — terminal UX and Lua (2026-11-29)

- The current terminal interaction is not considered user-friendly enough.
- Do not start the UX/terminal-experience redesign until the planned enterprise
  routing/switching feature set is complete; continue feature work first.
- When that work starts, use Lua as the primary user-friendliness layer, with
  direct `.lua` APIs rather than translating scripts into command strings:
  guided setup, reusable workflow scripts, validation helpers, richer
  interactive help, and scenario templates.
- Keep the C++ data plane and protocol implementations unchanged; Lua remains
  orchestration/assistance, not packet processing.

---

## CI portability fixes (2026-11-30)

- Track `tools/ynpcap/go.mod` and `tools/ynstress/go.mod`; the Fortran `*.mod`
  ignore rule was hiding them, so clean CI checkouts could not run Go tests.
- Use `-iquote .` instead of `-I.` for project-internal includes so macOS
  case-insensitive filesystems do not resolve libc++'s `<version>` to the
  repository `VERSION` file.
- Build Windows Lua objects under `win/` and remove shell-specific directory
  creation from the normal build path; CI now drives MinGW from PowerShell with
  the MinGW bin directory on PATH.
- Replaced `Makefile.win` with `win/build.ps1`: Windows builds, Go tool builds,
  and Go tests now run entirely from PowerShell with no cmd/MSYS make recipes.
- Disable ASan leak detection on macOS (`ASAN_OPTIONS=detect_leaks=0`), which
  does not support it; Linux keeps leak detection enabled.
- Use Go 1.25 in CI; Go 1.22 test binaries on current macOS/Xcode abort with a
  missing LC_UUID load command.

---

## Validation approach (2026-11-20)

Each increment was verified with small, focused tests compiled against the
modules:

- Round-trip encode → decode for `ARP` and `IpPacket`, plus rejection of short
  and malformed buffers.
- `Ipv4Subnet` mask/broadcast/`Contains`, including `/0`, `/32`, and `/25` splits.
- MAC parsing/formatting and ordering.
- End-to-end ARP on two hosts across a link (request → reply → cache).
- Switch topology (3 hosts + 1 switch): flooding, learning, unicast forwarding,
  and MAC-table aging with the logical clock.
- `Router::IsMyIp` verified with a temporary test (a stub `OnFrame` was needed to
  satisfy the vtable). Router forwarding, the ARP pending queue, and ARP cache
  aging are implemented; overall end-to-end testing is deferred to the final
  integration phase.

## Lessons / conventions adopted

- Prefer `TryParse(...) -> bool` for untrusted text; throw only from convenience
  constructors.
- Serialize integers big-endian via a single shared codec; keep encoders and
  decoders in sync.
- Headers forward-declare types used only through pointers/references; `.cpp`
  files include the definitions they use.
- Keep interfaces const-correct (`const EthernetFrame&` everywhere it is read).
- Model time with a logical clock so simulation results are reproducible.
- A polymorphic class whose virtual override is declared but not defined links
  with `undefined reference to vtable` the moment it is instantiated; define the
  override (even as a stub) before constructing the object.
