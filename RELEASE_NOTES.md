# yanas net 0.1.0 beta

This is the first public beta of yanas net, a deterministic offline
Layer-2/Layer-3 network simulator for Linux, macOS, and Windows.

## Highlights

- Terminal-first CLI with `guide` labs, `doctor` checks, aliases, and
  command discovery.
- Switching: VLAN/802.1Q, STP/RSTP, LACP, port security, storm control,
  DHCP snooping, ARP inspection, IGMP snooping.
- Routing: static routes, PBR, VRF, RIP v2, OSPFv2, OSPFv3, BGP.
- OSPFv3: DR/BDR, Network/Link/Type 3/4/5/7 LSAs, stub/NSSA, virtual links,
  external routes/redistribution, pseudo-header checksums, and LSA aging.
- Multicast: IGMP/MLD snooping, static mroute/mroute6, PIM-SM IPv4/IPv6
  (BSR/CRP dynamic RP, Register/Stop, SPT, Assert, refresh/timeout).
- Services and security: DHCP/DHCPv6/PD, DNS, NAT/PAT, ACLs, VRRP/VRRPv3,
  LLDP, SNMPv2c/v3 (authPriv, traps), OSPFv3 IPsec AH,
  QoS, VRF, SLAAC/RA.
- Lua 5.4 scripting with direct topology, IPv6, OSPFv3, and lab helpers.
- Deterministic event engine, TCP stack with PLPMTUD and reference capture
  corpus, fuzzing, sanitizers, coverage gate, soak and performance checks.
- Make and CMake presets/CTest builds; Linux, macOS, and Windows CI.
- Release gate: 1368 unit checks, 245 Linux / 223 Windows scenarios,
  golden state/trace corpora, 200k fuzz iterations, clean clang-tidy, and
  85.4% source coverage (85% floor).

## Install

An offline data ISO (`yanas-net-0.1.0-beta.iso`) is also provided; mount it and
run the Windows installer or use the portable archives. It is not bootable.

### Linux / macOS

```sh
tar xzf yanas-net-0.1.0-beta-<platform>.tar.gz
cd yanas-net-0.1.0-beta-<platform>
./ysn
```

### Windows

Run `yanas-net-0.1.0-beta-setup.exe`, accept the license, choose an install
folder, and optionally add it to your user PATH. An uninstall entry is added to
Windows Settings > Apps. The CLI ZIP remains available for portable use.

## Verify

Each platform release includes a `SHA256SUMS-<platform>.txt` file. Verify with:

```sh
sha256sum -c SHA256SUMS-<platform>.txt
```

On macOS use `shasum -a 256 -c SHA256SUMS-<platform>.txt`.

## Quick start

```sh
./ysn
guide list
guide ospf6
doctor
```

## Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io),
certificate by [SignPath Foundation](https://signpath.org). The full policy,
team roles, privacy statement, and uninstall information are in
[`CODE_SIGNING.md`](CODE_SIGNING.md).

The 0.1.0 beta packages are unsigned while the SignPath Foundation application
is pending. Signed releases will be published only after approval.

## Beta scope

Command syntax, scene format, and protocol coverage may still expand before
1.0. The 0.1.0 beta already includes the planned IPv6 and DHCPv6 relay work.

The source archive for the corresponding release is published alongside each
binary package for GPLv3 compliance. See `SOURCE-CODE.md`.
