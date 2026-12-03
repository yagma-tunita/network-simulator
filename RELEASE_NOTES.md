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
- Services and security: DHCP/DHCPv6, DNS, NAT/PAT, ACLs, VRRP, LLDP, SNMP,
  QoS, VRF, SLAAC/RA.
- Lua 5.4 scripting with direct topology, IPv6, OSPFv3, and lab helpers.
- Deterministic event engine, fuzzing, sanitizers, coverage gate, soak and
  performance checks.

## Install

### Linux / macOS

```sh
tar xzf yanas-net-0.1.0-beta-<platform>.tar.gz
cd yanas-net-0.1.0-beta-<platform>
./netsim
```

### Windows

Unzip the Windows CLI archive and run `netsim.exe`.

## Verify

Each platform release includes a `SHA256SUMS-<platform>.txt` file. Verify with:

```sh
sha256sum -c SHA256SUMS-<platform>.txt
```

On macOS use `shasum -a 256 -c SHA256SUMS-<platform>.txt`.

## Quick start

```sh
./netsim
guide list
guide ospf6
doctor
```

## Beta scope

Command syntax, scene format, and protocol coverage may still expand before
1.0. Advanced follow-up items include BGP IPv6, VRRPv3, IPv6 multicast,
DHCPv6 prefix delegation, SNMPv3, and OSPFv3 IPsec authentication.

The source archive for the corresponding release is published alongside each
binary package for GPLv3 compliance. See `SOURCE-CODE.md`.
