#include "CommandRunner.hpp"
#include "TopoCommand.hpp"
#include "Topology.hpp"
#include "JsonConfig.hpp"
#include "Lint.hpp"
#include "../engine/Engine.hpp"
#include "../engine/Pcap.hpp"
#include "../core/EthernetFrame.hpp"
#include "../device/Device.hpp"
#include "../device/Port.hpp"
#include "../device/EndDevice.hpp"
#include "../device/Switch.hpp"
#include "../device/Router.hpp"
#include "../link/Link.hpp"
#include "../app/Version.hpp"
#include "../app/LineEditor.hpp"
#include "../core/Sha.hpp"
#include "../core/Ipv4.hpp"
#include "../core/Ipv4Subnet.hpp"
#include "../core/Mac.hpp"
#include <iostream>
#include <cctype>
#include <sstream>
#include <algorithm>
#include <set>
#include <functional>
#include <map>
#include <utility>
#include <string>
#include <vector>
#include <stdexcept>
#include <chrono>
#include <memory>
#include <cstdint>
#include <cstddef>

void PrintCheatSheet();
void PrintTopologyTree(Topology &topo, const std::string &root);

namespace
{
    using Tokens = std::vector<std::string>;

    std::string JsonQuote(const std::string &s)
    {
        std::string o = "\"";
        for(char c : s)
        {
            switch(c)
            {
            case '"':  o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\n': o += "\\n"; break;
            case '\r': o += "\\r"; break;
            case '\t': o += "\\t"; break;
            default:
                if(static_cast<unsigned char>(c) < 0x20) o += ' ';
                else o += c;
            }
        }
        o += "\"";
        return o;
    }

    const char *KindOf(const Device *d)
    {
        if(dynamic_cast<const Router *>(d)) return "router";
        if(dynamic_cast<const Switch *>(d)) return "switch";
        return "end";
    }

    const char *StateName(const Port *p)
    {
        const Switch *sw = dynamic_cast<const Switch *>(p->owner);
        if(!sw || !sw->stpEnabled) return "up";
        switch(p->stpState)
        {
        case StpPortState::Disabled:   return "disabled";
        case StpPortState::Blocking:   return "blocking";
        case StpPortState::Listening:  return "listening";
        case StpPortState::Learning:   return "learning";
        case StpPortState::Forwarding: return "forwarding";
        }
        return "up";
    }

    std::string StateJson(Topology &topo, Engine &engine)
    {
        std::map<const Port *, std::pair<std::string, std::size_t>> pmap;
        for(const auto &kv : topo.devices)
        {
            const Device *d = kv.second.get();
            for(std::size_t i = 0; i < d->portList.size(); ++i)
                pmap[d->portList[i]] = { kv.first, i };
        }

        std::ostringstream o;
        o << "{\"time\":" << engine.Now() << ",\"devices\":[";
        bool first = true;
        for(const auto &kv : topo.devices)
        {
            const Device *d = kv.second.get();
            if(!first) o << ",";
            first = false;
            o << "{\"name\":" << JsonQuote(kv.first)
              << ",\"kind\":" << JsonQuote(KindOf(d))
              << ",\"ports\":[";
            for(std::size_t i = 0; i < d->portList.size(); ++i)
            {
                const Port *p = d->portList[i];
                if(i) o << ",";
                o << "{\"index\":" << i
                  << ",\"mac\":" << JsonQuote(p->mac.ToString())
                  << ",\"ip\":" << (p->hasIp
                        ? JsonQuote(p->ip.ToString() + "/" + std::to_string(p->subnet.prefix))
                        : std::string("null"))
                  << ",\"ip6\":" << (p->hasIp6
                        ? JsonQuote(p->ip6.ToString())
                        : std::string("null"))
                  << ",\"prefix6\":" << int(p->prefix6)
                  << ",\"vlan\":" << p->vlan
                  << ",\"tagged\":" << (p->tagged ? "true" : "false")
                  << ",\"state\":" << JsonQuote(StateName(p))
                  << ",\"security\":" << (p->securityEnabled ? "true" : "false")
                  << ",\"secureMacs\":" << p->secureMacs.size()
                  << ",\"securityViolations\":" << p->securityViolations
                  << ",\"securityShutdown\":" << (p->securityShutdown ? "true" : "false")
                  << ",\"stormBroadcast\":" << p->stormBroadcast.pps
                  << ",\"stormMulticast\":" << p->stormMulticast.pps
                  << ",\"stormDrops\":" << (p->stormBroadcast.drops + p->stormMulticast.drops)
                  << ",\"lacpKey\":" << p->lacpKey
                  << ",\"lacpSynced\":" << (p->lacpSynced ? "true" : "false")
                  << ",\"stpPortFast\":" << (p->stpPortFast ? "true" : "false")
                  << ",\"stpBpduGuard\":" << (p->stpBpduGuard ? "true" : "false")
                  << ",\"stpErrDisabled\":" << (p->stpErrDisabled ? "true" : "false")
                  << ",\"slaac\":" << (p->slaac ? "true" : "false")
                  << ",\"qosMark\":" << (p->qosMarkSet ? int(p->qosMark) : -1)
                  << ",\"qosPps\":" << p->qosPps
                  << ",\"qosDrops\":" << p->qosDrops
                  << ",\"rx\":" << p->rx << ",\"tx\":" << p->tx
                  << ",\"drop\":" << p->drop << "}";
            }
            o << "]";

            const EndDevice *ed = dynamic_cast<const EndDevice *>(d);
            const Router *rt = dynamic_cast<const Router *>(d);
            if(ed && ed->hasGateway6)
                o << ",\"gateway6\":" << JsonQuote(ed->gateway6.ToString());

            auto emitNd6 = [&](const std::map<Ipv6, Mac> &cache) {
                o << ",\"nd6\":[";
                bool nf = true;
                for(const auto &n : cache)
                {
                    if(!nf) o << ",";
                    nf = false;
                    o << "{\"ip\":" << JsonQuote(n.first.ToString())
                      << ",\"mac\":" << JsonQuote(n.second.ToString()) << "}";
                }
                o << "]";
            };
            if(ed) emitNd6(ed->ndCache);
            else if(rt) emitNd6(rt->nd6Cache);

            o << ",\"lldp\":" << (d->lldpEnabled ? "true" : "false")
              << ",\"lldpNeighbors\":[";
            bool lf = true;
            for(const Device::LldpNeighbor &n : d->lldpNeighbors)
            {
                if(n.expires <= engine.Now())
                    continue;
                std::size_t idx = 0;
                for(std::size_t i = 0; i < d->portList.size(); ++i)
                    if(d->portList[i] == n.port)
                    {
                        idx = i;
                        break;
                    }
                if(!lf) o << ",";
                lf = false;
                o << "{\"port\":" << idx
                  << ",\"chassis\":" << JsonQuote(n.chassis.ToString())
                  << ",\"portId\":" << JsonQuote(n.portId)
                  << ",\"expires\":" << n.expires << "}";
            }
            o << "]";

            if(rt)
            {
                o << ",\"routes6\":[";
                bool rf = true;
                for(const Ipv6Route &r : rt->route6)
                {
                    if(!rf) o << ",";
                    rf = false;
                    o << "{\"dst\":" << JsonQuote(r.dst.ToString())
                      << ",\"next\":" << JsonQuote(r.nextHop.ToString())
                      << ",\"direct\":" << (r.direct ? "true" : "false")
                      << "}";
                }
                o << "]";

                o << ",\"vrrp\":[";
                bool vf = true;
                for(const VrrpGroup &g : rt->vrrpGroups)
                {
                    std::size_t idx = 0;
                    for(std::size_t i = 0; i < rt->portList.size(); ++i)
                        if(rt->portList[i] == g.port) { idx = i; break; }
                    if(!vf) o << ",";
                    vf = false;
                    const char *state = g.state == VrrpGroup::Master
                        ? "master" : g.state == VrrpGroup::Backup
                        ? "backup" : "init";
                    o << "{\"port\":" << idx
                      << ",\"vrid\":" << int(g.vrid)
                      << ",\"vip\":" << JsonQuote(g.vip.ToString())
                      << ",\"priority\":" << int(g.priority)
                      << ",\"state\":" << JsonQuote(state)
                      << ",\"master\":" << JsonQuote(g.masterIp.ToString())
                      << "}";
                }
                o << "]";
            }
            o << "}";
        }
        o << "],\"links\":[";
        first = true;
        for(const auto &lp : topo.links)
        {
            const Link *l = lp.get();
            auto a = pmap.find(l->A);
            auto b = pmap.find(l->B);
            if(a == pmap.end() || b == pmap.end()) continue;
            if(!first) o << ",";
            first = false;
            o << "{\"a\":" << JsonQuote(a->second.first)
              << ",\"aPort\":" << a->second.second
              << ",\"b\":" << JsonQuote(b->second.first)
              << ",\"bPort\":" << b->second.second
              << ",\"up\":" << (l->enabled ? "true" : "false")
              << ",\"delay\":" << l->delay << "}";
        }
        o << "]}";
        return o.str();
    }

    struct NopEvent : Event
    {
        void Execute(Engine &) override {}
        const char *Name() const override { return "nop"; }
    };

    bool IsControl(const std::string &c)
    {
        return c == "run" || c == "wait" || c == "step" || c == "quit" || c == "exit"
            || c == "lookup" || c == "help" || c == "trace" || c == "bench"
            || c == "pcap" || c == "save" || c == "load"
            || c == "new" || c == "demo" || c == "state" || c == "guide"
            || c == "wizard" || c == "doctor" || c == "version"
            || c == "history" || c == "clear"
            || c == "search" || c == "find"
            || c == "cheatsheet" || c == "quickstart" || c == "cheat"
            || c == "about" || c == "info"
            || c == "draw" || c == "tree" || c == "topology"
            || c == "report" || c == "check" || c == "lint";
    }

    struct HelpItem { const char *name; const char *usage; };
    static const HelpItem kHelpItems[] = {
            { "add-device", "add-device <name> end|switch|router" },
            { "add-port", "add-port <device> <mac> [<ip>/<prefix>]" },
            { "connect", "connect <dev:idx> <dev:idx> [delay]" },
            { "add-route", "add-route <router> <dst/p> <next-hop-ip>" },
            { "add-route6", "add-route6 <router> <dst6/prefix> <next-hop-ip6>" },
            { "pbr", "pbr <router> <src/p> <dst/p> <proto|any> <next-hop> | pbr <router> clear" },
            { "pbr-status", "pbr-status <router>" },
            { "mroute", "mroute <router> <group> <in-dev:idx> <out-dev:idx...> | clear" },
            { "mroute-status", "mroute-status <router>" },
            { "mroute6", "mroute6 <router> <group6> <in-dev:idx> <out-dev:idx...> | clear" },
            { "mroute6-status", "mroute6-status <router>" },
            { "pim", "pim <router> on <rp-ip|auto> | off" },
            { "pim-status", "pim-status <router>" },
            { "pim-bsr", "pim-bsr <router> on|off <priority>" },
            { "pim-crp", "pim-crp <router> on <rp-ip> <priority> [group/prefix|default] | clear" },
            { "pim6", "pim6 <router> on <rp-ip6|auto> | off" },
            { "pim6-status", "pim6-status <router>" },
            { "pim6-bsr", "pim6-bsr <router> on|off <priority>" },
            { "pim6-crp", "pim6-crp <router> on <rp-ip6> <priority> [group6/prefix|default] | clear" },
            { "vrf", "vrf <router> create <name> | vrf <router> <dev:idx> <name|default>" },
            { "vrf-route", "vrf-route <router> <vrf> <dst/p> <next-hop>" },
            { "vrf-status", "vrf-status <router>" },
            { "set-vlan", "set-vlan <dev:idx> <vid>" },
            { "set-trunk", "set-trunk <dev:idx> [native-vid]" },
            { "set-stp", "set-stp <switch> on|off" },
            { "set-stp-mode", "set-stp-mode <switch> stp|rstp" },
            { "set-stp-portfast", "set-stp-portfast <switch> <dev:idx> on|off" },
            { "set-stp-bpdu-guard", "set-stp-bpdu-guard <switch> <dev:idx> on|off|recover" },
            { "span", "span <switch> <src-dev:idx> <dst-dev:idx> | off" },
            { "lldp", "lldp <device> on|off" },
            { "lldp-table", "lldp-table <device>" },
            { "snmp", "snmp <device> on <community>|off" },
            { "snmp-status", "snmp-status <device>" },
            { "snmp-name", "snmp-name <device> <text...>" },
            { "snmp-contact", "snmp-contact <device> <text...>" },
            { "snmp-location", "snmp-location <device> <text...>" },
            { "snmp-get", "snmp-get <host> <agent-ip> <community> <oid>" },
            { "snmp-set", "snmp-set <host> <agent-ip> <community> <oid> <value...>" },
            { "snmp-trap", "snmp-trap <host> <manager-ip> <community> <trap-oid>" },
            { "snmp-v3", "snmp-v3 <device> on <user> <none|md5|sha1> [password] [priv] | off" },
            { "snmp-v3-status", "snmp-v3-status <device>" },
            { "snmp-get3", "snmp-get3 <host> <agent-ip> <user> <none|md5|sha1> <password|-> <oid> [priv]" },
            { "snmp-set3", "snmp-set3 <host> <agent-ip> <user> <none|md5|sha1> <password|-> <oid> <value...>" },
            { "snmp-set3p", "snmp-set3p <host> <agent-ip> <user> <md5|sha1> <password> <oid> <value...>" },
            { "ra", "ra <router> <dev:idx> on|off" },
            { "ra-status", "ra-status <router>" },
            { "slaac", "slaac <device> <dev:idx> on|off" },
{ "vrrp", "vrrp <router> <dev:idx> <vrid> <virtual-ip> [priority] | <dev:idx> off | clear" },
{ "vrrp-status", "vrrp-status <router>" },
{ "vrrp6", "vrrp6 <router> <dev:idx> <vrid> <virtual-ip6> [priority] | <dev:idx> off | clear" },
{ "vrrp6-status", "vrrp6-status <router>" },
            { "lacp", "lacp <switch> <dev:idx> <key> [active|passive] | <dev:idx> off | clear" },
            { "lacp-status", "lacp-status <switch>" },
            { "port-security", "port-security <switch> <dev:idx> max <count> [shutdown|drop] | <dev:idx> off | clear" },
            { "storm-control", "storm-control <switch> <dev:idx> broadcast|multicast <pps> | <dev:idx> off | clear" },
            { "port-security-status", "port-security-status <switch>" },
            { "dhcp-snooping", "dhcp-snooping <switch> on|off | dhcp-snooping <switch> trust <dev:idx> on|off" },
            { "arp-inspection", "arp-inspection <switch> on|off" },
            { "dhcp-snooping-status", "dhcp-snooping-status <switch>" },
            { "set-bridge", "set-bridge <switch> <priority>" },
            { "stp-status", "stp-status <switch>" },
            { "set-link", "set-link <dev:idx> down|up|loss|dup|jitter|mtu|clear ..." },
            { "stats", "stats <device>" },
            { "drop-stats", "drop-stats <device>" },
            { "devices", "devices" },
            { "links", "links" },
            { "ports", "ports <device>" },
            { "routes", "routes <router>" },
            { "routes6", "routes6 <router>" },
            { "arp-table", "arp-table <device>" },
            { "nd6-table", "nd6-table <device>" },
            { "mac-table", "mac-table <switch>" },
            { "traceroute", "traceroute <device> <target-ip> [max-hops]" },
            { "traceroute6", "traceroute6 <device> <ipv6> [max-hops]" },
            { "export", "export dot|svg <file>" },
            { "udp-echo", "udp-echo <device> on|off [port]" },
            { "udp-send", "udp-send <device> <ip> <dport> [df] [dscp <n>] <text...>" },
            { "multicast-send", "multicast-send <device> <group> <dport> <text...>" },
            { "igmp-join", "igmp-join <device> <group>" },
            { "igmp-leave", "igmp-leave <device> <group>" },
            { "igmp-snooping", "igmp-snooping <switch> on|off" },
            { "igmp-status", "igmp-status <switch>" },
            { "join-group6", "join-group6 <device> <group6> [port-index]" },
            { "leave-group6", "leave-group6 <device> <group6>" },
            { "multicast6-send", "multicast6-send <device> <group6> <dport> <text...>" },
            { "mld-snooping", "mld-snooping <switch> on|off" },
            { "mld-status", "mld-status <switch>" },
            { "mld6-status", "mld6-status <device>" },
            { "tcp-listen", "tcp-listen <device> on|off [port]" },
            { "tcp-connect", "tcp-connect <device> <ip> <port> [text...]" },
            { "tcp-send", "tcp-send <device> <text...>" },
            { "tcp-keepalive", "tcp-keepalive <device> on [idle interval count]|off" },
            { "tcp-status", "tcp-status <device>" },
            { "tcp-backlog", "tcp-backlog <device> <1-1024>" },
            { "tcp-congestion", "tcp-congestion <device> reno|cubic" },
            { "tcp-tlp", "tcp-tlp <device> on|off" },
            { "tcp-prr", "tcp-prr <device> on|off" },
            { "tcp-rack", "tcp-rack <device> on|off" },
            { "tcp-pacing", "tcp-pacing <device> on|off" },
            { "tcp-plpmtud", "tcp-plpmtud <device> on|off" },
            { "tcp-port-range", "tcp-port-range <device> <min> <max>" },
            { "dhcp-server", "dhcp-server <device> on <start> <end> <prefix> <gateway> [dns] | off" },
            { "dhcp-client", "dhcp-client <device> [port-index]" },
            { "dhcp-lease-time", "dhcp-lease-time <device> <seconds>" },
            { "dhcp-release", "dhcp-release <device>" },
            { "dhcp-relay", "dhcp-relay <router> <dev:idx> <server-ip>|off" },
            { "dhcp6-relay", "dhcp6-relay <router> <dev:idx> <server6>|off" },
            { "dhcp6-server", "dhcp6-server <device> on <start6> <end6> <prefix> [dns6] | off" },
            { "dhcp6-client", "dhcp6-client <device> [port-index]" },
            { "dhcp6-lease-time", "dhcp6-lease-time <device> <seconds>" },
            { "dhcp6-status", "dhcp6-status <device>" },
            { "dhcp6-pd-server", "dhcp6-pd-server <device> on <base6> <length> [count] | off" },
            { "dhcp6-pd-client", "dhcp6-pd-client <device> [port-index]" },
            { "dhcp6-pd-status", "dhcp6-pd-status <device>" },
            { "ecn-mark", "ecn-mark <router> <dev:idx> on|off" },
            { "qos-mark", "qos-mark <router> <dev:idx> <dscp|off>" },
            { "qos-remark", "qos-remark <router> <dev:idx> <from-dscp> <to-dscp> | clear" },
            { "qos-police", "qos-police <router> <dev:idx> <pps|off>" },
            { "qos-shape", "qos-shape <router> <dev:idx> <pps|off>" },
            { "qos-priority", "qos-priority <router> <dev:idx> <dscp|clear>" },
            { "qos-status", "qos-status <router>" },
            { "dns-server", "dns-server <device> on|off" },
            { "dns-ttl", "dns-ttl <device> <seconds>" },
            { "dns-negative-ttl", "dns-negative-ttl <device> <seconds>" },
            { "dns-cache-size", "dns-cache-size <device> <entries>" },
            { "dns-ttl-bounds", "dns-ttl-bounds <device> <min> <max>" },
            { "dns-record", "dns-record <device> <name> <ip> [ttl]" },
            { "dns-aaaa", "dns-aaaa <device> <name> <ipv6> [ttl]" },
            { "dns-cname", "dns-cname <device> <alias> <target> [ttl]" },
            { "dns-mx", "dns-mx <device> <name> <preference> <exchange> [ttl]" },
            { "dns-zone", "dns-zone <device> <zone>" },
            { "dns-secondary", "dns-secondary <device> <zone> <primary-ip>" },
            { "dns-notify-target", "dns-notify-target <device> <zone> <ip> [ip...]" },
            { "dns-notify", "dns-notify <device> <zone>" },
            { "dns-ns", "dns-ns <device> <owner> <nameserver>" },
            { "dns-soa", "dns-soa <device> <zone> <mname> <rname> [ttl serial refresh retry expire minimum]" },
            { "dns-query", "dns-query <device> [server-ip] <name> [A|AAAA|NS|SOA|PTR|MX]" },
            { "dns-axfr", "dns-axfr <device> <server-ip> <zone>" },
            { "dns-ixfr", "dns-ixfr <device> <server-ip> <zone> <serial>" },
            { "dns-axfr-allow", "dns-axfr-allow <device> <ip> [ip...] | any|none" },
            { "dns-tsig", "dns-tsig <device> <key-name> <secret> [md5|sha1|sha256]" },
            { "dns-tsig-require", "dns-tsig-require <device> on|off" },
            { "dns-update-allow", "dns-update-allow <device> <ip> [ip...] | any|none" },
            { "dns-update-add", "dns-update-add <device> <server-ip> <zone> <name> <ip> [ttl]" },
            { "dns-update-del", "dns-update-del <device> <server-ip> <zone> <name> [A|ANY]" },
            { "dns-update-check", "dns-update-check <device> <server-ip> <zone> <name> <ip>" },
            { "dns-resolver", "dns-resolver <device> <ip> [ip...] | off" },
            { "dns-retry", "dns-retry <device> <timeout> <attempts>" },
            { "nat", "nat <router> on <inside-dev:idx> <outside-dev:idx> | off" },
            { "nat-port", "nat-port <router> tcp|udp <public-port> <inside-ip> <inside-port>" },
            { "nat-table", "nat-table <router>" },
            { "rip", "rip <router> on|off" },
            { "rip-status", "rip-status <router>" },
            { "ospf", "ospf <router> on|off" },
{ "ospf6", "ospf6 <router> on|off" },
{ "ospf6-status", "ospf6-status <router>" },
{ "ospf6-router-id", "ospf6-router-id <router> <id>" },
{ "ospf6-cost", "ospf6-cost <router> <dev:idx> <1-65535>" },
            { "ospf6-passive", "ospf6-passive <router> <dev:idx> on|off" },
            { "ospf6-auth", "ospf6-auth <router> <dev:idx> <none|md5|sha1|sha256> [password] [spi]" },
{ "ospf6-area", "ospf6-area <router> <dev:idx> <area-id>" },
{ "ospf6-area-type", "ospf6-area-type <router> <area-id> stub|nssa|normal" },
{ "ospf6-virtual-link", "ospf6-virtual-link <router> <transit-area> <remote-router-id> <remote-ipv6> | clear" },
{ "ospf6-external", "ospf6-external <router> <ipv6/prefix> [metric] [type1|type2] | clear" },
{ "ospf6-default-originate", "ospf6-default-originate <router> on|off [metric] [type1|type2]" },
{ "ospf6-redistribute", "ospf6-redistribute <router> connected|static|off [metric] [type1|type2]" },
            { "ospf-status", "ospf-status <router>" },
            { "ospf-router-id", "ospf-router-id <router> <id>" },
            { "ospf-auth", "ospf-auth <router> none|simple <password>|md5|sha1|sha256 <key-id> <key>" },
            { "ospf-cost", "ospf-cost <router> <dev:idx> <1-65535>" },
            { "ospf-passive", "ospf-passive <router> <dev:idx> on|off" },
            { "ospf-area", "ospf-area <router> <dev:idx> <area-id>" },
            { "ospf-area-type", "ospf-area-type <router> <area-id> stub|nssa|normal" },
            { "ospf-virtual-link", "ospf-virtual-link <router> <transit-area> <remote-router-id> | clear" },
            { "ospf-summary", "ospf-summary <router> <area-id> <prefix> [not-advertise] | clear" },
            { "ospf-external", "ospf-external <router> <ip/prefix> [metric]|clear" },
            { "ospf-default-originate", "ospf-default-originate <router> on|off [metric] [type1|type2]" },
            { "ospf-redistribute", "ospf-redistribute <router> connected|static|off [metric] [type1|type2]" },
            { "tcp-lite-echo", "tcp-lite-echo <device> on|off [port]" },
            { "tcp-lite-echo-client", "tcp-lite-echo-client <device> <ip> <port> <text...>" },
            { "acl", "acl <router> in|out allow|deny <src/p> <dst/p> <proto|any>" },
            { "acl6", "acl6 <router> in|out allow|deny <src6/p> <dst6/p> <proto|any>" },
            { "bgp", "bgp <router> on|off" },
            { "bgp-as", "bgp-as <router> <asn>" },
            { "bgp-router-id", "bgp-router-id <router> <ip>" },
            { "bgp-neighbor", "bgp-neighbor <router> <ip> <remote-as>" },
            { "bgp-network", "bgp-network <router> <prefix>" },
{ "bgp-network6", "bgp-network6 <router> <ipv6/prefix>" },
            { "bgp-aggregate", "bgp-aggregate <router> <prefix> [summary-only] | clear" },
            { "bgp-local-pref", "bgp-local-pref <router> <neighbor> <value>" },
            { "bgp-med", "bgp-med <router> <prefix> <value>" },
            { "bgp-prepend", "bgp-prepend <router> <prefix> <count>" },
            { "bgp-filter", "bgp-filter <router> <neighbor> in|out allow|deny <prefix>" },
            { "bgp-as-filter", "bgp-as-filter <router> <neighbor> allow|deny <asn>" },
            { "bgp-community", "bgp-community <router> <prefix> <ASN:VALUE|clear>" },
            { "bgp-community-filter", "bgp-community-filter <router> <neighbor> allow|deny <ASN:VALUE|well-known>" },
            { "bgp-route-target", "bgp-route-target <router> <prefix> <ASN:VALUE|clear>" },
            { "bgp-route-target-filter", "bgp-route-target-filter <router> <neighbor> allow|deny <ASN:VALUE>" },
            { "bgp-max-prefix", "bgp-max-prefix <router> <neighbor> <max>" },
            { "bgp-shutdown", "bgp-shutdown <router> <neighbor> on|off" },
            { "bgp-reflector", "bgp-reflector <router> on|off" },
            { "bgp-rr-client", "bgp-rr-client <router> <neighbor> on|off" },
            { "bgp-path", "bgp-path <router> <peer> <prefix> <next-hop> <asn...>" },
            { "bgp-status", "bgp-status <router>" },
            { "map", "map" },
            { "generate", "generate tree <depth> <fanout>" },
            { "remove-device", "remove-device <name>" },
            { "remove-port", "remove-port <dev:idx>" },
            { "disconnect", "disconnect <dev:idx>" },
            { "rename-device", "rename-device <old> <new>" },
            { "set-ip", "set-ip <dev:idx> <ip>/<prefix>" },
            { "set-ip6", "set-ip6 <dev:idx> <ipv6>" },
            { "set-gateway", "set-gateway <device> <gw-ip>" },
            { "set-gateway6", "set-gateway6 <device> <gw-ipv6>" },
            { "arp", "arp <device> <target-ip>" },
            { "ping", "ping <device> <target-ip> [ttl]" },
            { "ping6", "ping6 <device> <ipv6> [payload-bytes]" },
            { "state", "state" },
            { "pcap", "pcap <file> | pcap off" },
            { "save", "save <file.yn> [redact]" },
            { "load", "load <file.yn>" },
            { "lookup", "lookup <device> <ip>" },
            { "bench", "bench [n]" },
            { "run", "run [duration]" },
            { "wait", "wait [duration]" },
            { "step", "step [n]" },
            { "trace", "trace on|off" },
            { "new", "new" },
            { "demo", "demo" },
            { "guide", "guide [two-host|switch|vlan|ospf6|bgp|nat|vrrp|list]" },
            { "doctor", "doctor" },
            { "version", "version" },
            { "history", "history [count]" },
            { "search", "search <keyword> (alias: find)" },
            { "cheatsheet", "cheatsheet (aliases: quickstart, cheat)" },
            { "about", "about (alias: info)" },
            { "draw", "draw [root-device] (aliases: tree, topology)" },
            { "report", "report (topology tree, protocols, state, digest)" },
            { "check", "check [--strict] (alias: lint)" },
            { "clear", "clear" },
            { "quit", "quit | exit" }
    };

    const char *ExampleFor(const std::string &c)
    {
        if(c == "add-device") return "add-device PC1 end";
        if(c == "add-port") return "add-port PC1 aa:aa:aa:aa:aa:01 10.0.0.1/24";
        if(c == "connect") return "connect PC1:0 SW1:0";
        if(c == "ping") return "ping PC1 10.0.0.2";
        if(c == "ping6") return "ping6 PC1 2001:db8:2::2";
        if(c == "add-route") return "add-route R1 10.0.2.0/24 10.0.12.2";
        if(c == "add-route6") return "add-route6 R1 2001:db8:2::/64 2001:db8:12::2";
        if(c == "set-ip6") return "set-ip6 R1:0 2001:db8:1::254/64";
        if(c == "set-gateway") return "set-gateway PC1 10.0.0.254";
        if(c == "set-gateway6") return "set-gateway6 PC1 2001:db8:1::254";
        if(c == "ospf") return "ospf R1 on";
        if(c == "ospf6") return "ospf6 R1 on";
        if(c == "bgp") return "bgp R1 on";
        if(c == "guide") return "guide ospf6";
        if(c == "doctor") return "doctor";
        if(c == "version") return "version";
        if(c == "save") return "save lab.yn";
        if(c == "load") return "load lab.yn";
        if(c == "demo") return "demo";
        return nullptr;
    }

    void PrintCommandHelp(const std::string &c)
    {
        if(c == "topics" || c == "groups")
        {
            std::cout <<
                "help topics:\n"
                "  basics:      add-device, add-port, connect, ping, save, guide\n"
                "  switching:   set-vlan, set-trunk, set-stp, lacp, port-security\n"
                "  routing:     add-route, add-route6, rip, ospf, ospf6, bgp\n"
                "  services:    dhcp-server, dns-server, nat, vrrp, slaac\n"
                "  diagnostics: devices, links, routes, routes6, doctor, state\n"
                "Use 'help <command>' for usage and an example.\n";
            return;
        }

        bool listed = false;
        for(const HelpItem &h : kHelpItems)
        {
            if(c == h.name)
            {
                std::cout << "usage: " << h.usage << "\n";
                const char *example = ExampleFor(c);
                if(example)
                    std::cout << "example: " << example << "\n";
                return;
            }
        }
        for(const HelpItem &h : kHelpItems)
        {
            if(std::string(h.name).find(c) != std::string::npos)
            {
                std::cout << h.usage << "\n";
                listed = true;
            }
        }
        if(listed)
            return;
        std::cout << "no help for '" << c << "' (see 'help')\n";
    }

    void SearchHelp(const std::string &q)
    {
        std::string needle = q;
        std::transform(needle.begin(), needle.end(), needle.begin(),
                       [](unsigned char c) { return char(std::tolower(c)); });
        std::size_t n = 0;
        for(const HelpItem &h : kHelpItems)
        {
            std::string usage = h.usage;
            std::string lower = usage;
            std::transform(lower.begin(), lower.end(), lower.begin(),
                           [](unsigned char c) { return char(std::tolower(c)); });
            if(lower.find(needle) == std::string::npos)
                continue;
            std::cout << "  " << usage << "\n";
            ++n;
        }
        if(n == 0)
            std::cout << "no commands matching '" << q
                      << "'; try 'help topics'\n";
        else
            std::cout << n << " match" << (n == 1 ? "" : "es")
                      << "; use 'help <command>'\n";
    }

    std::size_t EditDistance(const std::string &a, const std::string &b)
    {
        std::vector<std::size_t> prev(b.size() + 1), cur(b.size() + 1);
        for(std::size_t j = 0; j <= b.size(); ++j)
            prev[j] = j;
        for(std::size_t i = 1; i <= a.size(); ++i)
        {
            cur[0] = i;
            for(std::size_t j = 1; j <= b.size(); ++j)
            {
                std::size_t cost = (a[i - 1] == b[j - 1]) ? 0 : 1;
                cur[j] = std::min(prev[j] + 1,
                                  std::min(cur[j - 1] + 1, prev[j - 1] + cost));
            }
            prev.swap(cur);
        }
        return prev[b.size()];
    }

    std::string SuggestCommand(const std::string &c)
    {
        std::string best;
        std::size_t bestDist = std::string::npos;
        for(const HelpItem &h : kHelpItems)
        {
            std::string name = h.name;
            if(name.size() > c.size() &&
               name.compare(0, c.size(), c) == 0)
                return name;
            std::size_t d = EditDistance(c, name);
            if(d < bestDist)
            {
                bestDist = d;
                best = name;
            }
        }
        std::size_t limit = c.size() <= 5 ? 2 : 3;
        return bestDist <= limit ? best : std::string();
    }

    void NormalizeAliases(Tokens &t)
    {
        if(t.empty())
            return;
        if(t[0] == "?" || t[0] == "h")
            t[0] = "help";
        else if(t[0] == "ls")
            t[0] = "devices";
        else if(t[0] == "ll")
            t[0] = "links";
        else if(t[0] == "q" || t[0] == ":q")
            t[0] = "quit";
        else if(t[0] == "cls")
            t[0] = "clear";
        else if(t[0] == "hist")
            t[0] = "history";
        else if(t[0] == "wizard")
            t[0] = "guide";
        else if(t[0] == "sh" || t[0] == "show")
        {
            if(t.size() == 1)
                t[0] = "devices";
            else
            {
                t.erase(t.begin());
                if(!t.empty() && t[0] == "arp")
                    t[0] = "arp-table";
                else if(!t.empty() && t[0] == "nd")
                    t[0] = "nd6-table";
                else if(!t.empty() && t[0] == "mac")
                    t[0] = "mac-table";
                else if(!t.empty() && (t[0] == "int" || t[0] == "interfaces"))
                    t[0] = "ports";
                else if(!t.empty() && (t[0] == "status" || t[0] == "summary"))
                {
                    t.clear();
                    t.push_back("doctor");
                }
                else if(t.size() == 3 && t[0] == "ip" && t[1] == "route")
                {
                    t = { "routes", t[2] };
                }
                else if(t.size() == 3 && t[0] == "ipv6" && t[1] == "route")
                {
                    t = { "routes6", t[2] };
                }
            }
        }
    }

    void RunDoctor(CommandContext &ctx)
    {
        std::size_t hosts = 0, switches = 0, routers = 0;
        std::size_t issues = 0;
        std::cout << YANAS_NAME << " " << YANAS_VERSION << " (" << YANAS_CHANNEL << ") doctor\n";
        std::cout << "time=" << (ctx.engine ? ctx.engine->Now() : 0)
                  << " devices=" << ctx.topo->devices.size()
                  << " links=" << ctx.topo->links.size() << "\n";

        for(const auto &kv : ctx.topo->devices)
        {
            Device *d = kv.second.get();
            if(dynamic_cast<Switch *>(d))
                ++switches;
            else if(dynamic_cast<Router *>(d))
                ++routers;
            else
                ++hosts;

            if(d->portList.empty())
            {
                std::cout << "  warn: " << kv.first << " has no ports"
                          << " (try 'add-port " << kv.first
                          << " aa:bb:cc:00:00:01')" << "\n";
                ++issues;
            }

            bool hasIp = false;
            for(Port *p : d->portList)
            {
                hasIp = hasIp || p->hasIp || p->hasIp6;
                if(!p->link)
                {
                    std::cout << "  warn: " << kv.first
                              << " has an unconnected port"
                              << " (try 'connect <dev:idx> <dev:idx>')"
                              << "\n";
                    ++issues;
                }
            }

            EndDevice *e = dynamic_cast<EndDevice *>(d);
            if(e && !hasIp)
            {
                std::cout << "  warn: " << kv.first
                          << " has no IP address"
                          << " (try 'set-ip " << kv.first
                          << ":0 10.0.0.1/24')" << "\n";
                ++issues;
            }

            Router *r = dynamic_cast<Router *>(d);
            if(r)
            {
                if(!hasIp)
                {
                    std::cout << "  warn: " << kv.first
                              << " has no IPv4/IPv6 address\n";
                    ++issues;
                }
                if(r->ospf6Enabled)
                {
                    std::size_t neighbors = 0;
                    for(const auto &ifc : r->ospf6Ifaces)
                        neighbors += ifc.neighbors.size();
                    if(neighbors == 0)
                    {
                        std::cout << "  warn: " << kv.first
                                  << " has OSPFv3 enabled but no neighbors"
                                  << " (check addressing/link, then 'run 200')"
                                  << "\n";
                        ++issues;
                    }
                }
                if(r->bgpEnabled && r->bgpNeighbors.empty())
                {
                    std::cout << "  warn: " << kv.first
                              << " has BGP enabled but no configured peers"
                              << " (try 'bgp-neighbor ...')" << "\n";
                    ++issues;
                }
            }
        }

        std::cout << "  summary: hosts=" << hosts
                  << " switches=" << switches
                  << " routers=" << routers << "\n";
        if(issues == 0)
            std::cout << "  no obvious issues; try 'guide list' for examples\n";
    }

    void RunGuideLines(CommandContext &ctx, const std::vector<std::string> &lines)
    {
        for(const std::string &line : lines)
            RunScriptLine(ctx, line);
    }

    void PrintGuideList()
    {
        std::cout <<
            "guides:\n"
            "  guide two-host   two PCs, direct link, ping demo\n"
            "  guide switch     two PCs behind a switch\n"
            "  guide vlan       VLAN isolation on one switch\n"
            "  guide ospf6      two PCs, two routers, IPv6 OSPFv3\n"
            "  guide bgp        two PCs, two routers, eBGP\n"
            "  guide nat        two PCs, two routers, source NAT\n"
            "  guide vrrp       first-hop redundancy with VRRP failover\n"
            "Run 'guide <name>' to build one; it resets the current scene.\n";
    }

    void RunGuide(CommandContext &ctx, const std::string &name)
    {
        if(name.empty() || name == "list" || name == "?")
        {
            PrintGuideList();
            return;
        }

        if(name == "two-host" || name == "basic")
        {
            RunGuideLines(ctx, {
                "new",
                "add-device PC1 end",
                "add-device PC2 end",
                "add-port PC1 aa:aa:aa:aa:aa:01 10.0.0.1/24",
                "add-port PC2 aa:aa:aa:aa:aa:02 10.0.0.2/24",
                "connect PC1:0 PC2:0",
                "ping PC1 10.0.0.2",
                "run 50"
            });
        }
        else if(name == "switch" || name == "lan")
        {
            RunGuideLines(ctx, {
                "new",
                "add-device PC1 end",
                "add-device PC2 end",
                "add-device SW1 switch",
                "add-port PC1 aa:aa:aa:aa:aa:01 10.0.0.1/24",
                "add-port PC2 aa:aa:aa:aa:aa:02 10.0.0.2/24",
                "add-port SW1 11:11:11:11:11:01",
                "add-port SW1 11:11:11:11:11:02",
                "connect PC1:0 SW1:0",
                "connect PC2:0 SW1:1",
                "ping PC1 10.0.0.2",
                "run 50"
            });
        }
        else if(name == "vlan")
        {
            RunGuideLines(ctx, {
                "new",
                "add-device PC1 end",
                "add-device PC2 end",
                "add-device PC3 end",
                "add-device SW1 switch",
                "add-port PC1 aa:aa:aa:aa:aa:01 10.0.0.1/24",
                "add-port PC2 aa:aa:aa:aa:aa:02 10.0.0.2/24",
                "add-port PC3 aa:aa:aa:aa:aa:03 10.0.0.3/24",
                "add-port SW1 11:11:11:11:11:01",
                "add-port SW1 11:11:11:11:11:02",
                "add-port SW1 11:11:11:11:11:03",
                "connect PC1:0 SW1:0",
                "connect PC2:0 SW1:1",
                "connect PC3:0 SW1:2",
                "set-vlan SW1:0 10",
                "set-vlan SW1:1 10",
                "set-vlan SW1:2 20",
                "ping PC1 10.0.0.2",
                "run 50",
                "ping PC1 10.0.0.3",
                "run 50"
            });
        }
        else if(name == "ospf6" || name == "ospfv3")
        {
            RunGuideLines(ctx, {
                "new",
                "add-device PC1 end",
                "add-device PC2 end",
                "add-device R1 router",
                "add-device R2 router",
                "add-port PC1 aa:aa:aa:aa:aa:01",
                "add-port R1 aa:00:00:00:00:01",
                "add-port R1 aa:00:00:00:00:02",
                "add-port R2 aa:00:00:00:00:03",
                "add-port R2 aa:00:00:00:00:04",
                "add-port PC2 aa:aa:aa:aa:aa:02",
                "connect PC1:0 R1:0",
                "connect R1:1 R2:0",
                "connect R2:1 PC2:0",
                "set-ip6 PC1:0 2001:db8:1::1/64",
                "set-ip6 R1:0 2001:db8:1::254/64",
                "set-ip6 R1:1 2001:db8:12::1/64",
                "set-ip6 R2:0 2001:db8:12::2/64",
                "set-ip6 R2:1 2001:db8:2::254/64",
                "set-ip6 PC2:0 2001:db8:2::2/64",
                "set-gateway6 PC1 2001:db8:1::254",
                "set-gateway6 PC2 2001:db8:2::254",
                "ospf6-router-id R1 1.1.1.1",
                "ospf6-router-id R2 2.2.2.2",
                "ospf6 R1 on",
                "ospf6 R2 on",
                "run 200",
                "ping6 PC1 2001:db8:2::2",
                "run 500"
            });
        }
        else if(name == "bgp" || name == "ebgp")
        {
            RunGuideLines(ctx, {
                "new",
                "add-device PC1 end",
                "add-device PC2 end",
                "add-device R1 router",
                "add-device R2 router",
                "add-port PC1 aa:aa:aa:aa:aa:01 10.0.1.1/24",
                "add-port R1 aa:00:00:00:00:01 10.0.1.254/24",
                "add-port R1 aa:00:00:00:00:02 10.0.12.1/24",
                "add-port R2 aa:00:00:00:00:03 10.0.12.2/24",
                "add-port R2 aa:00:00:00:00:04 10.0.2.254/24",
                "add-port PC2 aa:aa:aa:aa:aa:02 10.0.2.1/24",
                "connect PC1:0 R1:0",
                "connect R1:1 R2:0",
                "connect R2:1 PC2:0",
                "set-gateway PC1 10.0.1.254",
                "set-gateway PC2 10.0.2.254",
                "bgp-as R1 65001",
                "bgp-router-id R1 10.0.12.1",
                "bgp-neighbor R1 10.0.12.2 65002",
                "bgp-network R1 10.0.1.0/24",
                "bgp R1 on",
                "bgp-as R2 65002",
                "bgp-router-id R2 10.0.12.2",
                "bgp-neighbor R2 10.0.12.1 65001",
                "bgp-network R2 10.0.2.0/24",
                "bgp R2 on",
                "run 500",
                "ping PC1 10.0.2.1",
                "run 500"
            });
        }
        else if(name == "nat")
        {
            RunGuideLines(ctx, {
                "new",
                "add-device PC1 end",
                "add-device PC2 end",
                "add-device R1 router",
                "add-device R2 router",
                "add-port PC1 aa:aa:aa:aa:aa:01 192.168.1.1/24",
                "add-port R1 aa:00:00:00:00:01 192.168.1.254/24",
                "add-port R1 aa:00:00:00:00:02 10.0.12.1/24",
                "add-port R2 aa:00:00:00:00:03 10.0.12.2/24",
                "add-port R2 aa:00:00:00:00:04 10.0.2.254/24",
                "add-port PC2 aa:aa:aa:aa:aa:02 10.0.2.1/24",
                "connect PC1:0 R1:0",
                "connect R1:1 R2:0",
                "connect R2:1 PC2:0",
                "set-gateway PC1 192.168.1.254",
                "set-gateway PC2 10.0.2.254",
                "add-route R1 10.0.2.0/24 10.0.12.2",
                "nat R1 on R1:0 R1:1",
                "ping PC1 10.0.2.1",
                "run 500",
                "nat-table R1"
            });
        }
        else if(name == "vrrp")
        {
            RunGuideLines(ctx, {
                "new",
                "add-device PC1 end",
                "add-device R1 router",
                "add-device R2 router",
                "add-device SW1 switch",
                "add-port PC1 aa:aa:aa:aa:aa:01 192.168.1.100/24",
                "add-port R1 aa:00:00:00:00:01 192.168.1.1/24",
                "add-port R2 aa:00:00:00:00:02 192.168.1.2/24",
                "add-port SW1 11:11:11:11:11:01",
                "add-port SW1 11:11:11:11:11:02",
                "add-port SW1 11:11:11:11:11:03",
                "connect PC1:0 SW1:0",
                "connect R1:0 SW1:1",
                "connect R2:0 SW1:2",
                "set-gateway PC1 192.168.1.254",
                "vrrp R1 R1:0 1 192.168.1.254 150",
                "vrrp R2 R2:0 1 192.168.1.254 100",
                "run 50",
                "vrrp-status R1",
                "ping PC1 192.168.1.254",
                "run 100",
                "set-link R1:0 down",
                "run 100",
                "ping PC1 192.168.1.254",
                "run 100",
                "set-link R1:0 up",
                "run 100",
                "ping PC1 192.168.1.254",
                "run 100"
            });
        }
        else
        {
            std::cout << "unknown guide '" << name << "'\n";
            PrintGuideList();
            return;
        }

        if(!ctx.quiet)
            std::cout << "guide '" << name
                      << "' ready; try 'state', 'show routes R1', or 'save lab.yn'\n";
    }

    bool HasPlaintextSecrets(Topology &topo)
    {
        for(const auto &kv : topo.devices)
        {
            const Device *d = kv.second.get();
            if(!d)
                continue;
            if(!d->snmpV3Pass.empty())
                return true;
            const Router *r = dynamic_cast<const Router *>(d);
            if(r)
                for(const auto &av : r->ospf6AuthCfg)
                    if(!av.second.key.empty())
                        return true;
        }
        return false;
    }

    void RunControl(CommandContext &ctx, const Tokens &t)
    {
        const std::string &c = t[0];

        if (c == "quit" || c == "exit")
        {
            ctx.quit = true;
            return;
        }
        if (c == "guide")
        {
            RunGuide(ctx, t.size() >= 2 ? t[1] : std::string());
            return;
        }
        if (c == "doctor")
        {
            RunDoctor(ctx);
            return;
        }
        if (c == "version")
        {
            std::cout << YANAS_NAME << " " << YANAS_VERSION << " (" << YANAS_CHANNEL << ")\n";
            return;
        }
        if (c == "check" || c == "lint")
        {
            bool strict = false;
            for(std::size_t i = 1; i < t.size(); ++i)
                strict = strict || t[i] == "--strict";
            LintTopology(*ctx.topo, strict, std::cout);
            return;
        }
        if (c == "report")
        {
            if (t.size() != 1)
                throw std::invalid_argument("report");
            PrintReport(ctx);
            return;
        }
        if (c == "draw" || c == "tree" || c == "topology")
        {
            if (t.size() > 2)
                throw std::invalid_argument("draw [root-device]");
            PrintTopologyTree(*ctx.topo, t.size() == 2 ? t[1] : "");
            return;
        }
        if (c == "about" || c == "info")
        {
            std::cout << YANAS_NAME << " " << YANAS_VERSION << " ("
                      << YANAS_CHANNEL << ")\n"
                      << "pure-terminal deterministic network simulator\n"
                      << "license: GNU GPLv3 or later\n"
                      << "docs: README.md, docs/QUICKSTART.md, docs/USER_GUIDE.md\n"
                      << "start: cheatsheet | guide list | search <keyword>\n";
            return;
        }
        if (c == "cheatsheet" || c == "quickstart" || c == "cheat")
        {
            PrintCheatSheet();
            return;
        }
        if (c == "history")
        {
            std::vector<std::string> h = LineEditor::History();
            std::size_t n = t.size() >= 2 ? std::size_t(std::stoul(t[1])) : 20;
            std::size_t start = h.size() > n ? h.size() - n : 0;
            for(std::size_t i = start; i < h.size(); ++i)
                std::cout << (i + 1) << "  " << h[i] << "\n";
            return;
        }
        if (c == "clear")
        {
            std::cout << "\033[2J\033[H";
            return;
        }
        if (c == "search" || c == "find")
        {
            if (t.size() < 2)
            {
                std::cout << "search <keyword>  (for example: search bgp)\n";
                return;
            }
            std::string q;
            for(std::size_t i = 1; i < t.size(); ++i)
            {
                if(i > 1) q += " ";
                q += t[i];
            }
            SearchHelp(q);
            return;
        }
        if (c == "help")
        {
            if (t.size() >= 2)
                PrintCommandHelp(t[1]);
            else
                PrintHelp();
            return;
        }
        if (c == "run")
        {
            const uint64_t kMaxRun = 1000000;
            uint64_t d = (t.size() > 1) ? std::stoull(t[1]) : 1000;
            if (d > kMaxRun) d = kMaxRun;
            ctx.engine->RunUntil(ctx.engine->Now() + d);
            if (!ctx.quiet)
            {
                if (ctx.engine->stopped)
                    std::cout << "interrupted; now=" << ctx.engine->Now() << "\n";
                else if (ctx.engine->halted)
                    std::cout << "halted (event limit); now=" << ctx.engine->Now() << "\n";
                else
                    std::cout << "ran; now=" << ctx.engine->Now() << "\n";
            }
            return;
        }
        if (c == "wait")
        {
            const uint64_t kMaxWait = 1000000;
            uint64_t d = (t.size() > 1) ? std::stoull(t[1]) : 1;
            if (d > kMaxWait) d = kMaxWait;
            uint64_t target = ctx.engine->Now() + d;
            ctx.engine->ScheduleAfter(d, std::make_unique<NopEvent>());
            ctx.engine->RunUntil(target);
            if (!ctx.quiet)
                std::cout << "waited; now=" << ctx.engine->Now() << "\n";
            return;
        }
        if (c == "new")
        {
            ctx.engine->Reset();
            ctx.topo->Clear();
            ctx.pcap.reset();
            if (!ctx.quiet) std::cout << "new scene\n";
            return;
        }
        if (c == "demo")
        {
            ctx.engine->Reset();
            ctx.topo->Clear();
            ctx.pcap.reset();
            const char *lines[] = {
                "add-device PC1 end",
                "add-device PC2 end",
                "add-device SW1 switch",
                "add-port PC1 aa:aa:aa:aa:aa:01 192.168.1.1/24",
                "add-port PC2 aa:aa:aa:aa:aa:02 192.168.1.2/24",
                "add-port SW1 11:11:11:11:11:01",
                "add-port SW1 11:11:11:11:11:02",
                "connect PC1:0 SW1:0",
                "connect PC2:0 SW1:1",
                "ping PC1 192.168.1.2",
                "run 200"
            };
            for (const char *line : lines)
                RunScriptLine(ctx, line);
            if (!ctx.quiet) std::cout << "demo complete\n";
            return;
        }
        if (c == "bench")
        {
            const uint64_t kMaxBench = 50000000;
            uint64_t n = (t.size() > 1) ? std::stoull(t[1]) : 1000000;
            if (n > kMaxBench) n = kMaxBench;

            auto t0 = std::chrono::steady_clock::now();
            const uint64_t kChunk = 50000;
            uint64_t done = 0;
            while (done < n)
            {
                uint64_t k = (n - done < kChunk) ? (n - done) : kChunk;
                for (uint64_t i = 0; i < k; i++)
                    ctx.engine->ScheduleAfter(0, std::make_unique<NopEvent>());
                ctx.engine->Run();
                done += k;
            }
            auto t1 = std::chrono::steady_clock::now();

            double sec = std::chrono::duration<double>(t1 - t0).count();
            double rate = (sec > 0.0) ? double(n) / sec : 0.0;
            std::cout << n << " events in " << sec << " s = "
                      << rate << " events/s\n";
            return;
        }
        if (c == "step")
        {
            uint64_t n = (t.size() > 1) ? std::stoull(t[1]) : 1;
            for (uint64_t i = 0; i < n && ctx.engine->Step(); i++) {}
            if (!ctx.quiet) std::cout << "now=" << ctx.engine->Now() << "\n";
            return;
        }
        if (c == "pcap")
        {
            if (t.size() == 2 && t[1] == "off")
            {
                uint64_t n = ctx.pcap ? ctx.pcap->Count() : 0;
                bool over = ctx.pcap && ctx.pcap->overflow;
                ctx.pcap.reset();
                ctx.engine->frameTap = nullptr;
                std::cout << "pcap: " << n << " frames captured"
                          << (over ? " (limit reached)" : "") << "\n";
                return;
            }
            if (t.size() != 2)
                throw std::invalid_argument("pcap <file> | pcap off");

            auto w = std::make_shared<PcapWriter>();
            if (!w->Open(t[1]))
                throw std::invalid_argument("cannot open pcap file '" + t[1] + "'");

            ctx.pcap = w;
            ctx.engine->frameTap = [w](uint64_t tm, const EthernetFrame &f) {
                w->Write(tm, f.ToBytes());
            };
            std::cout << "pcap: recording to " << t[1] << "\n";
            return;
        }
        if (c == "trace")
        {
            if (t.size() == 2 && t[1] == "on")
                ctx.engine->trace = [](uint64_t tm, uint64_t, const char *name) {
                    std::cout << "[t=" << tm << "] " << name << "\n";
                };
            else
                ctx.engine->trace = nullptr;
            if (!ctx.quiet)
                std::cout << "trace " << (ctx.engine->trace ? "on" : "off") << "\n";
            return;
        }
        if (c == "lookup")
        {
            if (t.size() != 3)
                throw std::invalid_argument("lookup <device> <ip>");
            Device *d = ctx.topo->FindDevice(t[1]);
            EndDevice *e = dynamic_cast<EndDevice *>(d);
            if (!e)
                throw std::invalid_argument("'" + t[1] + "' is not an end device");
            Mac mac;
            if (e->Lookup(Ipv4(t[2]), mac))
                std::cout << mac.ToString() << "\n";
            else
                std::cout << "(no entry)\n";
            return;
        }
        if (c == "state")
        {
            std::cout << StateJson(*ctx.topo, *ctx.engine) << "\n";
            return;
        }
        if (c == "save")
        {
            if (t.size() != 2 && t.size() != 3)
                throw std::invalid_argument("save <file.json> [redact]");
            bool redact = t.size() == 3 && t[2] == "redact";
            if(t.size() == 3 && !redact)
                throw std::invalid_argument("save <file.json> [redact]");
            std::string err;
            LayoutMap layout;
            if (!SaveTopologyJson(*ctx.topo, t[1], layout, err, redact))
                throw std::invalid_argument(err);
            std::cout << "saved to " << t[1] << "\n";
            if(redact)
                std::cout << "note: scene credentials were replaced with REDACTED\n";
            if(!redact && HasPlaintextSecrets(*ctx.topo))
                std::cout << "note: scene includes plaintext SNMP/IPsec credentials; "
                             "protect the file (chmod 600) or avoid committing it\n";
            return;
        }
        if (c == "load")
        {
            if (t.size() != 2)
                throw std::invalid_argument("load <file.json>");
            std::vector<std::string> cmds;
            std::string err;
            LayoutMap layout;
            if (!ParseConfigJson(t[1], cmds, layout, err))
                throw std::invalid_argument(err);
            for (const std::string &line : cmds)
                RunScriptLine(ctx, line);
            std::cout << "loaded " << cmds.size() << " commands from " << t[1] << "\n";
            return;
        }

        throw std::invalid_argument("unknown control command");
    }
}

std::string StateSnapshot(Topology &topo, Engine &engine)
{
    return StateJson(topo, engine);
}

std::string StateDigest(Topology &topo, Engine &engine)
{
    std::string state = StateSnapshot(topo, engine);
    std::vector<uint8_t> bytes(state.begin(), state.end());
    std::array<uint8_t, 32> h = Sha256(bytes);
    static const char *hex = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for(uint8_t b : h)
    {
        out.push_back(hex[b >> 4]);
        out.push_back(hex[b & 0x0F]);
    }
    return out;
}

    const char *DeviceKindName(const Device *d)
    {
        if(dynamic_cast<const Router *>(d)) return "router";
        if(dynamic_cast<const Switch *>(d)) return "switch";
        return "end";
    }

    std::string DeviceName(Topology &topo, const Device *d)
    {
        for(const auto &kv : topo.devices)
            if(kv.second.get() == d)
                return kv.first;
        return "?";
    }

    std::string PortAddr(const Port *p)
    {
        if(p->hasIp)
            return " " + p->ip.ToString();
        if(p->hasIp6)
            return " " + p->ip6.ToString() + "/" + std::to_string(int(p->prefix6));
        return "";
    }

    void PrintTreeChildren(Topology &topo, Device *d, const std::string &prefix,
                           std::set<const Device *> &seen)
    {
        std::vector<Port *> connected;
        for(Port *p : d->portList)
            if(p->link)
                connected.push_back(p);
        for(std::size_t i = 0; i < connected.size(); ++i)
        {
            Port *p = connected[i];
            std::size_t idx = 0;
            for(std::size_t j = 0; j < d->portList.size(); ++j)
                if(d->portList[j] == p) { idx = j; break; }
            Port *other = p->link->Other(p);
            Device *child = other ? other->owner : nullptr;
            if(!child)
                continue;
            bool last = (i + 1 == connected.size());
            std::cout << prefix << (last ? "`-- " : "|-- ")
                      << "p" << idx << " -- " << DeviceName(topo, child)
                      << " [" << DeviceKindName(child) << "]"
                      << PortAddr(other);
            if(seen.count(child))
            {
                std::cout << " (seen)\n";
                continue;
            }
            std::cout << "\n";
            seen.insert(child);
            PrintTreeChildren(topo, child, prefix + (last ? "    " : "|   "), seen);
        }
    }

    void PrintTopologyTree(Topology &topo, const std::string &root)
    {
        if(topo.devices.empty())
        {
            std::cout << "topology is empty; try 'guide list'\n";
            return;
        }
        Device *start = nullptr;
        if(!root.empty())
        {
            start = topo.FindDevice(root);
            if(!start)
            {
                std::cout << "unknown device '" << root
                          << "'; try 'devices'\n";
                return;
            }
        }
        else
        {
            start = topo.devices.begin()->second.get();
        }
        std::set<const Device *> seen;
        seen.insert(start);
        std::cout << DeviceName(topo, start) << " [" << DeviceKindName(start) << "]\n";
        PrintTreeChildren(topo, start, "", seen);
    }

    void PrintReport(CommandContext &ctx)
    {
        if(!ctx.topo || !ctx.engine)
            return;
        Topology &topo = *ctx.topo;
        std::cout << "yanas net report\n";
        std::cout << "time=" << ctx.engine->Now()
                  << " devices=" << topo.devices.size()
                  << " links=" << topo.links.size() << "\n\n";
        PrintTopologyTree(topo, "");

        bool anyProto = false;
        std::cout << "\nprotocols:\n";
        for(const auto &kv : topo.devices)
        {
            Router *r = dynamic_cast<Router *>(kv.second.get());
            if(!r)
                continue;
            std::string p;
            if(r->ripEnabled) p += " rip";
            if(r->ospfEnabled) p += " ospf";
            if(r->ospf6Enabled) p += " ospf6";
            if(r->bgpEnabled) p += " bgp";
            if(r->pimEnabled) p += " pim";
            if(r->pim6Enabled) p += " pim6";
            if(!r->vrrpGroups.empty()) p += " vrrp";
            if(!r->vrrp6Groups.empty()) p += " vrrp6";
            if(!p.empty())
            {
                std::cout << "  " << kv.first << ":" << p << "\n";
                anyProto = true;
            }
        }
        if(!anyProto)
            std::cout << "  (none)\n";

        std::cout << "\nstate:\n";
        for(const auto &kv : topo.devices)
        {
            Router *r = dynamic_cast<Router *>(kv.second.get());
            if(!r)
                continue;
            std::size_t n6 = 0;
            for(const auto &ifc : r->ospf6Ifaces)
                n6 += ifc.neighbors.size();
            std::cout << "  " << kv.first
                      << " routes=" << r->routeTable.size()
                      << "/" << r->route6.size()
                      << " ospf6-nbr=" << n6
                      << " bgp-peers=" << r->bgpNeighbors.size()
                      << " pim-groups=" << (r->pimOutPorts.size() + r->pim6OutPorts.size())
                      << "\n";
        }
        std::cout << "\ndigest sha256:" << StateDigest(topo, *ctx.engine) << "\n";
    }

    void PrintCheatSheet()
    {
        std::cout <<
            "yanas net quick cheatsheet\n"
            "  start:      guide two-host | guide switch | guide ospf6\n"
            "  build:      add-device PC1 end | add-port PC1 aa:aa:aa:aa:aa:01 10.0.0.1/24\n"
            "              connect PC1:0 PC2:0 | set-gateway PC1 10.0.0.254\n"
            "  run:        run 100 | wait 50 | step | trace PC1 10.0.0.2\n"
            "  check:      ping PC1 10.0.0.2 | show routes R1 | doctor\n"
            "  routing:    ospf R1 on | ospf6 R1 on | bgp R1 on | rip R1 on\n"
            "  services:   dhcp-server SRV on ... | dns-server SRV on | nat R1 ...\n"
            "  multicast:  igmp-join PC2 239.1.1.1 | pim R1 on <rp> | pim6 R1 on <rp6>\n"
            "  tcp:        tcp-listen PC2 on 80 | tcp-connect PC1 10.0.0.2 80 hi\n"
            "  discover:   help topics | help <cmd> | search <keyword> | history\n"
            "  scene:      save lab.yn | load lab.yn | new | demo\n"
            "Tip: Tab completes commands/devices/ports; errors show an example.\n";
    }

void PrintHelp()
{
    std::cout <<
        "commands:\n"
        "  aliases: ?/h help, ls devices, ll links, q quit, show <cmd>\n"
        "  help <command> shows usage; help <prefix> lists matches\n"
        "  help topics lists command groups\n"
        "  add-device <name> end|switch|router\n"
        "  add-port   <device> <mac> [<ip>/<prefix>]\n"
        "  connect    <dev:idx> <dev:idx> [delay]\n"
        "  add-route  <router> <dst/p> <next-hop-ip>\n"
        "  add-route6 <router> <dst6/prefix> <next-hop-ip6>\n"
        "  pbr        <router> <src/p> <dst/p> <proto|any> <next-hop> | clear\n"
        "  pbr-status <router>\n"
        "  mroute     <router> <group> <in-dev:idx> <out-dev:idx...> | clear\n"
        "  mroute-status <router>\n"
        "  mroute6    <router> <group6> <in-dev:idx> <out-dev:idx...> | clear\n"
        "  mroute6-status <router>\n"
        "  pim        <router> on <rp-ip|auto> | off\n"
        "  pim-status <router>\n"
        "  pim-bsr    <router> on|off <priority>\n"
        "  pim-crp    <router> on <rp-ip> <priority> [group/prefix|default] | clear\n"
        "  pim6       <router> on <rp-ip6|auto> | off\n"
        "  pim6-status <router>\n"
        "  pim6-bsr   <router> on|off <priority>\n"
        "  pim6-crp   <router> on <rp-ip6> <priority> [group6/prefix|default] | clear\n"
        "  vrf        <router> create <name> | <dev:idx> <name|default>\n"
        "  vrf-route  <router> <vrf> <dst/p> <next-hop>\n"
        "  vrf-status <router>\n"
        "  arp        <device> <target-ip>\n"
        "  ping       <device> <target-ip> [ttl]\n"
        "  ping6      <device> <ipv6>\n"
        "  set-gateway <device> <gw-ip>\n"
        "  set-gateway6 <device> <gw-ipv6>\n"
        "  set-vlan   <dev:idx> <vid>\n"
        "  set-trunk  <dev:idx> [native-vid]\n"
        "  set-stp    <switch> on|off\n"
        "  set-stp-mode <switch> stp|rstp\n"
        "  set-stp-portfast <switch> <dev:idx> on|off\n"
        "  set-stp-bpdu-guard <switch> <dev:idx> on|off|recover\n"
        "  span       <switch> <src-dev:idx> <dst-dev:idx> | off\n"
        "  lldp       <device> on|off\n"
        "  lldp-table <device>\n"
        "  snmp       <device> on <community>|off\n"
        "  snmp-status <device>\n"
        "  snmp-name  <device> <text...>\n"
        "  snmp-contact <device> <text...>\n"
        "  snmp-location <device> <text...>\n"
        "  snmp-get   <host> <agent-ip> <community> <oid>\n"
        "  snmp-set   <host> <agent-ip> <community> <oid> <value...>\n"
        "  snmp-trap  <host> <manager-ip> <community> <trap-oid>\n"
        "  snmp-v3    <device> on <user> <none|md5|sha1> [password] [priv] | off\n"
        "  snmp-v3-status <device>\n"
        "  snmp-get3  <host> <agent-ip> <user> <none|md5|sha1> <password|-> <oid> [priv]\n"
        "  snmp-set3  <host> <agent-ip> <user> <none|md5|sha1> <password|-> <oid> <value...>\n"
        "  snmp-set3p <host> <agent-ip> <user> <md5|sha1> <password> <oid> <value...>\n"
        "  ra         <router> <dev:idx> on|off\n"
        "  ra-status  <router>\n"
        "  slaac      <device> <dev:idx> on|off\n"
        "  vrrp       <router> <dev:idx> <vrid> <virtual-ip> [priority] | <dev:idx> off | clear\n"
        "  vrrp-status <router>\n"
        "  vrrp6      <router> <dev:idx> <vrid> <virtual-ip6> [priority] | <dev:idx> off | clear\n"
        "  vrrp6-status <router>\n"
        "  lacp       <switch> <dev:idx> <key> [active|passive] | <dev:idx> off | clear\n"
        "  lacp-status <switch>\n"
        "  port-security <switch> <dev:idx> max <count> [shutdown|drop] | <dev:idx> off | clear\n"
        "  storm-control <switch> <dev:idx> broadcast|multicast <pps> | <dev:idx> off | clear\n"
        "  port-security-status <switch>\n"
        "  dhcp-snooping <switch> on|off | dhcp-snooping <switch> trust <dev:idx> on|off\n"
        "  arp-inspection <switch> on|off\n"
        "  dhcp-snooping-status <switch>\n"
        "  set-bridge <switch> <priority>\n"
        "  stp-status <switch>\n"
        "  set-link   <dev:idx> down|up|loss|dup|jitter|mtu|clear ...\n"
        "  stats      <device>\n"
        "  drop-stats <device>\n"
        "  devices | links\n"
        "  ports      <device>\n"
        "  routes     <router>\n"
        "  arp-table  <device>\n"
        "  nd6-table  <device>\n"
        "  mac-table  <switch>\n"
        "  traceroute <device> <target-ip> [max-hops]\n"
        "  traceroute6 <device> <ipv6> [max-hops]\n"
        "  export     dot|svg <file>\n"
        "  udp-echo   <device> on|off [port]\n"
        "  udp-send   <device> <ip> <dport> [df] [dscp <n>] <text...>\n"
        "  multicast-send <device> <group> <dport> <text...>\n"
        "  igmp-join  <device> <group>\n"
        "  igmp-leave <device> <group>\n"
        "  igmp-snooping <switch> on|off\n"
        "  igmp-status <switch>\n"
        "  join-group6 <device> <group6> [port-index]\n"
        "  leave-group6 <device> <group6>\n"
        "  multicast6-send <device> <group6> <dport> <text...>\n"
        "  mld-snooping <switch> on|off\n"
        "  mld-status <switch>\n"
        "  mld6-status <device>\n"
        "  tcp-listen <device> on|off [port]\n"
        "  tcp-connect <device> <ip> <port> [text...]\n"
        "  tcp-send   <device> <text...>\n"
        "  tcp-keepalive <device> on [idle interval count]|off\n"
        "  tcp-status <device>\n"
        "  tcp-backlog <device> <1-1024>\n"
        "  tcp-congestion <device> reno|cubic\n"
        "  tcp-tlp <device> on|off\n"
        "  tcp-prr <device> on|off\n"
        "  tcp-rack <device> on|off\n"
        "  tcp-pacing <device> on|off\n"
        "  tcp-plpmtud <device> on|off\n"
        "  tcp-port-range <device> <min> <max>\n"
        "  dhcp-server <device> on <start> <end> <prefix> <gateway> [dns] | off\n"
        "  dhcp-client <device> [port-index]\n"
        "  dhcp-lease-time <device> <seconds>\n"
        "  dhcp-release <device>\n"
        "  dhcp-relay <router> <dev:idx> <server-ip>|off\n"
        "  dhcp6-relay <router> <dev:idx> <server6>|off\n"
        "  dhcp6-server <device> on <start6> <end6> <prefix> [dns6] | off\n"
        "  dhcp6-client <device> [port-index]\n"
        "  dhcp6-lease-time <device> <seconds>\n"
        "  dhcp6-status <device>\n"
        "  dhcp6-pd-server <device> on <base6> <length> [count] | off\n"
        "  dhcp6-pd-client <device> [port-index]\n"
        "  dhcp6-pd-status <device>\n"
        "  ecn-mark <router> <dev:idx> on|off\n"
        "  qos-mark <router> <dev:idx> <dscp|off>\n"
        "  qos-remark <router> <dev:idx> <from-dscp> <to-dscp> | clear\n"
        "  qos-police <router> <dev:idx> <pps|off>\n"
        "  qos-shape <router> <dev:idx> <pps|off>\n"
        "  qos-priority <router> <dev:idx> <dscp|clear>\n"
        "  qos-status <router>\n"
        "  dns-server <device> on|off\n"
        "  dns-ttl    <device> <seconds>\n"
        "  dns-negative-ttl <device> <seconds>\n"
        "  dns-cache-size <device> <entries>\n"
        "  dns-ttl-bounds <device> <min> <max>\n"
        "  dns-record <device> <name> <ip> [ttl]\n"
        "  dns-aaaa   <device> <name> <ipv6> [ttl]\n"
        "  dns-cname  <device> <alias> <target> [ttl]\n"
        "  dns-mx     <device> <name> <preference> <exchange> [ttl]\n"
        "  dns-zone   <device> <zone>\n"
        "  dns-secondary <device> <zone> <primary-ip>\n"
        "  dns-notify-target <device> <zone> <ip> [ip...]\n"
        "  dns-notify <device> <zone>\n"
        "  dns-ns     <device> <owner> <nameserver>\n"
        "  dns-soa    <device> <zone> <mname> <rname> [ttl serial refresh retry expire minimum]\n"
        "  dns-query  <device> [server-ip] <name> [A|AAAA|NS|SOA|PTR|MX]\n"
        "  dns-axfr   <device> <server-ip> <zone>\n"
        "  dns-ixfr   <device> <server-ip> <zone> <serial>\n"
        "  dns-axfr-allow <device> <ip> [ip...] | any|none\n"
        "  dns-tsig   <device> <key-name> <secret> [md5|sha1|sha256]\n"
        "  dns-tsig-require <device> on|off\n"
        "  dns-update-allow <device> <ip> [ip...] | any|none\n"
        "  dns-update-add <device> <server-ip> <zone> <name> <ip> [ttl]\n"
        "  dns-update-del <device> <server-ip> <zone> <name> [A|ANY]\n"
        "  dns-update-check <device> <server-ip> <zone> <name> <ip>\n"
        "  dns-resolver <device> <ip> [ip...] | off\n"
        "  dns-retry  <device> <timeout> <attempts>\n"
        "  nat        <router> on <inside-dev:idx> <outside-dev:idx> | off\n"
        "  nat-port   <router> tcp|udp <public-port> <inside-ip> <inside-port>\n"
        "  nat-table  <router>\n"
        "  rip        <router> on|off\n"
        "  rip-status <router>\n"
        "  ospf       <router> on|off\n"
        "  ospf6      <router> on|off\n"
        "  ospf6-status <router>\n"
        "  ospf6-router-id <router> <id>\n"
        "  ospf6-area <router> <dev:idx> <area-id>\n"
        "  ospf6-area-type <router> <area-id> stub|nssa|normal\n"
        "  ospf6-virtual-link <router> <transit-area> <remote-router-id> <remote-ipv6> | clear\n"
        "  ospf6-cost <router> <dev:idx> <1-65535>\n"
        "  ospf6-passive <router> <dev:idx> on|off\n"
        "  ospf6-auth <router> <dev:idx> <none|md5|sha1|sha256> [password] [spi]\n"
        "  ospf6-external <router> <ipv6/prefix> [metric] [type1|type2]|clear\n"
        "  ospf6-default-originate <router> on|off [metric] [type1|type2]\n"
        "  ospf6-redistribute <router> connected|static|off [metric] [type1|type2]\n"
        "  ospf-status <router>\n"
        "  ospf-router-id <router> <id>\n"
        "  ospf-auth  <router> none|simple <password>|md5|sha1|sha256 <key-id> <key>\n"
        "  ospf-cost  <router> <dev:idx> <1-65535>\n"
        "  ospf-passive <router> <dev:idx> on|off\n"
        "  ospf-area  <router> <dev:idx> <area-id>\n"
        "  ospf-area-type <router> <area-id> stub|nssa|normal\n"
        "  ospf-virtual-link <router> <transit-area> <remote-router-id> | clear\n"
        "  ospf-summary <router> <area-id> <prefix> [not-advertise] | clear\n"
        "  ospf-external <router> <ip/prefix> [metric]|clear\n"
        "  ospf-default-originate <router> on|off [metric] [type1|type2]\n"
        "  ospf-redistribute <router> connected|static|off [metric] [type1|type2]\n"
        "  tcp-lite-echo   <device> on|off [port]\n"
        "  tcp-lite-echo-client <device> <ip> <port> <text...>\n"
        "  acl        <router> in|out allow|deny <src/p> <dst/p> <proto|any>\n"
        "  acl6       <router> in|out allow|deny <src6/p> <dst6/p> <proto|any>\n"
        "  bgp        <router> on|off\n"
        "  bgp-as     <router> <asn>\n"
        "  bgp-router-id <router> <ip>\n"
        "  bgp-neighbor <router> <ip> <remote-as>\n"
        "  bgp-network <router> <prefix>\n"
        "  bgp-network6 <router> <ipv6/prefix>\n"
        "  bgp-aggregate <router> <prefix> [summary-only] | clear\n"
        "  bgp-local-pref <router> <neighbor> <value>\n"
        "  bgp-med    <router> <prefix> <value>\n"
        "  bgp-prepend <router> <prefix> <count>\n"
        "  bgp-filter <router> <neighbor> in|out allow|deny <prefix>\n"
        "  bgp-as-filter <router> <neighbor> allow|deny <asn>\n"
        "  bgp-community <router> <prefix> <ASN:VALUE|clear>\n"
        "  bgp-community-filter <router> <neighbor> allow|deny <ASN:VALUE|well-known>\n"
        "  bgp-route-target <router> <prefix> <ASN:VALUE|clear>\n"
        "  bgp-route-target-filter <router> <neighbor> allow|deny <ASN:VALUE>\n"
        "  bgp-max-prefix <router> <neighbor> <max>\n"
        "  bgp-shutdown <router> <neighbor> on|off\n"
        "  bgp-reflector <router> on|off\n"
        "  bgp-rr-client <router> <neighbor> on|off\n"
        "  bgp-path   <router> <peer> <prefix> <next-hop> <asn...>\n"
        "  bgp-status <router>\n"
        "  map\n"
        "  generate   tree <depth> <fanout>\n"
        "  remove-device <name>\n"
        "  remove-port   <dev:idx>\n"
        "  disconnect    <dev:idx>\n"
        "  rename-device <old> <new>\n"
        "  set-ip     <dev:idx> <ip>/<prefix>\n"
        "  set-ip6    <dev:idx> <ipv6>\n"
        "  state      print a JSON snapshot (automation)\n"
        "  pcap       <file> | pcap off                 # capture frames to pcap\n"
        "  save       <file.yn>                         # export scene (.yn)\n"
        "  load       <file.yn>                         # build scene from .yn\n"
        "  new        reset the scene (clears topology and engine)\n"
        "  demo       build a sample 2-host + switch scene and ping\n"
        "  guide      build a guided lab: two-host, switch, vlan, ospf6, bgp, nat, vrrp\n"
        "  doctor     quick health check and suggestions\n"
        "  history [n] show recent interactive commands\n"
        "  clear      clear the terminal\n"
        "  draw [root] ASCII topology tree (aliases: tree, topology)\n"
        "  search <keyword> find commands by usage text\n"
        "  version    print the running version\n"
        "  run [d] | wait [d] | step [n] | trace on|off | lookup <device> <ip> | bench [n] | quit | help\n"
        "  .txt scripts run line-by-line; .yn scenes load; .lua runs a Lua script\n";
}

void RunScriptLine(CommandContext &ctx, const std::string &line)
{
    if (line.empty() || line[0] == '#')
        return;

    Tokens t = Tokenize(line);
    if (t.empty())
        return;

    NormalizeAliases(t);
    try
    {
        if (IsControl(t[0]))
            RunControl(ctx, t);
        else
            ExecuteCommand(*ctx.topo, t);
    }
    catch(const std::invalid_argument &e)
    {
        std::string msg = e.what();
        if(msg.rfind("unknown command", 0) == 0)
        {
            std::string hint = SuggestCommand(t[0]);
            if(!hint.empty())
                throw std::invalid_argument("unknown command '" + t[0] +
                                            "' (did you mean '" + hint +
                                            "'? try 'help')");
            throw std::invalid_argument("unknown command '" + t[0] +
                                        "' (try 'help')");
        }
        if(msg.find("unknown device") != std::string::npos ||
           msg.find("is not an end device") != std::string::npos ||
           msg.find("is not a router") != std::string::npos ||
           msg.find("is not a switch") != std::string::npos)
            msg += " (try 'devices' or 'map')";
        else if(msg.find("port") != std::string::npos)
            msg += " (try 'ports')";
        else if(msg.find("no route") != std::string::npos)
            msg += " (try 'routes' or 'routes6')";
        if(msg.find("try 'help") == std::string::npos && !t.empty())
        {
            const char *example = ExampleFor(t[0]);
            if(example)
                throw std::invalid_argument(msg + " (example: " + example +
                                            "; try 'help " + t[0] + "')");
            throw std::invalid_argument(msg + " (try 'help " + t[0] + "')");
        }
        throw;
    }
}
