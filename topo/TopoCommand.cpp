#include "TopoCommand.hpp"
#include "Topology.hpp"
#include "Export.hpp"
#include "../device/Device.hpp"
#include "../device/EndDevice.hpp"
#include "../device/Switch.hpp"
#include "../device/Router.hpp"
#include "../device/Port.hpp"
#include "../link/Link.hpp"
#include "../engine/Clock.hpp"
#include "../engine/Engine.hpp"
#include "../engine/Event.hpp"
#include "../engine/Scheduler.hpp"
#include "../core/Ipv4.hpp"
#include "../core/Ipv4Subnet.hpp"
#include "../core/Ipv6.hpp"
#include "../core/Ipv6Subnet.hpp"
#include "../core/SnmpMessage.hpp"
#include "../core/IpPacket.hpp"
#include "../core/Mac.hpp"
#include "../core/TimeUnits.hpp"
#include <sstream>
#include <stdexcept>
#include <utility>
#include <iostream>
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>
#include <map>
#include <cctype>
#include <functional>

std::vector<std::string> Tokenize(const std::string &line)
{
    std::istringstream iss(line);
    std::vector<std::string> tokens;
    std::string w;
    while (iss >> w)
        tokens.push_back(w);
    return tokens;
}

namespace
{
    struct FaultAtEvent : Event
    {
        std::function<void()> fn;
        explicit FaultAtEvent(std::function<void()> f) : fn(std::move(f)) {}
        void Execute(Engine &) override
        {
            if(fn)
                fn();
        }
        const char *Name() const override { return "fault-at"; }
    };

    const char *DeviceKind(const Device *d)
    {
        if(dynamic_cast<const Router *>(d)) return "router";
        if(dynamic_cast<const Switch *>(d)) return "switch";
        return "end";
    }

    const char *ProtoName(uint8_t proto)
    {
        if(proto == IpPacket::kTcp) return "tcp";
        if(proto == IpPacket::kUdp) return "udp";
        if(proto == IpPacket::kIcmp) return "icmp";
        return "other";
    }

    uint64_t ParseLinkRate(const std::string &s)
    {
        if(s.empty())
            throw std::invalid_argument("rate must be <bps>|10g|25g|100g|400g");
        double mult = 1.0;
        std::string num = s;
        char last = s.back();
        if(last == 'g' || last == 'G') { mult = 1e9; num = s.substr(0, s.size() - 1); }
        else if(last == 'm' || last == 'M') { mult = 1e6; num = s.substr(0, s.size() - 1); }
        if(num.empty())
            throw std::invalid_argument("rate must be <bps>|10g|25g|100g|400g");
        double value = std::stod(num) * mult;
        if(value < 0.0 || value > 1e13)
            throw std::invalid_argument("link rate out of range");
        return uint64_t(value);
    }

    uint32_t ParseBgpCommunity(const std::string &s)
    {
        if (s == "internet") return 0;
        if (s == "no-export") return Router::kBgpNoExport;
        if (s == "no-advertise") return Router::kBgpNoAdvertise;
        if (s == "no-export-subconfed") return Router::kBgpNoExportSubconfed;
        std::size_t colon = s.find(':');
        if(colon == std::string::npos || colon == 0 ||
           colon + 1 >= s.size())
            throw std::invalid_argument("BGP community must be ASN:VALUE or a well-known name");
        unsigned long hi = std::stoul(s.substr(0, colon));
        unsigned long lo = std::stoul(s.substr(colon + 1));
        if(hi > 65535 || lo > 65535)
            throw std::invalid_argument("BGP community ASN/value out of range");
        return (uint32_t(hi) << 16) | uint32_t(lo);
    }

    uint64_t ParseBgpRouteTarget(const std::string &s)
    {
        std::size_t colon = s.find(':');
        if(colon == std::string::npos || colon == 0 ||
           colon + 1 >= s.size())
            throw std::invalid_argument("route target must be ASN:VALUE");
        unsigned long hi = std::stoul(s.substr(0, colon));
        unsigned long long lo = std::stoull(s.substr(colon + 1));
        if(hi > 65535 || lo > 0xFFFFFFFFull)
            throw std::invalid_argument("route target ASN/value out of range");
        return (uint64_t(0x0002) << 48) | (uint64_t(hi) << 32) | lo;
    }

    const char *OspfIfName(uint8_t s)
    {
        switch(s)
        {
        case Router::OspfIfWaiting: return "Waiting";
        case Router::OspfIfDr: return "DR";
        case Router::OspfIfBdr: return "BDR";
        case Router::OspfIfDrOther: return "DROther";
        default: return "Down";
        }
    }

    const char *OspfNbrName(uint8_t s)
    {
        switch(s)
        {
        case Router::OspfNbrInit: return "Init";
        case Router::OspfNbrTwoWay: return "2-Way";
        case Router::OspfNbrExStart: return "ExStart";
        case Router::OspfNbrExchange: return "Exchange";
        case Router::OspfNbrLoading: return "Loading";
        case Router::OspfNbrFull: return "Full";
        default: return "Down";
        }
    }

    const char *TcpStateName(int s)
    {
        switch(s)
        {
        case TcpConnection::Listening: return "Listening";
        case TcpConnection::SynSent: return "SynSent";
        case TcpConnection::SynRcvd: return "SynRcvd";
        case TcpConnection::Established: return "Established";
        case TcpConnection::FinWait1: return "FinWait1";
        case TcpConnection::FinWait2: return "FinWait2";
        case TcpConnection::CloseWait: return "CloseWait";
        case TcpConnection::Closing: return "Closing";
        case TcpConnection::LastAck: return "LastAck";
        case TcpConnection::TimeWait: return "TimeWait";
        default: return "Closed";
        }
    }

    const char *PortState(const Port *p)
    {        const Switch *sw = dynamic_cast<const Switch *>(p->owner);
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

    Mac MakeMac(std::uint32_t id)
    {
        Mac m(0x02, 0x00, 0x00, 0x00, 0x00, 0x00);
        m.bytes[2] = uint8_t((id >> 24) & 0xFF);
        m.bytes[3] = uint8_t((id >> 16) & 0xFF);
        m.bytes[4] = uint8_t((id >> 8) & 0xFF);
        m.bytes[5] = uint8_t(id & 0xFF);
        return m;
    }

    void GenerateTree(Topology &topo, unsigned depth, unsigned fanout)
    {
        if(depth == 0 || depth > 8 || fanout < 1 || fanout > 10)
            throw std::invalid_argument("generate: depth 1-8, fanout 1-10");

        long double total = 0.0L, term = 1.0L, leaves = 1.0L;
        for(unsigned i = 0; i <= depth; ++i)
        {
            total += term;
            if(i < depth) term *= fanout;
            leaves = term;
        }
        if(total > 3000.0L)
            throw std::invalid_argument("generate: topology too large");
        if(leaves > 250.0L)
            throw std::invalid_argument("generate: too many leaves for /24");

        std::uint32_t macId = 1;
        unsigned swCount = 1;
        unsigned hostCount = 0;

        topo.AddSwitch("SW1");
        std::vector<std::string> level;
        level.push_back("SW1");

        for(unsigned d = 0; d < depth; ++d)
        {
            std::vector<std::string> next;
            for(const std::string &parent : level)
            {
                for(unsigned f = 0; f < fanout; ++f)
                {
                    std::string child = "SW" + std::to_string(++swCount);
                    std::size_t pIdx = topo.FindDevice(parent)->portList.size();
                    topo.AddSwitch(child);
                    topo.AddPort(parent, MakeMac(macId++));
                    topo.AddPort(child, MakeMac(macId++));
                    topo.Connect(parent, pIdx, child, 0);
                    next.push_back(child);
                }
            }
            level.swap(next);
        }

        for(const std::string &leaf : level)
        {
            std::string host = "H" + std::to_string(++hostCount);
            topo.AddEndDevice(host);
            topo.AddPort(host, MakeMac(macId++),
                         Ipv4(10, 0, 0, uint8_t(1 + hostCount)), 24);
            std::size_t leafIdx = topo.FindDevice(leaf)->portList.size();
            topo.AddPort(leaf, MakeMac(macId++));
            topo.Connect(host, 0, leaf, leafIdx);
        }

        std::cout << "generated tree: " << swCount << " switches, "
                  << hostCount << " hosts\n";
    }

    std::pair<std::string, std::size_t> ParsePortRef(const std::string &s)
    {
        auto pos = s.find(':');
        if (pos == std::string::npos)
            throw std::invalid_argument("expected <device>:<index>, got '" + s + "'");
        std::string name = s.substr(0, pos);
        std::size_t idx = std::stoul(s.substr(pos + 1));
        return { name, idx };
    }

    void ParseIpPrefix(const std::string &s, Ipv4 &ip, uint8_t &prefix)
    {
        auto pos = s.find('/');
        if (pos == std::string::npos)
            throw std::invalid_argument("expected <ip>/<prefix>, got '" + s + "'");

        if (!Ipv4::TryParse(s.substr(0, pos), ip))
            throw std::invalid_argument("bad ip in '" + s + "'");

        std::string right = s.substr(pos + 1);
        if (right.empty())
            throw std::invalid_argument("bad prefix in '" + s + "'");

        unsigned p = 0;
        for (char c : right)
        {
            if (c < '0' || c > '9')
                throw std::invalid_argument("bad prefix in '" + s + "'");
            p = p * 10 + unsigned(c - '0');
            if (p > 32)
                throw std::invalid_argument("prefix out of range in '" + s + "'");
        }
        prefix = uint8_t(p);
    }
}

void ExecuteCommand(Topology &topo, const std::vector<std::string> &t)
{
    if (t.empty())
        return;

    const std::string &cmd = t[0];

    if (cmd == "add-device")
    {
        if (t.size() != 3)
            throw std::invalid_argument("add-device <name> end|switch|router");
        if (t[2] == "end")
            topo.AddEndDevice(t[1]);
        else if (t[2] == "switch")
            topo.AddSwitch(t[1]);
        else if (t[2] == "router")
            topo.AddRouter(t[1]);
        else
            throw std::invalid_argument("unknown device kind '" + t[2] + "'");
    }
    else if (cmd == "add-port")
    {
        if (t.size() != 3 && t.size() != 4)
            throw std::invalid_argument("add-port <device> <mac> [<ip>/<prefix>]");

        Mac mac(t[2]);
        if (t.size() == 3)
        {
            topo.AddPort(t[1], mac);
        }
        else
        {
            Ipv4 ip;
            uint8_t prefix = 0;
            ParseIpPrefix(t[3], ip, prefix);
            topo.AddPort(t[1], mac, ip, prefix);
        }
    }
    else if (cmd == "connect")
    {
        if (t.size() != 3 && t.size() != 4)
            throw std::invalid_argument("connect <dev:idx> <dev:idx> [delay]");

        auto a = ParsePortRef(t[1]);
        auto b = ParsePortRef(t[2]);
        uint64_t delay = Seconds(1);
        if (t.size() == 4 && !ParseSecondsOrSuffixed(t[3], delay))
            throw std::invalid_argument("connect <dev:idx> <dev:idx> [delay]");
        topo.Connect(a.first, a.second, b.first, b.second, delay);
    }
    else if (cmd == "add-route")
    {
        if (t.size() != 4)
            throw std::invalid_argument("add-route <router> <dst/p> <next-hop-ip>");

        Ipv4Subnet dst(t[2]);
        Ipv4 nextHop(t[3]);
        topo.AddRoute(t[1], dst, nextHop);
    }
    else if (cmd == "add-route6")
    {
        if (t.size() != 4)
            throw std::invalid_argument("add-route6 <router> <dst6/prefix> <next-hop-ip6>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        Ipv6Subnet dst;
        Ipv6 nextHop;
        if (!Ipv6Subnet::TryParse(t[2], dst))
            throw std::invalid_argument("invalid IPv6 destination");
        if (!Ipv6::TryParse(t[3], nextHop))
            throw std::invalid_argument("invalid IPv6 next hop");
        r->AddRoute6(dst, nextHop, false);
    }
    else if (cmd == "pbr")
    {
        if (t.size() < 2)
            throw std::invalid_argument("pbr <router> ...");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        if (t.size() == 3 && t[2] == "clear")
        {
            r->pbrRules.clear();
            return;
        }
        if (t.size() != 6)
            throw std::invalid_argument("pbr <router> <src/p> <dst/p> <proto|any> <next-hop> | pbr <router> clear");
        PbrRule rule;
        rule.src = Ipv4Subnet(t[2]);
        rule.dst = Ipv4Subnet(t[3]);
        if (t[4] == "any") rule.proto = 0;
        else if (t[4] == "tcp") rule.proto = IpPacket::kTcp;
        else if (t[4] == "udp") rule.proto = IpPacket::kUdp;
        else if (t[4] == "icmp") rule.proto = IpPacket::kIcmp;
        else
        {
            unsigned proto = std::stoul(t[4]);
            if (proto > 255)
                throw std::invalid_argument("pbr protocol out of range");
            rule.proto = uint8_t(proto);
        }
        rule.nextHop = Ipv4(t[5]);
        r->pbrRules.push_back(rule);
    }
    else if (cmd == "pbr-status")
    {
        if (t.size() != 2)
            throw std::invalid_argument("pbr-status <router>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        std::cout << "pbr " << t[1] << ":\n";
        for (std::size_t i = 0; i < r->pbrRules.size(); ++i)
        {
            const PbrRule &rule = r->pbrRules[i];
            std::cout << "  " << i << " " << rule.src.ToString() << " "
                      << rule.dst.ToString() << " proto="
                      << (rule.proto == 0 ? std::string("any")
                                          : ProtoName(rule.proto))
                      << " next=" << rule.nextHop.ToString() << "\n";
        }
    }
    else if (cmd == "mroute")
    {
        if (t.size() < 2)
            throw std::invalid_argument("mroute <router> ...");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        if (t.size() == 3 && t[2] == "clear")
        {
            r->mroutes.clear();
            return;
        }
        if (t.size() < 5)
            throw std::invalid_argument("mroute <router> <group> <in-dev:idx> <out-dev:idx...> | clear");
        Ipv4 group(t[2]);
        if ((group.value & 0xF0000000u) != 0xE0000000u)
            throw std::invalid_argument("mroute group must be 224.0.0.0/4");
        auto inRef = ParsePortRef(t[3]);
        if (inRef.first != t[1] || inRef.second >= r->portList.size())
            throw std::invalid_argument("mroute input port must belong to the router");
        Mroute mr;
        mr.in = r->portList[inRef.second];
        for (std::size_t i = 4; i < t.size(); ++i)
        {
            auto ref = ParsePortRef(t[i]);
            if (ref.first != t[1] || ref.second >= r->portList.size())
                throw std::invalid_argument("mroute output port must belong to the router");
            Port *p = r->portList[ref.second];
            if (p != mr.in)
                mr.out.push_back(p);
        }
        r->mroutes[group] = mr;
    }
    else if (cmd == "mroute-status")
    {
        if (t.size() != 2)
            throw std::invalid_argument("mroute-status <router>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        std::cout << "mroute " << t[1] << ":\n";
        for (const auto &kv : r->mroutes)
        {
            std::size_t inIdx = 0;
            for (std::size_t i = 0; i < r->portList.size(); ++i)
                if (r->portList[i] == kv.second.in) { inIdx = i; break; }
            std::cout << "  " << kv.first.ToString() << " in=p" << inIdx
                      << " out=";
            for (std::size_t i = 0; i < kv.second.out.size(); ++i)
            {
                std::size_t outIdx = 0;
                for (std::size_t j = 0; j < r->portList.size(); ++j)
                    if (r->portList[j] == kv.second.out[i]) { outIdx = j; break; }
                if (i) std::cout << ",";
                std::cout << "p" << outIdx;
            }
            std::cout << "\n";
        }
    }
    else if (cmd == "mroute6")
    {
        if (t.size() < 2)
            throw std::invalid_argument("mroute6 <router> ...");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        if (t.size() == 3 && t[2] == "clear")
        {
            r->mroutes6.clear();
            return;
        }
        if (t.size() < 5)
            throw std::invalid_argument("mroute6 <router> <group6> <in-dev:idx> <out-dev:idx...> | clear");
        Ipv6 group;
        if (!Ipv6::TryParse(t[2], group) || group.bytes[0] != 0xFF)
            throw std::invalid_argument("mroute6 group must be an IPv6 multicast address");
        auto inRef = ParsePortRef(t[3]);
        if (inRef.first != t[1] || inRef.second >= r->portList.size())
            throw std::invalid_argument("mroute6 input port must belong to the router");
        Mroute6 mr;
        mr.in = r->portList[inRef.second];
        for (std::size_t i = 4; i < t.size(); ++i)
        {
            auto ref = ParsePortRef(t[i]);
            if (ref.first != t[1] || ref.second >= r->portList.size())
                throw std::invalid_argument("mroute6 output port must belong to the router");
            Port *p = r->portList[ref.second];
            if (p != mr.in)
                mr.out.push_back(p);
        }
        r->mroutes6[group] = mr;
    }
    else if (cmd == "mroute6-status")
    {
        if (t.size() != 2)
            throw std::invalid_argument("mroute6-status <router>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        std::cout << "mroute6 " << t[1] << ":\n";
        for (const auto &kv : r->mroutes6)
        {
            std::size_t inIdx = 0;
            for (std::size_t i = 0; i < r->portList.size(); ++i)
                if (r->portList[i] == kv.second.in) { inIdx = i; break; }
            std::cout << "  " << kv.first.ToString() << " in=p" << inIdx
                      << " out=";
            for (std::size_t i = 0; i < kv.second.out.size(); ++i)
            {
                std::size_t outIdx = 0;
                for (std::size_t j = 0; j < r->portList.size(); ++j)
                    if (r->portList[j] == kv.second.out[i]) { outIdx = j; break; }
                if (i) std::cout << ",";
                std::cout << "p" << outIdx;
            }
            std::cout << "\n";
        }
    }
    else if (cmd == "pim")
    {
        if (t.size() < 3)
            throw std::invalid_argument("pim <router> on <rp-ip> | off");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        if (t[2] == "off")
        {
            if (t.size() != 3)
                throw std::invalid_argument("pim <router> off");
            r->SetPim(false, Ipv4::Any());
            return;
        }
        if (t[2] != "on" || t.size() != 4)
            throw std::invalid_argument("pim <router> on <rp-ip|auto>");
        if(t[3] == "auto")
        {
            r->SetPim(true, Ipv4::Any());
            r->SendPimBootstrap();
            return;
        }
        Ipv4 rp(t[3]);
        if(rp.value == 0)
            throw std::invalid_argument("PIM RP must be a unicast IPv4 address");
        r->SetPim(true, rp);
    }
    else if (cmd == "pim-status")
    {
        if (t.size() != 2)
            throw std::invalid_argument("pim-status <router>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        std::cout << "pim " << t[1]
                  << " enabled=" << (r->pimEnabled ? "on" : "off")
                  << " rp=" << r->PimActiveRp().ToString()
                  << " bsr=" << r->pimBsr.ToString()
                  << " role=" << (r->PimIsRp() ? "rp" : "dr")
                  << " neighbors=" << r->pimNeighbors.size()
                  << " joins=" << r->pimJoins
                  << " prunes=" << r->pimPrunes
                  << " registers=" << r->pimRegisters
                  << " register-rx=" << r->pimRegisterRx
                  << " regstops=" << r->pimRegStops
                  << " spt=" << r->pimSptJoins << "\n";
        for (const auto &kv : r->pimOutPorts)
        {
            std::cout << "  group " << kv.first.ToString() << " out=";
            bool firstPort = true;
            for (Port *p : kv.second)
            {
                std::size_t idx = 0;
                for (std::size_t i = 0; i < r->portList.size(); ++i)
                    if (r->portList[i] == p) { idx = i; break; }
                if (!firstPort) std::cout << ",";
                firstPort = false;
                std::cout << "p" << idx;
            }
            std::cout << "\n";
        }
        for (const auto &a : r->pimRpSet)
        {
            std::cout << "  rp " << a.rp.ToString()
                      << " priority=" << unsigned(a.priority)
                      << " group=" << a.group.ToString()
                      << "/" << unsigned(a.prefixLen) << "\n";
            std::cout << "  select " << a.group.ToString()
                      << "/" << unsigned(a.prefixLen)
                      << " -> " << r->PimRpForGroup(a.group).ToString()
                      << "\n";
        }
    }
    else if (cmd == "pim-bsr")
    {
        if (t.size() != 4)
            throw std::invalid_argument("pim-bsr <router> on|off <priority>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        if (t[2] == "off")
        {
            r->pimBsrCandidate = false;
            return;
        }
        if (t[2] != "on")
            throw std::invalid_argument("pim-bsr <router> on|off <priority>");
        unsigned prio = std::stoul(t[3]);
        if (prio > 255)
            throw std::invalid_argument("PIM BSR priority must be 0..255");
        r->pimBsrCandidate = true;
        r->pimBsrPriority = uint8_t(prio);
        r->SendPimBootstrap();
    }
    else if (cmd == "pim-crp")
    {
        if (t.size() == 3 && t[2] == "clear")
        {
            Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
            if (!r)
                throw std::invalid_argument("'" + t[1] + "' is not a router");
            r->pimLocalRp.clear();
            return;
        }
        if (t.size() != 5 && t.size() != 6)
            throw std::invalid_argument("pim-crp <router> on <rp-ip> <priority> [group/prefix|default] | clear");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        if (t[2] != "on")
            throw std::invalid_argument("pim-crp <router> on <rp-ip> <priority>");
        Ipv4 rp(t[3]);
        unsigned prio = std::stoul(t[4]);
        if (rp.value == 0 || prio > 255)
            throw std::invalid_argument("invalid PIM candidate RP");
        Router::PimRpAdv adv;
        adv.rp = rp;
        adv.priority = uint8_t(prio);
        if (t.size() == 6)
        {
            if (t[5] == "default")
            {
                adv.group = Ipv4(0xE0000000u);
                adv.prefixLen = 4;
            }
            else
            {
                Ipv4Subnet sub;
                if (!Ipv4Subnet::TryParse(t[5], sub))
                    throw std::invalid_argument("invalid PIM group prefix");
                adv.group = sub.network;
                adv.prefixLen = sub.prefix;
            }
        }
        r->PimAddCrp(adv);
    }
    else if (cmd == "pim6")
    {
        if (t.size() < 3)
            throw std::invalid_argument("pim6 <router> on <rp-ip6> | off");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        if (t[2] == "off")
        {
            if (t.size() != 3)
                throw std::invalid_argument("pim6 <router> off");
            r->SetPim6(false, Ipv6());
            return;
        }
        if (t[2] != "on" || t.size() != 4)
            throw std::invalid_argument("pim6 <router> on <rp-ip6|auto>");
        if(t[3] == "auto")
        {
            r->SetPim6(true, Ipv6());
            r->SendPim6Bootstrap();
            return;
        }
        Ipv6 rp;
        if (!Ipv6::TryParse(t[3], rp) || rp.IsAny())
            throw std::invalid_argument("PIM6 RP must be an IPv6 address");
        r->SetPim6(true, rp);
    }
    else if (cmd == "pim6-status")
    {
        if (t.size() != 2)
            throw std::invalid_argument("pim6-status <router>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        std::cout << "pim6 " << t[1]
                  << " enabled=" << (r->pim6Enabled ? "on" : "off")
                  << " rp=" << r->Pim6ActiveRp().ToString()
                  << " bsr=" << r->pim6Bsr.ToString()
                  << " role=" << (r->Pim6IsRp() ? "rp" : "dr")
                  << " neighbors=" << r->pim6Neighbors.size()
                  << " joins=" << r->pim6Joins
                  << " prunes=" << r->pim6Prunes
                  << " registers=" << r->pim6Registers
                  << " register-rx=" << r->pim6RegisterRx
                  << " regstops=" << r->pim6RegStops
                  << " spt=" << r->pim6SptJoins << "\n";
        for (const auto &kv : r->pim6OutPorts)
        {
            std::cout << "  group " << kv.first.ToString() << " out=";
            bool firstPort = true;
            for (Port *p : kv.second)
            {
                std::size_t idx = 0;
                for (std::size_t i = 0; i < r->portList.size(); ++i)
                    if (r->portList[i] == p) { idx = i; break; }
                if (!firstPort) std::cout << ",";
                firstPort = false;
                std::cout << "p" << idx;
            }
            std::cout << "\n";
        }
        for (const auto &a : r->pim6RpSet)
        {
            std::cout << "  rp " << a.rp.ToString()
                      << " priority=" << unsigned(a.priority)
                      << " group=" << a.group.ToString()
                      << "/" << unsigned(a.prefixLen) << "\n";
            std::cout << "  select " << a.group.ToString()
                      << "/" << unsigned(a.prefixLen)
                      << " -> " << r->Pim6RpForGroup(a.group).ToString()
                      << "\n";
        }
    }
    else if (cmd == "pim6-bsr")
    {
        if (t.size() != 4)
            throw std::invalid_argument("pim6-bsr <router> on|off <priority>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        if (t[2] == "off")
        {
            r->pim6BsrCandidate = false;
            return;
        }
        if (t[2] != "on")
            throw std::invalid_argument("pim6-bsr <router> on|off <priority>");
        unsigned prio = std::stoul(t[3]);
        if (prio > 255)
            throw std::invalid_argument("PIM6 BSR priority must be 0..255");
        r->pim6BsrCandidate = true;
        r->pim6BsrPriority = uint8_t(prio);
        r->SendPim6Bootstrap();
    }
    else if (cmd == "pim6-crp")
    {
        if (t.size() == 3 && t[2] == "clear")
        {
            Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
            if (!r)
                throw std::invalid_argument("'" + t[1] + "' is not a router");
            r->pim6LocalRp.clear();
            return;
        }
        if (t.size() != 5 && t.size() != 6)
            throw std::invalid_argument("pim6-crp <router> on <rp-ip6> <priority> [group6/prefix|default] | clear");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        if (t[2] != "on")
            throw std::invalid_argument("pim6-crp <router> on <rp-ip6> <priority>");
        Ipv6 rp;
        if (!Ipv6::TryParse(t[3], rp) || rp.IsAny())
            throw std::invalid_argument("invalid PIM6 candidate RP");
        unsigned prio = std::stoul(t[4]);
        if (prio > 255)
            throw std::invalid_argument("invalid PIM6 candidate RP");
        Router::Pim6RpAdv adv;
        adv.rp = rp;
        adv.priority = uint8_t(prio);
        if (t.size() == 6)
        {
            if (t[5] == "default")
            {
                adv.group = Ipv6("ff00::");
                adv.prefixLen = 8;
            }
            else
            {
                Ipv6Subnet sub;
                if (!Ipv6Subnet::TryParse(t[5], sub))
                    throw std::invalid_argument("invalid PIM6 group prefix");
                adv.group = sub.network;
                adv.prefixLen = sub.prefix;
            }
        }
        r->Pim6AddCrp(adv);
    }
    else if (cmd == "vrf")
    {
        if (t.size() < 2)
            throw std::invalid_argument("vrf <router> ...");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        if (t.size() == 4 && t[2] == "create")
        {
            r->vrfStatic[t[3]];
            r->RebuildVrfTables();
            return;
        }
        if (t.size() != 4)
            throw std::invalid_argument("vrf <router> create <name> | vrf <router> <dev:idx> <name|default>");
        auto ref = ParsePortRef(t[2]);
        if (ref.first != t[1] || ref.second >= r->portList.size())
            throw std::invalid_argument("vrf port must belong to the router");
        Port *port = r->portList[ref.second];
        if (t[3] == "default")
            r->portVrf.erase(port);
        else
            r->portVrf[port] = t[3];
        r->RebuildVrfTables();
    }
    else if (cmd == "vrf-route")
    {
        if (t.size() != 5)
            throw std::invalid_argument("vrf-route <router> <vrf> <dst/p> <next-hop>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        r->vrfStatic[t[2]].push_back(Route(Ipv4Subnet(t[3]), Ipv4(t[4]), false));
        r->RebuildVrfTables();
    }
    else if (cmd == "vrf-status")
    {
        if (t.size() != 2)
            throw std::invalid_argument("vrf-status <router>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        std::cout << "vrf " << t[1] << ":\n";
        for (const auto &kv : r->portVrf)
        {
            std::size_t idx = 0;
            for (std::size_t i = 0; i < r->portList.size(); ++i)
                if (r->portList[i] == kv.first) { idx = i; break; }
            std::cout << "  p" << idx << " vrf=" << kv.second << "\n";
        }
        for (const auto &kv : r->vrfStatic)
        {
            for (const Route &rt : kv.second)
                std::cout << "  route " << kv.first << " " << rt.dst.ToString()
                          << " -> " << rt.nextHop.ToString() << "\n";
        }
    }
    else if (cmd == "set-vlan")
    {
        if (t.size() != 3)
            throw std::invalid_argument("set-vlan <dev:idx> <vid>");

        auto ref = ParsePortRef(t[1]);
        unsigned vid = std::stoul(t[2]);
        if (vid > 4094)
            throw std::invalid_argument("vlan id out of range");

        Port *p = topo.FindPort(ref.first, ref.second);
        p->vlan = uint16_t(vid);
        p->tagged = false;
    }
    else if (cmd == "set-trunk")
    {
        if (t.size() != 2 && t.size() != 3)
            throw std::invalid_argument("set-trunk <dev:idx> [native-vid]");

        auto ref = ParsePortRef(t[1]);
        unsigned native = (t.size() == 3) ? std::stoul(t[2]) : 1;
        if (native > 4094)
            throw std::invalid_argument("native vlan id out of range");

        Port *p = topo.FindPort(ref.first, ref.second);
        p->tagged = true;
        p->vlan = uint16_t(native);
    }
    else if (cmd == "arp")
    {
        if (t.size() != 3)
            throw std::invalid_argument("arp <device> <target-ip>");

        Device *d = topo.FindDevice(t[1]);
        EndDevice *e = dynamic_cast<EndDevice *>(d);
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        e->SendArpRequest(Ipv4(t[2]));
    }
    else if (cmd == "set-gateway")
    {
        if (t.size() != 3)
            throw std::invalid_argument("set-gateway <device> <gw-ip>");
        Device *d = topo.FindDevice(t[1]);
        EndDevice *e = dynamic_cast<EndDevice *>(d);
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        e->SetGateway(Ipv4(t[2]));
    }
    else if (cmd == "set-gateway6")
    {
        if (t.size() != 3)
            throw std::invalid_argument("set-gateway6 <device> <gw-ipv6>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        Ipv6 gw;
        if (!Ipv6::TryParse(t[2], gw))
            throw std::invalid_argument("invalid IPv6 gateway");
        e->SetGateway6(gw);
    }
    else if (cmd == "ping")
    {
        if (t.size() != 3 && t.size() != 4)
            throw std::invalid_argument("ping <device> <target-ip> [ttl]");
        Device *d = topo.FindDevice(t[1]);
        EndDevice *e = dynamic_cast<EndDevice *>(d);
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");

        uint8_t ttl = IpPacket::kDefaultTtl;
        if (t.size() == 4)
        {
            unsigned x = std::stoul(t[3]);
            if (x == 0 || x > 255)
                throw std::invalid_argument("ttl out of range");
            ttl = uint8_t(x);
        }
        e->SendPing(Ipv4(t[2]), 0, ttl);
    }
    else if (cmd == "ping6")
    {
        if (t.size() != 3 && t.size() != 4)
            throw std::invalid_argument("ping6 <device> <ipv6> [payload-bytes]");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        Ipv6 target;
        if (!Ipv6::TryParse(t[2], target))
            throw std::invalid_argument("invalid IPv6 address");
        std::size_t payload = 56;
        if (t.size() == 4)
        {
            unsigned long n = std::stoul(t[3]);
            if (n > 60000)
                throw std::invalid_argument("ping6 payload must be 0..60000 bytes");
            payload = std::size_t(n);
        }
        e->Ping6(target, payload);
    }
    else if (cmd == "ra")
    {
        if (t.size() != 4 || (t[3] != "on" && t[3] != "off"))
            throw std::invalid_argument("ra <router> <dev:idx> on|off");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        auto ref = ParsePortRef(t[2]);
        if (ref.first != t[1] || ref.second >= r->portList.size())
            throw std::invalid_argument("ra port must belong to the router");
        Port *port = r->portList[ref.second];
        if (t[3] == "on" && !port->hasIp6)
            throw std::invalid_argument("ra port needs an IPv6 address");
        r->raEnabled[port] = t[3] == "on";
        if (t[3] == "on")
        {
            r->SendRa(port);
            r->StartRa();
        }
        else
            r->StartRa();
    }
    else if (cmd == "ra-status")
    {
        if (t.size() != 2)
            throw std::invalid_argument("ra-status <router>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        std::cout << "ra " << t[1] << ":\n";
        for (const auto &kv : r->raEnabled)
        {
            std::size_t idx = 0;
            for (std::size_t i = 0; i < r->portList.size(); ++i)
                if (r->portList[i] == kv.first) { idx = i; break; }
            std::cout << "  p" << idx << " enabled="
                      << (kv.second ? "yes" : "no")
                      << " prefix=" << (kv.first->hasIp6
                            ? Ipv6Subnet(kv.first->ip6, kv.first->prefix6).ToString()
                            : std::string("-"))
                      << "\n";
        }
    }
    else if (cmd == "slaac")
    {
        if (t.size() != 4 || (t[3] != "on" && t[3] != "off"))
            throw std::invalid_argument("slaac <device> <dev:idx> on|off");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        auto ref = ParsePortRef(t[2]);
        if (ref.first != t[1] || ref.second >= e->portList.size())
            throw std::invalid_argument("slaac port must belong to the device");
        Port *port = e->portList[ref.second];
        if (t[3] == "on")
            e->StartSlaac(port);
        else
            port->slaac = false;
    }
    else if (cmd == "set-stp")
    {
        if (t.size() != 3)
            throw std::invalid_argument("set-stp <switch> on|off");
        Switch *sw = dynamic_cast<Switch *>(topo.FindDevice(t[1]));
        if (!sw)
            throw std::invalid_argument("'" + t[1] + "' is not a switch");
        if (t[2] != "on" && t[2] != "off")
            throw std::invalid_argument("set-stp <switch> on|off");
        sw->SetStpEnabled(t[2] == "on");
    }
    else if (cmd == "set-bridge")
    {
        if (t.size() != 3)
            throw std::invalid_argument("set-bridge <switch> <priority>");
        Switch *sw = dynamic_cast<Switch *>(topo.FindDevice(t[1]));
        if (!sw)
            throw std::invalid_argument("'" + t[1] + "' is not a switch");
        unsigned prio = std::stoul(t[2]);
        if (prio > 65535)
            throw std::invalid_argument("bridge priority out of range");
        sw->SetBridgePriority(uint16_t(prio));
    }
    else if (cmd == "set-stp-mode")
    {
        if (t.size() != 3)
            throw std::invalid_argument("set-stp-mode <switch> stp|rstp");
        Switch *sw = dynamic_cast<Switch *>(topo.FindDevice(t[1]));
        if (!sw)
            throw std::invalid_argument("'" + t[1] + "' is not a switch");
        if (t[2] != "stp" && t[2] != "rstp")
            throw std::invalid_argument("set-stp-mode <switch> stp|rstp");
        sw->SetStpRapid(t[2] == "rstp");
    }
    else if (cmd == "set-stp-portfast" || cmd == "set-stp-bpdu-guard")
    {
        if (t.size() != 4)
            throw std::invalid_argument(cmd + " <switch> <dev:idx> on|off");
        Switch *sw = dynamic_cast<Switch *>(topo.FindDevice(t[1]));
        if (!sw)
            throw std::invalid_argument("'" + t[1] + "' is not a switch");
        auto ref = ParsePortRef(t[2]);
        if (ref.first != t[1] || ref.second >= sw->portList.size())
            throw std::invalid_argument("port must belong to the switch");
        Port *port = sw->portList[ref.second];
        if (cmd == "set-stp-portfast")
        {
            if (t[3] != "on" && t[3] != "off")
                throw std::invalid_argument("set-stp-portfast <switch> <dev:idx> on|off");
            port->stpPortFast = t[3] == "on";
        }
        else
        {
            if (t[3] == "recover")
            {
                port->stpErrDisabled = false;
                port->stpState = StpPortState::Blocking;
                port->stpHasBest = false;
            }
            else if (t[3] == "on" || t[3] == "off")
                port->stpBpduGuard = t[3] == "on";
            else
                throw std::invalid_argument("set-stp-bpdu-guard <switch> <dev:idx> on|off|recover");
        }
        if (sw->stpEnabled)
        {
            sw->RecomputeStp();
            sw->SendBpdus();
        }
    }
    else if (cmd == "span")
    {
        if (t.size() == 3 && t[2] == "off")
        {
            Switch *sw = dynamic_cast<Switch *>(topo.FindDevice(t[1]));
            if (!sw)
                throw std::invalid_argument("'" + t[1] + "' is not a switch");
            sw->SetSpan(nullptr, nullptr);
            return;
        }
        if (t.size() != 4)
            throw std::invalid_argument("span <switch> <src-dev:idx> <dst-dev:idx> | off");
        Switch *sw = dynamic_cast<Switch *>(topo.FindDevice(t[1]));
        if (!sw)
            throw std::invalid_argument("'" + t[1] + "' is not a switch");
        auto src = ParsePortRef(t[2]);
        auto dst = ParsePortRef(t[3]);
        if (src.first != t[1] || dst.first != t[1])
            throw std::invalid_argument("span ports must belong to the switch");
        if (src.second >= sw->portList.size() ||
            dst.second >= sw->portList.size())
            throw std::invalid_argument("span port index out of range");
        if (src.second == dst.second)
            throw std::invalid_argument("span source and destination must differ");
        sw->SetSpan(sw->portList[src.second], sw->portList[dst.second]);
        std::cout << "span configured\n";
    }
    else if (cmd == "lldp")
    {
        if (t.size() != 3 || (t[2] != "on" && t[2] != "off"))
            throw std::invalid_argument("lldp <device> on|off");
        Device *d = topo.FindDevice(t[1]);
        if (!d)
            throw std::invalid_argument("unknown device '" + t[1] + "'");
        d->SetLldp(t[2] == "on");
    }
    else if (cmd == "lldp-table")
    {
        if (t.size() != 2)
            throw std::invalid_argument("lldp-table <device>");
        Device *d = topo.FindDevice(t[1]);
        if (!d)
            throw std::invalid_argument("unknown device '" + t[1] + "'");
        uint64_t now = d->clock ? d->clock->Now() : 0;
        std::cout << t[1] << " lldp:\n";
        for (const Device::LldpNeighbor &n : d->lldpNeighbors)
        {
            if (n.expires <= now)
                continue;
            std::size_t idx = 0;
            for (std::size_t i = 0; i < d->portList.size(); ++i)
                if (d->portList[i] == n.port)
                {
                    idx = i;
                    break;
                }
            std::cout << "  p" << idx << " chassis=" << n.chassis.ToString()
                      << " port=" << n.portId << "\n";
        }
    }
    else if (cmd == "snmp")
    {
        if (t.size() < 2)
            throw std::invalid_argument("snmp <device> on <community>|off");
        Device *d = topo.FindDevice(t[1]);
        if (!d)
            throw std::invalid_argument("unknown device '" + t[1] + "'");
        if (t.size() == 3 && t[2] == "off")
        {
            d->snmpEnabled = false;
            return;
        }
        if (t.size() != 4 || t[2] != "on")
            throw std::invalid_argument("snmp <device> on <community>|off");
        d->snmpEnabled = true;
        d->snmpCommunity = t[3];
        d->snmpName = t[1];
    }
    else if (cmd == "snmp-name" || cmd == "snmp-contact" ||
             cmd == "snmp-location")
    {
        if (t.size() < 3)
            throw std::invalid_argument(cmd + " <device> <text...>");
        Device *d = topo.FindDevice(t[1]);
        if (!d)
            throw std::invalid_argument("unknown device '" + t[1] + "'");
        std::string value;
        for (std::size_t i = 2; i < t.size(); ++i)
        {
            if (i > 2) value += " ";
            value += t[i];
        }
        if (cmd == "snmp-name")
            d->snmpName = value;
        else if (cmd == "snmp-contact")
            d->snmpContact = value;
        else
            d->snmpLocation = value;
    }
    else if (cmd == "snmp-status")
    {
        if (t.size() != 2)
            throw std::invalid_argument("snmp-status <device>");
        Device *d = topo.FindDevice(t[1]);
        if (!d)
            throw std::invalid_argument("unknown device '" + t[1] + "'");
        std::cout << "snmp " << t[1]
                  << " enabled=" << (d->snmpEnabled ? "yes" : "no")
                  << " name=" << d->snmpName
                  << " contact=" << d->snmpContact
                  << " location=" << d->snmpLocation
                  << " community=" << d->snmpCommunity << "\n";
    }
    else if (cmd == "snmp-v3")
    {
        if (t.size() < 3)
            throw std::invalid_argument("snmp-v3 <device> on <user> <none|md5|sha1> [password] | off");
        Device *d = topo.FindDevice(t[1]);
        if (!d)
            throw std::invalid_argument("unknown device '" + t[1] + "'");
        if (t[2] == "off")
        {
            if (t.size() != 3)
                throw std::invalid_argument("snmp-v3 <device> off");
            d->snmpV3Enabled = false;
            return;
        }
        if (t[2] != "on" || (t.size() < 5 || t.size() > 7))
            throw std::invalid_argument("snmp-v3 <device> on <user> <none|md5|sha1> [password] [priv]");
        const std::string &auth = t[4];
        if (auth != "none" && auth != "md5" && auth != "sha1")
            throw std::invalid_argument("SNMPv3 auth must be none, md5, or sha1");
        if (auth != "none" && t.size() < 6)
            throw std::invalid_argument("SNMPv3 md5/sha1 requires a password");
        bool priv = t.size() == 7 && t[6] == "priv";
        if (t.size() == 7 && !priv)
            throw std::invalid_argument("SNMPv3 privacy keyword must be priv");
        if (priv && auth == "none")
            throw std::invalid_argument("SNMPv3 privacy requires authentication");
        d->snmpV3Enabled = true;
        d->snmpEnabled = true;
        d->snmpV3User = t[3];
        d->snmpV3Auth = auth;
        d->snmpV3Pass = t.size() >= 6 ? t[5] : "";
        d->snmpV3Priv = priv;
        d->snmpV3Boots = 1;
        d->snmpV3Start = d->clock ? d->clock->Now() : 0;
        if (d->snmpV3EngineId.empty())
        {
            std::string id = t[1];
            d->snmpV3EngineId = { 0x80, 0x00, 0x00, 0x04 };
            for (char c : id)
                d->snmpV3EngineId.push_back(uint8_t(c));
        }
    }
    else if (cmd == "snmp-v3-status")
    {
        if (t.size() != 2)
            throw std::invalid_argument("snmp-v3-status <device>");
        Device *d = topo.FindDevice(t[1]);
        if (!d)
            throw std::invalid_argument("unknown device '" + t[1] + "'");
        std::cout << "snmp-v3 " << t[1]
                  << " enabled=" << (d->snmpV3Enabled ? "yes" : "no")
                  << " user=" << d->snmpV3User
                  << " auth=" << d->snmpV3Auth
                  << " priv=" << (d->snmpV3Priv ? "on" : "off")
                  << " engine=";
        for (uint8_t b : d->snmpV3EngineId)
        {
            static const char *hex = "0123456789abcdef";
            std::cout << hex[b >> 4] << hex[b & 0x0F];
        }
        std::cout << "\n";
    }
    else if (cmd == "snmp-get")
    {
        if (t.size() != 5)
            throw std::invalid_argument("snmp-get <host> <agent-ip> <community> <oid>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        std::vector<uint32_t> oid;
        if (!SnmpMessage::ParseOid(t[4], oid))
            throw std::invalid_argument("invalid SNMP OID");
        e->SnmpGet(Ipv4(t[2]), t[3], t[4]);
    }
    else if (cmd == "snmp-set")
    {
        if (t.size() < 6)
            throw std::invalid_argument("snmp-set <host> <agent-ip> <community> <oid> <value...>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        std::vector<uint32_t> oid;
        if (!SnmpMessage::ParseOid(t[4], oid))
            throw std::invalid_argument("invalid SNMP OID");
        std::string value;
        for (std::size_t i = 5; i < t.size(); ++i)
        {
            if (i > 5) value += " ";
            value += t[i];
        }
        e->SnmpSet(Ipv4(t[2]), t[3], t[4], value);
    }
    else if (cmd == "snmp-trap")
    {
        if (t.size() != 5)
            throw std::invalid_argument("snmp-trap <host> <manager-ip> <community> <trap-oid>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        std::vector<uint32_t> oid;
        if (!SnmpMessage::ParseOid(t[4], oid))
            throw std::invalid_argument("invalid SNMP trap OID");
        e->SnmpTrap(Ipv4(t[2]), t[3], t[4]);
    }
    else if (cmd == "snmp-get3")
    {
        if (t.size() != 7 && t.size() != 8)
            throw std::invalid_argument("snmp-get3 <host> <agent-ip> <user> <none|md5|sha1> <password|-> <oid> [priv]");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        if (t[4] != "none" && t[4] != "md5" && t[4] != "sha1")
            throw std::invalid_argument("SNMPv3 auth must be none, md5, or sha1");
        std::vector<uint32_t> oid;
        if (!SnmpMessage::ParseOid(t[6], oid))
            throw std::invalid_argument("invalid SNMP OID");
        std::string pass = t[5] == "-" ? "" : t[5];
        bool priv = t.size() == 8 && t[7] == "priv";
        e->SnmpGet3(Ipv4(t[2]), t[3], t[4], pass, t[6], priv);
    }
    else if (cmd == "snmp-set3")
    {
        if (t.size() < 8)
            throw std::invalid_argument("snmp-set3 <host> <agent-ip> <user> <none|md5|sha1> <password|-> <oid> <value...>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        if (t[4] != "none" && t[4] != "md5" && t[4] != "sha1")
            throw std::invalid_argument("SNMPv3 auth must be none, md5, or sha1");
        std::vector<uint32_t> oid;
        if (!SnmpMessage::ParseOid(t[6], oid))
            throw std::invalid_argument("invalid SNMP OID");
        std::string pass = t[5] == "-" ? "" : t[5];
        std::string value;
        for (std::size_t i = 7; i < t.size(); ++i)
        {
            if (i > 7) value += " ";
            value += t[i];
        }
        e->SnmpSet3(Ipv4(t[2]), t[3], t[4], pass, t[6], value);
    }
    else if (cmd == "snmp-set3p")
    {
        if (t.size() < 8)
            throw std::invalid_argument("snmp-set3p <host> <agent-ip> <user> <md5|sha1> <password> <oid> <value...>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        if (t[4] != "md5" && t[4] != "sha1")
            throw std::invalid_argument("SNMPv3 privacy requires md5 or sha1 auth");
        std::vector<uint32_t> oid;
        if (!SnmpMessage::ParseOid(t[6], oid))
            throw std::invalid_argument("invalid SNMP OID");
        std::string value;
        for (std::size_t i = 7; i < t.size(); ++i)
        {
            if (i > 7) value += " ";
            value += t[i];
        }
        e->SnmpSet3(Ipv4(t[2]), t[3], t[4], t[5], t[6], value, true);
    }
    else if (cmd == "vrrp")
    {
        if (t.size() < 2)
            throw std::invalid_argument("vrrp <router> ...");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        if (t.size() == 3 && t[2] == "clear")
        {
            r->vrrpGroups.clear();
            r->StartVrrp();
            return;
        }
        if (t.size() == 4 && t[3] == "off")
        {
            auto ref = ParsePortRef(t[2]);
            if (ref.first != t[1] || ref.second >= r->portList.size())
                throw std::invalid_argument("vrrp port must belong to the router");
            Port *port = r->portList[ref.second];
            r->vrrpGroups.erase(std::remove_if(r->vrrpGroups.begin(),
                r->vrrpGroups.end(),
                [&](const VrrpGroup &g) { return g.port == port; }),
                r->vrrpGroups.end());
            r->StartVrrp();
            return;
        }
        if (t.size() != 5 && t.size() != 6)
            throw std::invalid_argument("vrrp <router> <dev:idx> <vrid> <virtual-ip> [priority]");
        auto ref = ParsePortRef(t[2]);
        if (ref.first != t[1] || ref.second >= r->portList.size())
            throw std::invalid_argument("vrrp port must belong to the router");
        Port *port = r->portList[ref.second];
        if (!port->hasIp)
            throw std::invalid_argument("vrrp port needs an IPv4 address");
        unsigned vrid = std::stoul(t[3]);
        if (vrid == 0 || vrid > 255)
            throw std::invalid_argument("vrrp VRID must be 1-255");
        Ipv4 vip(t[4]);
        if (!port->subnet.Contains(vip))
            throw std::invalid_argument("vrrp virtual IP must be in the interface subnet");
        if (vip == port->ip)
            throw std::invalid_argument("vrrp virtual IP must differ from the interface IP");
        unsigned priority = t.size() == 6 ? std::stoul(t[5]) : 100;
        if (priority == 0 || priority > 254)
            throw std::invalid_argument("vrrp priority must be 1-254");
        r->vrrpGroups.erase(std::remove_if(r->vrrpGroups.begin(),
            r->vrrpGroups.end(),
            [&](const VrrpGroup &g) {
                return g.port == port && g.vrid == uint8_t(vrid);
            }), r->vrrpGroups.end());
        VrrpGroup g;
        g.port = port;
        g.vrid = uint8_t(vrid);
        g.vip = vip;
        g.priority = uint8_t(priority);
        g.state = VrrpGroup::Init;
        r->vrrpGroups.push_back(g);
        r->StartVrrp();
    }
    else if (cmd == "vrrp-status")
    {
        if (t.size() != 2)
            throw std::invalid_argument("vrrp-status <router>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        std::cout << "vrrp " << t[1] << ":\n";
        for (const VrrpGroup &g : r->vrrpGroups)
        {
            std::size_t idx = 0;
            for (std::size_t i = 0; i < r->portList.size(); ++i)
                if (r->portList[i] == g.port) { idx = i; break; }
            const char *state = g.state == VrrpGroup::Master ? "Master"
                              : g.state == VrrpGroup::Backup ? "Backup"
                              : "Init";
            std::cout << "  p" << idx << " vrid=" << int(g.vrid)
                      << " vip=" << g.vip.ToString()
                      << " pri=" << int(g.priority)
                      << " state=" << state
                      << " master=" << g.masterIp.ToString() << "\n";
        }
    }
    else if (cmd == "vrrp6")
    {
        if (t.size() < 2)
            throw std::invalid_argument("vrrp6 <router> ...");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        if (t.size() == 3 && t[2] == "clear")
        {
            r->vrrp6Groups.clear();
            r->StartVrrp6();
            return;
        }
        if (t.size() == 4 && t[3] == "off")
        {
            auto ref = ParsePortRef(t[2]);
            if (ref.first != t[1] || ref.second >= r->portList.size())
                throw std::invalid_argument("vrrp6 port must belong to the router");
            Port *port = r->portList[ref.second];
            r->vrrp6Groups.erase(std::remove_if(r->vrrp6Groups.begin(),
                r->vrrp6Groups.end(),
                [&](const Vrrp6Group &g) { return g.port == port; }),
                r->vrrp6Groups.end());
            r->StartVrrp6();
            return;
        }
        if (t.size() != 5 && t.size() != 6)
            throw std::invalid_argument("vrrp6 <router> <dev:idx> <vrid> <virtual-ip6> [priority]");
        auto ref = ParsePortRef(t[2]);
        if (ref.first != t[1] || ref.second >= r->portList.size())
            throw std::invalid_argument("vrrp6 port must belong to the router");
        Port *port = r->portList[ref.second];
        if (!port->hasIp6)
            throw std::invalid_argument("vrrp6 port needs an IPv6 address");
        unsigned vrid = std::stoul(t[3]);
        if (vrid == 0 || vrid > 255)
            throw std::invalid_argument("vrrp6 VRID must be 1-255");
        Ipv6 vip;
        if (!Ipv6::TryParse(t[4], vip))
            throw std::invalid_argument("invalid VRRPv3 virtual IPv6 address");
        if (!Ipv6Subnet(port->ip6, port->prefix6).Contains(vip))
            throw std::invalid_argument("vrrp6 virtual IP must be in the interface subnet");
        if (vip == port->ip6)
            throw std::invalid_argument("vrrp6 virtual IP must differ from the interface IP");
        unsigned priority = t.size() == 6 ? std::stoul(t[5]) : 100;
        if (priority == 0 || priority > 254)
            throw std::invalid_argument("vrrp6 priority must be 1-254");
        r->vrrp6Groups.erase(std::remove_if(r->vrrp6Groups.begin(),
            r->vrrp6Groups.end(),
            [&](const Vrrp6Group &g) {
                return g.port == port && g.vrid == uint8_t(vrid);
            }), r->vrrp6Groups.end());
        Vrrp6Group g;
        g.port = port;
        g.vrid = uint8_t(vrid);
        g.vip = vip;
        g.priority = uint8_t(priority);
        g.state = Vrrp6Group::Init;
        r->vrrp6Groups.push_back(g);
        r->StartVrrp6();
    }
    else if (cmd == "vrrp6-status")
    {
        if (t.size() != 2)
            throw std::invalid_argument("vrrp6-status <router>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        std::cout << "vrrp6 " << t[1] << ":\n";
        for (const Vrrp6Group &g : r->vrrp6Groups)
        {
            std::size_t idx = 0;
            for (std::size_t i = 0; i < r->portList.size(); ++i)
                if (r->portList[i] == g.port) { idx = i; break; }
            const char *state = g.state == Vrrp6Group::Master ? "Master"
                              : g.state == Vrrp6Group::Backup ? "Backup"
                              : "Init";
            std::cout << "  p" << idx << " vrid=" << int(g.vrid)
                      << " vip=" << g.vip.ToString()
                      << " pri=" << int(g.priority)
                      << " state=" << state
                      << " master=" << g.masterIp.ToString() << "\n";
        }
    }
    else if (cmd == "lacp")
    {
        if (t.size() < 2)
            throw std::invalid_argument("lacp <switch> ...");
        Switch *sw = dynamic_cast<Switch *>(topo.FindDevice(t[1]));
        if (!sw)
            throw std::invalid_argument("'" + t[1] + "' is not a switch");
        if (t.size() == 3 && t[2] == "clear")
        {
            for (Port *p : sw->portList)
            {
                p->lacpMember = false;
                p->lacpSynced = false;
                p->lacpSeen = false;
                p->lacpPartnerState = 0;
            }
            sw->macTable.clear();
            sw->StartLacp();
            return;
        }
        if (t.size() != 4 && t.size() != 5)
            throw std::invalid_argument("lacp <switch> <dev:idx> <key> [active|passive] | <dev:idx> off | clear");
        auto ref = ParsePortRef(t[2]);
        if (ref.first != t[1] || ref.second >= sw->portList.size())
            throw std::invalid_argument("lacp port must belong to the switch");
        Port *port = sw->portList[ref.second];
        if (t[3] == "off")
        {
            port->lacpMember = false;
            port->lacpSynced = false;
            port->lacpSeen = false;
            port->lacpPartnerState = 0;
            sw->macTable.clear();
            sw->StartLacp();
            return;
        }
        unsigned key = std::stoul(t[3]);
        if (key == 0 || key > 65535)
            throw std::invalid_argument("lacp key must be 1-65535");
        bool active = true;
        if (t.size() == 5)
        {
            if (t[4] == "passive") active = false;
            else if (t[4] != "active")
                throw std::invalid_argument("lacp mode must be active or passive");
        }
        port->lacpMember = true;
        port->lacpKey = uint16_t(key);
        port->lacpActive = active;
        port->lacpSynced = false;
        port->lacpSeen = false;
        port->lacpPartnerKey = 0;
        port->lacpPartnerPort = 0;
        port->lacpPartnerState = 0;
        sw->macTable.clear();
        sw->StartLacp();
    }
    else if (cmd == "lacp-status")
    {
        if (t.size() != 2)
            throw std::invalid_argument("lacp-status <switch>");
        Switch *sw = dynamic_cast<Switch *>(topo.FindDevice(t[1]));
        if (!sw)
            throw std::invalid_argument("'" + t[1] + "' is not a switch");
        std::cout << "lacp " << t[1] << ":\n";
        for (std::size_t i = 0; i < sw->portList.size(); ++i)
        {
            Port *p = sw->portList[i];
            if (!p->lacpMember)
                continue;
            std::cout << "  p" << i << " key=" << p->lacpKey
                      << " mode=" << (p->lacpActive ? "active" : "passive")
                      << " synced=" << (p->lacpSynced ? "yes" : "no")
                      << " partner-key=" << p->lacpPartnerKey
                      << " partner-port=" << p->lacpPartnerPort
                      << " partner=" << p->lacpPartnerSystem.ToString()
                      << "\n";
        }
    }
    else if (cmd == "dhcp-snooping")
    {
        if (t.size() < 2)
            throw std::invalid_argument("dhcp-snooping <switch> ...");
        Switch *sw = dynamic_cast<Switch *>(topo.FindDevice(t[1]));
        if (!sw)
            throw std::invalid_argument("'" + t[1] + "' is not a switch");
        if (t.size() == 3 && (t[2] == "on" || t[2] == "off"))
        {
            sw->dhcpSnooping = t[2] == "on";
            if (!sw->dhcpSnooping)
            {
                sw->dhcpBindings.clear();
                sw->dhcpClientPorts.clear();
            }
            return;
        }
        if (t.size() == 5 && t[2] == "trust")
        {
            auto ref = ParsePortRef(t[3]);
            if (ref.first != t[1] || ref.second >= sw->portList.size())
                throw std::invalid_argument("trust port must belong to the switch");
            if (t[4] != "on" && t[4] != "off")
                throw std::invalid_argument("dhcp-snooping trust <switch> <dev:idx> on|off");
            sw->dhcpTrusted[sw->portList[ref.second]] = t[4] == "on";
            return;
        }
        throw std::invalid_argument("dhcp-snooping <switch> on|off | dhcp-snooping <switch> trust <dev:idx> on|off");
    }
    else if (cmd == "arp-inspection")
    {
        if (t.size() != 3 || (t[2] != "on" && t[2] != "off"))
            throw std::invalid_argument("arp-inspection <switch> on|off");
        Switch *sw = dynamic_cast<Switch *>(topo.FindDevice(t[1]));
        if (!sw)
            throw std::invalid_argument("'" + t[1] + "' is not a switch");
        sw->arpInspection = t[2] == "on";
    }
    else if (cmd == "dhcp-snooping-status")
    {
        if (t.size() != 2)
            throw std::invalid_argument("dhcp-snooping-status <switch>");
        Switch *sw = dynamic_cast<Switch *>(topo.FindDevice(t[1]));
        if (!sw)
            throw std::invalid_argument("'" + t[1] + "' is not a switch");
        uint64_t now = sw->clock ? sw->clock->Now() : 0;
        sw->AgeDhcpBindings(now);
        std::cout << "dhcp-snooping " << t[1]
                  << " snooping=" << (sw->dhcpSnooping ? "on" : "off")
                  << " arp-inspection=" << (sw->arpInspection ? "on" : "off")
                  << " bindings=" << sw->dhcpBindings.size() << "\n";
        for (std::size_t i = 0; i < sw->portList.size(); ++i)
        {
            auto it = sw->dhcpTrusted.find(sw->portList[i]);
            if (it != sw->dhcpTrusted.end() && it->second)
                std::cout << "  trust p" << i << "\n";
        }
        for (const auto &kv : sw->dhcpBindings)
        {
            std::size_t idx = 0;
            for (std::size_t i = 0; i < sw->portList.size(); ++i)
                if (sw->portList[i] == kv.second.port) { idx = i; break; }
            std::cout << "  binding " << kv.first.ToString()
                      << " mac=" << kv.second.mac.ToString()
                      << " p" << idx
                      << " expires=" << kv.second.expires << "\n";
        }
    }
    else if (cmd == "port-security")
    {
        if (t.size() < 2)
            throw std::invalid_argument("port-security <switch> ...");
        Switch *sw = dynamic_cast<Switch *>(topo.FindDevice(t[1]));
        if (!sw)
            throw std::invalid_argument("'" + t[1] + "' is not a switch");
        if (t.size() == 3 && t[2] == "clear")
        {
            for (Port *p : sw->portList)
            {
                p->securityEnabled = false;
                p->securityShutdown = false;
                p->secureMacs.clear();
            }
            return;
        }
        if (t.size() != 4 && t.size() != 6)
            throw std::invalid_argument("port-security <switch> <dev:idx> max <count> [shutdown|drop] | <dev:idx> off | clear");
        auto ref = ParsePortRef(t[2]);
        if (ref.first != t[1] || ref.second >= sw->portList.size())
            throw std::invalid_argument("port-security port must belong to the switch");
        Port *port = sw->portList[ref.second];
        if (t[3] == "off")
        {
            port->securityEnabled = false;
            port->securityShutdown = false;
            port->secureMacs.clear();
            return;
        }
        if (t.size() != 6 || t[3] != "max")
            throw std::invalid_argument("port-security <switch> <dev:idx> max <count> [shutdown|drop]");
        unsigned long max = std::stoul(t[4]);
        if (max > 1024)
            throw std::invalid_argument("port-security max must be 0-1024");
        bool shutdownAction = true;
        if (t[5] == "drop") shutdownAction = false;
        else if (t[5] != "shutdown")
            throw std::invalid_argument("port-security action must be shutdown or drop");
        port->securityEnabled = true;
        port->securityMax = uint32_t(max);
        port->securityShutdownAction = shutdownAction;
        port->securityShutdown = false;
        port->securityViolations = 0;
        port->secureMacs.clear();
    }
    else if (cmd == "storm-control")
    {
        if (t.size() < 2)
            throw std::invalid_argument("storm-control <switch> ...");
        Switch *sw = dynamic_cast<Switch *>(topo.FindDevice(t[1]));
        if (!sw)
            throw std::invalid_argument("'" + t[1] + "' is not a switch");
        if (t.size() == 3 && t[2] == "clear")
        {
            for (Port *p : sw->portList)
            {
                p->stormBroadcast = Port::StormBucket{};
                p->stormMulticast = Port::StormBucket{};
            }
            return;
        }
        if (t.size() != 4 && t.size() != 5)
            throw std::invalid_argument("storm-control <switch> <dev:idx> broadcast|multicast <pps> | <dev:idx> off | clear");
        auto ref = ParsePortRef(t[2]);
        if (ref.first != t[1] || ref.second >= sw->portList.size())
            throw std::invalid_argument("storm-control port must belong to the switch");
        Port *port = sw->portList[ref.second];
        if (t[3] == "off")
        {
            port->stormBroadcast = Port::StormBucket{};
            port->stormMulticast = Port::StormBucket{};
            return;
        }
        if (t.size() != 5 || (t[3] != "broadcast" && t[3] != "multicast"))
            throw std::invalid_argument("storm-control <switch> <dev:idx> broadcast|multicast <pps>");
        unsigned long pps = std::stoul(t[4]);
        if (pps == 0 || pps > 1000000)
            throw std::invalid_argument("storm-control pps must be 1-1000000");
        Port::StormBucket &b = t[3] == "broadcast"
            ? port->stormBroadcast : port->stormMulticast;
        b.pps = uint32_t(pps);
        b.tokens = double(pps);
        b.last = sw->clock ? sw->clock->Now() : 0;
        b.drops = 0;
    }
    else if (cmd == "port-security-status")
    {
        if (t.size() != 2)
            throw std::invalid_argument("port-security-status <switch>");
        Switch *sw = dynamic_cast<Switch *>(topo.FindDevice(t[1]));        if (!sw)
            throw std::invalid_argument("'" + t[1] + "' is not a switch");
        std::cout << "switching " << t[1] << ":\n";
        for (std::size_t i = 0; i < sw->portList.size(); ++i)
        {
            Port *p = sw->portList[i];
            if (!p->securityEnabled && p->stormBroadcast.pps == 0 &&
                p->stormMulticast.pps == 0)
                continue;
            std::cout << "  p" << i
                      << " security=" << (p->securityEnabled ? "on" : "off")
                      << " max=" << p->securityMax
                      << " violations=" << p->securityViolations
                      << " secure=" << p->secureMacs.size()
                      << " state=" << (p->securityShutdown ? "shutdown" : "up")
                      << " storm-bcast=" << p->stormBroadcast.pps
                      << " storm-mcast=" << p->stormMulticast.pps
                      << " storm-drops=" << (p->stormBroadcast.drops +
                                             p->stormMulticast.drops)
                      << "\n";
        }
    }
    else if (cmd == "stp-status")
    {
        if (t.size() != 2)
            throw std::invalid_argument("stp-status <switch>");
        Switch *sw = dynamic_cast<Switch *>(topo.FindDevice(t[1]));
        if (!sw)
            throw std::invalid_argument("'" + t[1] + "' is not a switch");
        std::cout << t[1] << " ";
        sw->PrintStp();
    }
    else if (cmd == "port-queue")
    {
        if (t.size() < 3)
            throw std::invalid_argument("port-queue <dev:idx> on <bytes> [packets] [mgmt tail-drop|red|wred] [ecn <bytes>] [ecn-mode threshold|red-prob] | prio <q> on ... | red <q> <min> <max> <max-p> | wred <q> <dscp> <min> <max> <max-p> | off");
        auto ref = ParsePortRef(t[1]);
        Port *p = topo.FindPort(ref.first, ref.second);
        if (!p)
            throw std::invalid_argument("unknown port");
        if (t.size() == 3 && t[2] == "off")
        {
            p->SetPortQueue(false, 0, 0, 0);
            return;
        }
        if (t[2] == "red" || t[2] == "wred")
        {
            if (t.size() < 5)
                throw std::invalid_argument(t[2] == "red"
                    ? "port-queue <dev:idx> red <q> <min-bytes> <max-bytes> <max-p> | clear"
                    : "port-queue <dev:idx> wred <q> <dscp> <min-bytes> <max-bytes> <max-p> | clear");
            std::size_t q = std::stoul(t[3]);
            if (q > 7)
                throw std::invalid_argument("queue index must be 0..7");
            Port::PortQueue &pq = p->EnsureQueue(q);
            if (t.size() == 5 && t[4] == "clear")
            {
                if (t[2] == "red")
                    pq.red = Port::QueueRedProfile{};
                else
                    pq.wred.clear();
                return;
            }
            std::size_t base = (t[2] == "wred") ? 5 : 4;
            if (t.size() != base + 3)
                throw std::invalid_argument(t[2] == "red"
                    ? "port-queue <dev:idx> red <q> <min-bytes> <max-bytes> <max-p> | clear"
                    : "port-queue <dev:idx> wred <q> <dscp> <min-bytes> <max-bytes> <max-p> | clear");
            uint8_t dscp = 0;
            if (t[2] == "wred")
            {
                unsigned long d = std::stoul(t[4]);
                if (d > 63)
                    throw std::invalid_argument("queue dscp out of range");
                dscp = uint8_t(d);
            }
            unsigned long minB = std::stoul(t[base]);
            unsigned long maxB = std::stoul(t[base + 1]);
            double maxP = std::stod(t[base + 2]);
            if (minB > 100000000 || maxB > 100000000 || maxB < minB)
                throw std::invalid_argument("red thresholds out of range");
            if (maxP < 0.0 || maxP > 1.0)
                throw std::invalid_argument("red max probability must be 0..1");
            Port::QueueRedProfile prof;
            prof.minBytes = uint32_t(minB);
            prof.maxBytes = uint32_t(maxB);
            prof.maxP = maxP;
            if (t[2] == "red")
                pq.red = prof;
            else
                pq.wred[dscp] = prof;
            return;
        }
        std::size_t qidx = 0;
        std::size_t onPos = 2;
        if (t[2] == "prio")
        {
            if (t.size() < 5)
                throw std::invalid_argument("port-queue <dev:idx> prio <q> on <bytes> ...");
            qidx = std::stoul(t[3]);
            if (qidx > 7)
                throw std::invalid_argument("queue index must be 0..7");
            onPos = 4;
        }
        if (onPos + 1 >= t.size() || t[onPos] != "on")
            throw std::invalid_argument("port-queue <dev:idx> on <bytes> [packets] [mgmt tail-drop|red|wred] [ecn <bytes>] [ecn-mode threshold|red-prob] | off");
        unsigned long capBytes = std::stoul(t[onPos + 1]);
        unsigned long capPackets = 0;
        unsigned long ecn = 0;
        uint8_t mgmt = Port::QueueTailDrop;
        bool ecnProb = false;
        for (std::size_t i = onPos + 2; i < t.size(); ++i)
        {
            if (t[i] == "mgmt")
            {
                if (i + 1 >= t.size())
                    throw std::invalid_argument("port-queue ... mgmt tail-drop|red|wred");
                const std::string &m = t[++i];
                if (m == "tail-drop")
                    mgmt = Port::QueueTailDrop;
                else if (m == "red")
                    mgmt = Port::QueueRed;
                else if (m == "wred")
                    mgmt = Port::QueueWred;
                else
                    throw std::invalid_argument("queue management must be tail-drop|red|wred");
            }
            else if (t[i] == "ecn")
            {
                if (i + 1 >= t.size())
                    throw std::invalid_argument("port-queue ... ecn <bytes>");
                ecn = std::stoul(t[++i]);
            }
            else if (t[i] == "ecn-mode")
            {
                if (i + 1 >= t.size())
                    throw std::invalid_argument("port-queue ... ecn-mode threshold|red-prob");
                const std::string &m = t[++i];
                if (m == "threshold")
                    ecnProb = false;
                else if (m == "red-prob")
                    ecnProb = true;
                else
                    throw std::invalid_argument("ecn mode must be threshold|red-prob");
            }
            else
            {
                capPackets = std::stoul(t[i]);
            }
        }
        if (capBytes > 100000000)
            throw std::invalid_argument("queue byte capacity must be 0..100000000");
        if (capPackets > 1000000)
            throw std::invalid_argument("queue capacity must be 0..1000000 packets");
        if (ecn > 100000000)
            throw std::invalid_argument("queue ECN threshold must be 0..100000000");
        p->ConfigurePortQueue(qidx, uint32_t(capPackets), uint32_t(capBytes), uint32_t(ecn), mgmt, ecnProb);
        p->queueEnabled = true;
    }
    else if (cmd == "port-sched")
    {
        if (t.size() < 3)
            throw std::invalid_argument("port-sched <dev:idx> sp | wrr <w0> [w1 ...]");
        auto ref = ParsePortRef(t[1]);
        Port *p = topo.FindPort(ref.first, ref.second);
        if (!p)
            throw std::invalid_argument("unknown port");
        if (t[2] == "sp")
        {
            if (t.size() != 3)
                throw std::invalid_argument("port-sched <dev:idx> sp");
            p->SetQueueSched(0, {});
            return;
        }
        if (t[2] == "wrr")
        {
            if (t.size() < 4 || t.size() > 11)
                throw std::invalid_argument("port-sched <dev:idx> wrr <w0> [w1 ...]");
            std::vector<uint32_t> w;
            for (std::size_t i = 3; i < t.size(); ++i)
            {
                unsigned long v = std::stoul(t[i]);
                if (v == 0 || v > 1000)
                    throw std::invalid_argument("wrr weight must be 1..1000");
                w.push_back(uint32_t(v));
            }
            p->SetQueueSched(1, w);
            return;
        }
        throw std::invalid_argument("port-sched <dev:idx> sp | wrr <w0> [w1 ...]");
    }
    else if (cmd == "port-class")
    {
        if (t.size() < 3)
            throw std::invalid_argument("port-class <dev:idx> <dscp> <q> | pcp <pcp> <q> | clear");
        auto ref = ParsePortRef(t[1]);
        Port *p = topo.FindPort(ref.first, ref.second);
        if (!p)
            throw std::invalid_argument("unknown port");
        if (t[2] == "clear" && t.size() == 3)
        {
            p->queueClassByDscp.clear();
            p->queueClassByPcp.clear();
            return;
        }
        if (t[2] == "pcp" && t.size() == 5)
        {
            unsigned long pcp = std::stoul(t[3]);
            unsigned long q = std::stoul(t[4]);
            if (pcp > 7 || q > 7)
                throw std::invalid_argument("pcp and queue must be 0..7");
            p->queueClassByPcp[uint8_t(pcp)] = uint8_t(q);
            return;
        }
        if (t.size() == 4)
        {
            unsigned long dscp = std::stoul(t[2]);
            unsigned long q = std::stoul(t[3]);
            if (dscp > 63 || q > 7)
                throw std::invalid_argument("dscp must be 0..63 and queue 0..7");
            p->queueClassByDscp[uint8_t(dscp)] = uint8_t(q);
            return;
        }
        throw std::invalid_argument("port-class <dev:idx> <dscp> <q> | pcp <pcp> <q> | clear");
    }
    else if (cmd == "queue-status")
    {
        if (t.size() != 2)
            throw std::invalid_argument("queue-status <dev:idx>");
        auto ref = ParsePortRef(t[1]);
        Port *p = topo.FindPort(ref.first, ref.second);
        if (!p)
            throw std::invalid_argument("unknown port");
        std::cout << "queue " << t[1]
                  << " enabled=" << (p->queueEnabled ? "on" : "off")
                  << " sched=" << (p->queueSched == 0 ? "sp" : "wrr")
                  << " nqueues=" << (p->queues.empty() ? std::size_t(1) : p->queues.size());
        if (!p->queueWeights.empty())
        {
            std::cout << " weights=";
            for (std::size_t i = 0; i < p->queueWeights.size(); ++i)
            {
                if (i) std::cout << ",";
                std::cout << p->queueWeights[i];
            }
        }
        std::cout << "\n";
        if (p->queues.empty())
            p->EnsureQueue(0);
        for (std::size_t i = 0; i < p->queues.size(); ++i)
        {
            const Port::PortQueue &pq = p->queues[i];
            const char *mgmtName = pq.mgmt == Port::QueueRed ? "red"
                                 : pq.mgmt == Port::QueueWred ? "wred"
                                 : "tail-drop";
            std::cout << "  q" << i
                      << " capacity=" << pq.capacity
                      << " capbytes=" << pq.capacityBytes
                      << " depth=" << pq.frames.size()
                      << " max=" << pq.maxDepth
                      << " bytes=" << pq.bytes
                      << " maxbytes=" << pq.maxBytes
                      << " ecn=" << pq.ecnMarks
                      << " ecn-threshold=" << pq.ecnThreshold
                      << " mgmt=" << mgmtName
                      << " ecn-mode=" << (pq.ecnProb ? "red-prob" : "threshold")
                      << " avg=" << uint64_t(pq.avgBytes)
                      << " redmin=" << pq.red.minBytes
                      << " redmax=" << pq.red.maxBytes
                      << " redmaxp=" << pq.red.maxP
                      << " red-drops=" << pq.redDrops
                      << " delay_sum=" << pq.delaySum
                      << " delay_max=" << pq.delayMax
                      << " drops=" << pq.drops << "\n";
        }
    }
    else if (cmd == "set-port")
    {
        if (t.size() < 3)
            throw std::invalid_argument("set-port <dev:idx> down|up | mtbf <seconds> [mttr <seconds>]");
        auto ref = ParsePortRef(t[1]);
        Port *p = topo.FindPort(ref.first, ref.second);
        if (!p)
            throw std::invalid_argument("unknown port");
        if (t[2] == "down" || t[2] == "up")
        {
            if (t.size() != 3)
                throw std::invalid_argument("set-port <dev:idx> down|up");
            bool down = t[2] == "down";
            p->SetPortDown(down);
            if (down)
                ++p->faultInjected;
            return;
        }
        if (t[2] == "mtbf")
        {
            if (t.size() != 4 && t.size() != 6)
                throw std::invalid_argument("set-port <dev:idx> mtbf <seconds> [mttr <seconds>]");
            double mtbf = std::stod(t[3]);
            if (mtbf < 0.0 || mtbf > 1e9)
                throw std::invalid_argument("mtbf must be 0..1e9 seconds");
            uint64_t mttr = 0;
            if (t.size() == 6)
            {
                if (t[4] != "mttr")
                    throw std::invalid_argument("set-port <dev:idx> mtbf <seconds> [mttr <seconds>]");
                double m = std::stod(t[5]);
                if (m < 0.0 || m > 1e9)
                    throw std::invalid_argument("mttr must be 0..1e9 seconds");
                mttr = Seconds(uint64_t(m));
            }
            p->StartMtbf(mtbf, mttr);
            return;
        }
        throw std::invalid_argument("set-port <dev:idx> down|up | mtbf <seconds> [mttr <seconds>]");
    }
    else if (cmd == "set-device")
    {
        if (t.size() != 3 || (t[2] != "down" && t[2] != "up"))
            throw std::invalid_argument("set-device <name> down|up");
        Device *d = topo.FindDevice(t[1]);
        if (!d)
            throw std::invalid_argument("unknown device");
        bool down = t[2] == "down";
        for (Port *p : d->portList)
        {
            p->SetDeviceDown(down);
            if (down)
                ++p->faultInjected;
        }
    }
    else if (cmd == "fault")
    {
        if (t.size() == 2 && t[1] == "list")
        {
            if (topo.faults.empty())
            {
                std::cout << "no faults\n";
                return;
            }
            for (const Topology::FaultSpec &f : topo.faults)
                std::cout << "fault at=" << f.at << " target=" << f.target
                          << " action=" << f.action << "\n";
            return;
        }
        if (t.size() == 2 && t[1] == "clear")
        {
            for (Topology::FaultSpec &f : topo.faults)
                if (f.event)
                    f.event->cancelled = true;
            topo.faults.clear();
            return;
        }
        if (t.size() != 5 || t[1] != "at" || (t[4] != "down" && t[4] != "up"))
            throw std::invalid_argument("fault at <time> <dev:idx|device> down|up | list | clear");
        uint64_t delay = 0;
        if (!ParseSecondsOrSuffixed(t[2], delay))
            throw std::invalid_argument("fault at <time> ...");
        if (!topo.engine)
            throw std::invalid_argument("fault injection needs an engine");
        bool down = t[4] == "down";
        std::function<void()> fn;
        if (t[3].find(':') != std::string::npos)
        {
            auto r = ParsePortRef(t[3]);
            Port *p = topo.FindPort(r.first, r.second);
            if (!p)
                throw std::invalid_argument("unknown port");
            fn = [p, down]() {
                p->SetPortDown(down);
                if (down) ++p->faultInjected;
            };
        }
        else
        {
            Device *d = topo.FindDevice(t[3]);
            if (!d)
                throw std::invalid_argument("unknown device");
            fn = [d, down]() {
                for (Port *p : d->portList)
                {
                    p->SetDeviceDown(down);
                    if (down) ++p->faultInjected;
                }
            };
        }
        Topology::FaultSpec spec;
        spec.at = topo.engine->Now() + delay;
        spec.target = t[3];
        spec.action = t[4];
        auto ev = std::make_unique<FaultAtEvent>(std::move(fn));
        spec.event = ev.get();
        topo.engine->ScheduleAt(spec.at, std::move(ev));
        topo.faults.push_back(spec);
    }
    else if (cmd == "fault-stats")
    {
        if (t.size() != 2)
            throw std::invalid_argument("fault-stats <device>");
        Device *d = topo.FindDevice(t[1]);
        if (!d)
            throw std::invalid_argument("unknown device");
        uint64_t injected = 0, random = 0, recovered = 0, down = 0;
        for (Port *p : d->portList)
        {
            injected += p->faultInjected;
            random += p->faultRandom;
            recovered += p->faultRecovered;
            if (p->portDown || p->deviceDown)
                ++down;
        }
        std::cout << "faults " << t[1]
                  << " injected=" << injected
                  << " random=" << random
                  << " recovered=" << recovered
                  << " down=" << down << "\n";
    }
    else if (cmd == "switch-delay")
    {
        if (t.size() != 3)
            throw std::invalid_argument("switch-delay <switch> <duration>");
        Switch *s = dynamic_cast<Switch *>(topo.FindDevice(t[1]));
        if (!s)
            throw std::invalid_argument("'" + t[1] + "' is not a switch");
        uint64_t d = 0;
        if (!ParseDuration(t[2], d))
            throw std::invalid_argument("switch-delay <switch> <duration>");
        s->fabricDelay = d;
    }
    else if (cmd == "switch-speedup")
    {
        if (t.size() != 3)
            throw std::invalid_argument("switch-speedup <switch> <ratio>");
        Switch *s = dynamic_cast<Switch *>(topo.FindDevice(t[1]));
        if (!s)
            throw std::invalid_argument("'" + t[1] + "' is not a switch");
        double ratio = std::stod(t[2]);
        if (ratio < 0.0 || ratio > 100.0)
            throw std::invalid_argument("switch speedup must be 0..100 (0 = non-blocking)");
        s->fabricSpeedup = ratio;
    }
    else if (cmd == "set-nic")
    {
        if (t.size() != 4 || t[2] != "rate")
            throw std::invalid_argument("set-nic <device> rate <bps|10g|25g|100g|400g>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        e->nicRateBps = ParseLinkRate(t[3]);
    }
    else if (cmd == "set-link")
    {
        if (t.size() < 3)
            throw std::invalid_argument("set-link <dev:idx> down|up|rate|loss|dup|jitter|mtu|clear ...");

        auto ref = ParsePortRef(t[1]);
        Port *p = topo.FindPort(ref.first, ref.second);
        if (!p->link)
            throw std::invalid_argument("'" + t[1] + "' has no link");

        if (t[2] == "up" || t[2] == "down")
        {
            if (t.size() != 3)
                throw std::invalid_argument("set-link <dev:idx> down|up");
            p->link->SetUp(t[2] == "up");
        }
        else if (t[2] == "clear")
        {
            if (t.size() != 3)
                throw std::invalid_argument("set-link <dev:idx> clear");
            p->link->ClearImpair();
        }
        else if (t[2] == "rate")
        {
            if (t.size() != 4)
                throw std::invalid_argument("set-link <dev:idx> rate <bps|10g|25g|100g|400g>");
            p->link->SetRate(ParseLinkRate(t[3]));
        }
        else if (t[2] == "loss" || t[2] == "dup" || t[2] == "jitter" ||
                 t[2] == "mtu")
        {
            if (t.size() != 4)
                throw std::invalid_argument("set-link <dev:idx> loss|dup|jitter|mtu <value>");
            if (t[2] == "mtu")
            {
                unsigned mtu = std::stoul(t[3]);
                if (mtu < 576 || mtu > 9000)
                    throw std::invalid_argument("link mtu must be 576..9000");
                p->link->SetMtu(uint16_t(mtu));
                return;
            }
            if (t[2] == "jitter")
            {
                uint64_t jitter = 0;
                if (!ParseSecondsOrSuffixed(t[3], jitter))
                    throw std::invalid_argument("set-link <dev:idx> jitter <duration>");
                p->link->SetJitter(jitter);
            }
            else
            {
                double v = std::stod(t[3]);
                if (v < 0.0 || v > 100.0)
                    throw std::invalid_argument("loss/dup percent must be 0-100");
                if (t[2] == "loss") p->link->SetLoss(v);
                else p->link->SetDup(v);
            }
        }
        else
        {
            throw std::invalid_argument("set-link <dev:idx> down|up|rate|loss|dup|jitter|mtu|clear");
        }
    }
    else if (cmd == "stats")
    {
        if (t.size() != 2)
            throw std::invalid_argument("stats <device>");
        Device *d = topo.FindDevice(t[1]);
        std::cout << t[1] << "\n";
        for (std::size_t i = 0; i < d->portList.size(); ++i)
        {
            Port *p = d->portList[i];
            std::cout << "  p" << i << " rx=" << p->rx << " tx=" << p->tx
                      << " drop=" << p->drop << "\n";
        }
    }
    else if (cmd == "drop-stats")
    {
        if (t.size() != 2)
            throw std::invalid_argument("drop-stats <device>");
        Device *d = topo.FindDevice(t[1]);
        if (!d)
            throw std::invalid_argument("unknown device '" + t[1] + "'");
        std::cout << t[1] << "\n";
        for (std::size_t i = 0; i < d->portList.size(); ++i)
        {
            Port *p = d->portList[i];
            std::cout << "  p" << i << " total=" << p->drop;
            for (std::size_t r = 1; r < DropReasonCount; ++r)
            {
                if (p->dropByReason[r] == 0)
                    continue;
                std::cout << " " << DropReasonName(static_cast<DropReason>(r))
                          << "=" << p->dropByReason[r];
            }
            std::cout << "\n";
        }
    }
    else if (cmd == "remove-device")
    {
        if (t.size() != 2)
            throw std::invalid_argument("remove-device <name>");
        topo.RemoveDevice(t[1]);
    }
    else if (cmd == "remove-port")
    {
        if (t.size() != 2)
            throw std::invalid_argument("remove-port <dev:idx>");
        auto ref = ParsePortRef(t[1]);
        topo.RemovePort(ref.first, ref.second);
    }
    else if (cmd == "disconnect")
    {
        if (t.size() != 2)
            throw std::invalid_argument("disconnect <dev:idx>");
        auto ref = ParsePortRef(t[1]);
        topo.Disconnect(ref.first, ref.second);
    }
    else if (cmd == "rename-device")
    {
        if (t.size() != 3)
            throw std::invalid_argument("rename-device <old> <new>");
        topo.RenameDevice(t[1], t[2]);
    }
    else if (cmd == "set-ip")
    {
        if (t.size() != 3)
            throw std::invalid_argument("set-ip <dev:idx> <ip>/<prefix>");
        auto ref = ParsePortRef(t[1]);
        Ipv4 ip;
        uint8_t prefix = 0;
        ParseIpPrefix(t[2], ip, prefix);
        topo.SetPortIp(ref.first, ref.second, ip, prefix);
    }
    else if (cmd == "set-ip6")
    {
        if (t.size() != 3)
            throw std::invalid_argument("set-ip6 <dev:idx> <ipv6>");
        auto ref = ParsePortRef(t[1]);
        Port *p = topo.FindPort(ref.first, ref.second);
        if (!p)
            throw std::invalid_argument("'" + t[1] + "' is not a port");
        const std::string &text = t[2];
        std::size_t slash = text.find('/');
        Ipv6 ip;
        unsigned prefix = 64;
        if (slash == std::string::npos)
        {
            if (!Ipv6::TryParse(text, ip))
                throw std::invalid_argument("invalid IPv6 address");
        }
        else
        {
            if (!Ipv6::TryParse(text.substr(0, slash), ip))
                throw std::invalid_argument("invalid IPv6 address");
            std::string ps = text.substr(slash + 1);
            if (ps.empty() || ps.size() > 3)
                throw std::invalid_argument("invalid IPv6 prefix");
            prefix = 0;
            for (char c : ps)
            {
                if (c < '0' || c > '9')
                    throw std::invalid_argument("invalid IPv6 prefix");
                prefix = prefix * 10 + unsigned(c - '0');
            }
            if (prefix > 128)
                throw std::invalid_argument("invalid IPv6 prefix");
        }
        p->hasIp6 = true;
        p->ip6 = ip;
        p->prefix6 = uint8_t(prefix);
        Router *r = dynamic_cast<Router *>(topo.FindDevice(ref.first));
        if (r)
            r->RebuildConnected6();
    }
    else if (cmd == "devices")
    {
        if (t.size() != 1)
            throw std::invalid_argument("devices");
        std::cout << "devices (" << topo.devices.size() << "):\n";
        for (const auto &kv : topo.devices)
        {
            const Device *d = kv.second.get();
            std::cout << "  " << kv.first << "  " << DeviceKind(d)
                      << "  ports=" << d->portList.size() << "\n";
        }
    }
    else if (cmd == "ports")
    {
        if (t.size() != 2)
            throw std::invalid_argument("ports <device>");
        Device *d = topo.FindDevice(t[1]);
        std::cout << t[1] << " ports:\n";
        for (std::size_t i = 0; i < d->portList.size(); ++i)
        {
            Port *p = d->portList[i];
            std::cout << "  p" << i << " mac=" << p->mac.ToString()
                      << " ip=" << (p->hasIp
                            ? p->ip.ToString() + "/" + std::to_string(p->subnet.prefix)
                            : std::string("-"))
                      << " ip6=" << (p->hasIp6
                            ? p->ip6.ToString() + "/" + std::to_string(p->prefix6)
                            : std::string("-"))
                      << " vlan=" << p->vlan << (p->tagged ? " T" : "")
                      << " stp=" << PortState(p)
                      << " rx=" << p->rx << " tx=" << p->tx
                      << " drop=" << p->drop << "\n";
        }
    }
    else if (cmd == "routes")
    {
        if (t.size() != 2)
            throw std::invalid_argument("routes <router>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        std::cout << t[1] << " routes:\n";
        for (const Route &rt : r->routeTable)
            std::cout << "  " << rt.dst.ToString() << " -> "
                      << (rt.direct ? std::string("direct") : rt.nextHop.ToString())
                      << "\n";
    }
    else if (cmd == "routes6")
    {
        if (t.size() != 2)
            throw std::invalid_argument("routes6 <router>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        std::cout << t[1] << " routes6:\n";
        for (const Ipv6Route &rt : r->route6)
            std::cout << "  " << rt.dst.ToString() << " -> "
                      << (rt.direct ? std::string("direct") : rt.nextHop.ToString())
                      << "\n";
    }
    else if (cmd == "nd6-table")
    {
        if (t.size() != 2)
            throw std::invalid_argument("nd6-table <device>");
        Device *d = topo.FindDevice(t[1]);
        if (!d)
            throw std::invalid_argument("unknown device '" + t[1] + "'");
        std::cout << t[1] << " nd6:\n";
        EndDevice *e = dynamic_cast<EndDevice *>(d);
        if (e)
        {
            for (const auto &kv : e->ndCache)
                std::cout << "  " << kv.first.ToString() << " -> "
                          << kv.second.ToString() << "\n";
        }
        else
        {
            Router *r = dynamic_cast<Router *>(d);
            if (r)
                for (const auto &kv : r->nd6Cache)
                    std::cout << "  " << kv.first.ToString() << " -> "
                              << kv.second.ToString() << "\n";
        }
    }
    else if (cmd == "arp-table")
    {
        if (t.size() != 2)
            throw std::invalid_argument("arp-table <device>");
        Device *d = topo.FindDevice(t[1]);
        ArpAgent *a = nullptr;
        if (EndDevice *e = dynamic_cast<EndDevice *>(d)) a = &e->arp;
        else if (Router *r = dynamic_cast<Router *>(d)) a = &r->arp;
        if (!a)
            throw std::invalid_argument("'" + t[1] + "' has no ARP table");
        uint64_t now = d->clock ? d->clock->Now() : 0;
        std::cout << t[1] << " arp:\n";
        for (const auto &kv : a->cache)
        {
            uint64_t age = now >= kv.second.lastSeen ? now - kv.second.lastSeen : 0;
            std::cout << "  " << kv.first.ToString() << " -> "
                      << kv.second.mac.ToString() << " age=" << age << "\n";
        }
    }
    else if (cmd == "mac-table")
    {
        if (t.size() != 2)
            throw std::invalid_argument("mac-table <switch>");
        Switch *sw = dynamic_cast<Switch *>(topo.FindDevice(t[1]));
        if (!sw)
            throw std::invalid_argument("'" + t[1] + "' is not a switch");
        uint64_t now = sw->clock ? sw->clock->Now() : 0;
        std::cout << t[1] << " mac-table:\n";
        std::vector<std::pair<uint16_t, Mac>> keys;
        keys.reserve(sw->macTable.size());
        for (const auto &kv : sw->macTable)
            keys.push_back(kv.first);
        std::sort(keys.begin(), keys.end(),
                  [](const std::pair<uint16_t, Mac> &a,
                     const std::pair<uint16_t, Mac> &b)
                  {
                      if (a.first != b.first) return a.first < b.first;
                      return a.second < b.second;
                  });
        for (const auto &key : keys)
        {
            const auto entry = sw->macTable.find(key);
            if (entry == sw->macTable.end())
                continue;
            std::size_t idx = 0;
            for (std::size_t i = 0; i < sw->portList.size(); ++i)
                if (sw->portList[i] == entry->second.port) { idx = i; break; }
            uint64_t age = now >= entry->second.lastSeen ? now - entry->second.lastSeen : 0;
            std::cout << "  vlan=" << key.first << " "
                      << key.second.ToString() << " -> p" << idx
                      << " age=" << age << "\n";
        }
    }
    else if (cmd == "links")
    {
        if (t.size() != 1)
            throw std::invalid_argument("links");
        std::map<const Port *, std::pair<std::string, std::size_t>> pmap;
        for (const auto &kv : topo.devices)
        {
            const Device *d = kv.second.get();
            for (std::size_t i = 0; i < d->portList.size(); ++i)
                pmap[d->portList[i]] = { kv.first, i };
        }
        std::cout << "links (" << topo.links.size() << "):\n";
        for (const auto &lp : topo.links)
        {
            Link *l = lp.get();
            auto a = pmap.find(l->A);
            auto b = pmap.find(l->B);
            if (a == pmap.end() || b == pmap.end()) continue;
            std::cout << "  " << a->second.first << ":" << a->second.second
                      << " <-> " << b->second.first << ":" << b->second.second
                      << (l->enabled ? " up" : " down")
                      << " delay=" << l->delay << "\n";
        }
    }
    else if (cmd == "traceroute")
    {
        if (t.size() != 3 && t.size() != 4)
            throw std::invalid_argument("traceroute <device> <target-ip> [max-hops]");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        unsigned maxHops = 30;
        if (t.size() == 4)
        {
            maxHops = std::stoul(t[3]);
            if (maxHops == 0 || maxHops > 255)
                throw std::invalid_argument("max-hops out of range");
        }
        e->Traceroute(Ipv4(t[2]), uint8_t(maxHops));
    }
    else if (cmd == "traceroute6")
    {
        if (t.size() != 3 && t.size() != 4)
            throw std::invalid_argument("traceroute6 <device> <ipv6> [max-hops]");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        Ipv6 target;
        if (!Ipv6::TryParse(t[2], target))
            throw std::invalid_argument("invalid IPv6 address");
        unsigned maxHops = 30;
        if (t.size() == 4)
        {
            maxHops = std::stoul(t[3]);
            if (maxHops == 0 || maxHops > 255)
                throw std::invalid_argument("max-hops out of range");
        }
        e->Traceroute6(target, uint8_t(maxHops));
    }
    else if (cmd == "export")
    {
        if (t.size() != 3)
            throw std::invalid_argument("export dot|svg <file>");
        std::string err;
        bool ok = false;
        if (t[1] == "dot") ok = ExportDot(topo, t[2], err);
        else if (t[1] == "svg") ok = ExportSvg(topo, t[2], err);
        else throw std::invalid_argument("export dot|svg <file>");
        if (!ok)
            throw std::runtime_error(err);
        std::cout << "exported " << t[1] << " to " << t[2] << "\n";
    }
    else if (cmd == "udp-sink")
    {
        if (t.size() != 3 && t.size() != 4)
            throw std::invalid_argument("udp-sink <device> on|off [port]");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        if (t[2] != "on" && t[2] != "off")
            throw std::invalid_argument("udp-sink <device> on|off [port]");
        unsigned port = 5000;
        if (t.size() == 4)
        {
            port = std::stoul(t[3]);
            if (port == 0 || port > 65535)
                throw std::invalid_argument("udp sink port out of range");
        }
        e->SetUdpSink(t[2] == "on", uint16_t(port));
    }
    else if (cmd == "udp-sink-status")
    {
        if (t.size() != 2)
            throw std::invalid_argument("udp-sink-status <device>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        std::cout << "udp-sink " << t[1]
                  << " enabled=" << (e->udpSinkEnabled ? "on" : "off")
                  << " port=" << e->udpSinkPort
                  << " packets=" << e->udpSinkPackets
                  << " bytes=" << e->udpSinkBytes << "\n";
    }
    else if (cmd == "udp-flow")
    {
        if (t.size() != 7)
            throw std::invalid_argument("udp-flow <device> <dst> <dport> <count> <size> <interval>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        Ipv4 dst(t[2]);
        unsigned dport = std::stoul(t[3]);
        unsigned long count = std::stoul(t[4]);
        unsigned long size = std::stoul(t[5]);
        unsigned long interval = std::stoul(t[6]);
        uint64_t intervalNs = Seconds(interval);
        if (dport == 0 || dport > 65535)
            throw std::invalid_argument("udp flow port out of range");
        if (count == 0 || count > 10000000)
            throw std::invalid_argument("udp flow count must be 1..10000000");
        if (size > 60000)
            throw std::invalid_argument("udp flow size must be 0..60000");
        if (interval == 0 || interval > 1000000)
            throw std::invalid_argument("udp flow interval must be 1..1000000");
        e->StartUdpFlow(dst, uint16_t(dport), uint32_t(count),
                        uint32_t(size), intervalNs);
    }
    else if (cmd == "udp-flow-stop")
    {
        if (t.size() != 2)
            throw std::invalid_argument("udp-flow-stop <device>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        e->StopUdpFlow();
    }
    else if (cmd == "udp-flow-status")
    {
        if (t.size() != 2)
            throw std::invalid_argument("udp-flow-status <device>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        std::cout << "udp-flow " << t[1]
                  << " active=" << (e->udpFlowActive ? "on" : "off")
                  << " sent=" << e->udpFlowSent
                  << " remaining=" << (e->udpFlowCount > e->udpFlowSent
                        ? e->udpFlowCount - e->udpFlowSent : 0)
                  << " dst=" << e->udpFlowDst.ToString()
                  << " port=" << e->udpFlowPort
                  << " size=" << e->udpFlowSize
                  << " interval=" << e->udpFlowInterval << "\n";
    }
    else if (cmd == "udp-echo")
    {
        if (t.size() != 3 && t.size() != 4)
            throw std::invalid_argument("udp-echo <device> on|off [port]");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        if (t[2] != "on" && t[2] != "off")
            throw std::invalid_argument("udp-echo <device> on|off [port]");
        unsigned port = 7;
        if (t.size() == 4)
        {
            port = std::stoul(t[3]);
            if (port == 0 || port > 65535)
                throw std::invalid_argument("udp echo port out of range");
        }
        e->SetUdpEcho(t[2] == "on", uint16_t(port));
    }
    else if (cmd == "udp-send")
    {
        if (t.size() < 4)
            throw std::invalid_argument("udp-send <device> <ip> <dport> [df] [dscp <n>] [ecn <n>] <text...>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        unsigned dport = std::stoul(t[3]);
        if (dport == 0 || dport > 65535)
            throw std::invalid_argument("udp port out of range");
        bool df = false;
        unsigned dscp = 0;
        unsigned ecn = 0;
        std::size_t first = 4;
        while (first < t.size())
        {
            if (t[first] == "df")
            {
                df = true;
                ++first;
            }
            else if (t[first] == "dscp" && first + 1 < t.size())
            {
                dscp = std::stoul(t[first + 1]);
                if (dscp > 63)
                    throw std::invalid_argument("udp dscp out of range");
                first += 2;
            }
            else if (t[first] == "ecn" && first + 1 < t.size())
            {
                ecn = std::stoul(t[first + 1]);
                if (ecn > 3)
                    throw std::invalid_argument("udp ecn out of range");
                first += 2;
            }
            else
                break;
        }
        std::string text;
        for (std::size_t i = first; i < t.size(); ++i)
        {
            if (i > first) text += " ";
            text += t[i];
        }
        e->SendUdp(Ipv4(t[2]), uint16_t(dport), text, 0, df, uint8_t(dscp),
                   uint8_t(ecn));
    }
    else if (cmd == "multicast-send")
    {
        if (t.size() < 5)
            throw std::invalid_argument("multicast-send <device> <group> <port> <text...>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        Ipv4 group(t[2]);
        if ((group.value & 0xF0000000u) != 0xE0000000u)
            throw std::invalid_argument("multicast group must be 224.0.0.0/4");
        unsigned dport = std::stoul(t[3]);
        if (dport == 0 || dport > 65535)
            throw std::invalid_argument("multicast port out of range");
        std::string text;
        for (std::size_t i = 4; i < t.size(); ++i)
        {
            if (i > 4) text += " ";
            text += t[i];
        }
        e->SendMulticast(group, uint16_t(dport), text);
    }
    else if (cmd == "igmp-join" || cmd == "igmp-leave")
    {
        if (t.size() != 3)
            throw std::invalid_argument(cmd + " <device> <group>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        Ipv4 group(t[2]);
        if ((group.value & 0xF0000000u) != 0xE0000000u)
            throw std::invalid_argument("multicast group must be 224.0.0.0/4");
        if (cmd == "igmp-join")
            e->IgmpJoin(group);
        else
            e->IgmpLeave(group);
    }
    else if (cmd == "join-group6" || cmd == "leave-group6")
    {
        if (t.size() != 3 && t.size() != 4)
            throw std::invalid_argument(cmd + " <device> <group6> [port-index]");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        Ipv6 group;
        if (!Ipv6::TryParse(t[2], group) || group.bytes[0] != 0xFF)
            throw std::invalid_argument("IPv6 multicast group must be ff00::/8");
        if (cmd == "leave-group6")
        {
            e->MldLeave(group);
            return;
        }
        Port *egress = nullptr;
        if (t.size() == 4)
        {
            std::size_t idx = std::stoul(t[3]);
            if (idx >= e->portList.size())
                throw std::invalid_argument("join-group6 port index out of range");
            egress = e->portList[idx];
        }
        e->MldJoin(group, egress);
    }
    else if (cmd == "multicast6-send")
    {
        if (t.size() < 5)
            throw std::invalid_argument("multicast6-send <device> <group6> <port> <text...>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        Ipv6 group;
        if (!Ipv6::TryParse(t[2], group) || group.bytes[0] != 0xFF)
            throw std::invalid_argument("IPv6 multicast group must be ff00::/8");
        unsigned dport = std::stoul(t[3]);
        if (dport == 0 || dport > 65535)
            throw std::invalid_argument("multicast6 port out of range");
        std::string text;
        for (std::size_t i = 4; i < t.size(); ++i)
        {
            if (i > 4) text += " ";
            text += t[i];
        }
        e->SendMulticast6(group, uint16_t(dport), text, nullptr);
    }
    else if (cmd == "igmp-snooping")
    {
        if (t.size() != 3 || (t[2] != "on" && t[2] != "off"))
            throw std::invalid_argument("igmp-snooping <switch> on|off");
        Switch *sw = dynamic_cast<Switch *>(topo.FindDevice(t[1]));
        if (!sw)
            throw std::invalid_argument("'" + t[1] + "' is not a switch");
        sw->igmpSnooping = t[2] == "on";
        if (!sw->igmpSnooping)
            sw->igmpMembers.clear();
    }
    else if (cmd == "mld-snooping")
    {
        if (t.size() != 3 || (t[2] != "on" && t[2] != "off"))
            throw std::invalid_argument("mld-snooping <switch> on|off");
        Switch *sw = dynamic_cast<Switch *>(topo.FindDevice(t[1]));
        if (!sw)
            throw std::invalid_argument("'" + t[1] + "' is not a switch");
        sw->mldSnooping = t[2] == "on";
        if (!sw->mldSnooping)
            sw->mldMembers.clear();
    }
    else if (cmd == "igmp-status")
    {
        if (t.size() != 2)
            throw std::invalid_argument("igmp-status <switch>");
        Switch *sw = dynamic_cast<Switch *>(topo.FindDevice(t[1]));
        if (!sw)
            throw std::invalid_argument("'" + t[1] + "' is not a switch");
        std::cout << "igmp " << t[1]
                  << " snooping=" << (sw->igmpSnooping ? "on" : "off")
                  << " groups=" << sw->igmpMembers.size() << "\n";
        for (const auto &kv : sw->igmpMembers)
        {
            std::cout << "  group " << kv.first.second.ToString() << " vlan="
                      << kv.first.first << " ports=";
            bool first = true;
            for (Port *p : kv.second)
            {
                std::size_t idx = 0;
                for (std::size_t i = 0; i < sw->portList.size(); ++i)
                    if (sw->portList[i] == p) { idx = i; break; }
                if (!first) std::cout << ",";
                first = false;
                std::cout << "p" << idx;
            }
            std::cout << "\n";
        }
    }
    else if (cmd == "mld-status")
    {
        if (t.size() != 2)
            throw std::invalid_argument("mld-status <switch>");
        Switch *sw = dynamic_cast<Switch *>(topo.FindDevice(t[1]));
        if (!sw)
            throw std::invalid_argument("'" + t[1] + "' is not a switch");
        std::cout << "mld " << t[1]
                  << " snooping=" << (sw->mldSnooping ? "on" : "off")
                  << " groups=" << sw->mldMembers.size() << "\n";
        for (const auto &kv : sw->mldMembers)
        {
            std::cout << "  group " << kv.first.ToString() << " ports=";
            bool first = true;
            for (Port *p : kv.second)
            {
                std::size_t idx = 0;
                for (std::size_t i = 0; i < sw->portList.size(); ++i)
                    if (sw->portList[i] == p) { idx = i; break; }
                if (!first) std::cout << ",";
                first = false;
                std::cout << "p" << idx;
            }
            std::cout << "\n";
        }
    }
    else if (cmd == "mld6-status")
    {
        if (t.size() != 2)
            throw std::invalid_argument("mld6-status <device>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        std::cout << "mld6 " << t[1] << " groups=" << e->mld6Groups.size()
                  << " received=" << e->multicast6Received << "\n";
        for (const Ipv6 &g : e->mld6Groups)
            std::cout << "  group " << g.ToString() << "\n";
    }
    else if (cmd == "map")
    {
        if (t.size() != 1)
            throw std::invalid_argument("map");
        std::map<const Port *, std::pair<std::string, std::size_t>> pmap;
        for (const auto &kv : topo.devices)
            for (std::size_t i = 0; i < kv.second->portList.size(); ++i)
                pmap[kv.second->portList[i]] = { kv.first, i };

        std::cout << "map:\n";
        for (const auto &kv : topo.devices)
        {
            const Device *d = kv.second.get();
            std::cout << "  " << kv.first << " [" << DeviceKind(d) << "] ("
                      << d->portList.size() << " ports)\n";
            for (std::size_t i = 0; i < d->portList.size(); ++i)
            {
                Port *p = d->portList[i];
                if (!p->link)
                {
                    std::cout << "    p" << i << " -- (unconnected)\n";
                    continue;
                }
                Port *o = p->link->Other(p);
                auto it = pmap.find(o);
                if (it != pmap.end())
                    std::cout << "    p" << i << " -- " << it->second.first
                              << ":" << it->second.second << " ["
                              << DeviceKind(topo.FindDevice(it->second.first))
                              << "]\n";
            }
        }
    }
    else if (cmd == "generate")
    {
        if (t.size() != 4 || t[1] != "tree")
            throw std::invalid_argument("generate tree <depth> <fanout>");
        unsigned depth = std::stoul(t[2]);
        unsigned fanout = std::stoul(t[3]);
        GenerateTree(topo, depth, fanout);
    }
    else if (cmd == "tcp-lite-echo")
    {
        if (t.size() != 3 && t.size() != 4)
            throw std::invalid_argument("tcp-lite-echo <device> on|off [port]");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        if (t[2] != "on" && t[2] != "off")
            throw std::invalid_argument("tcp-lite-echo <device> on|off [port]");
        unsigned port = 0;
        if (t.size() == 4)
        {
            port = std::stoul(t[3]);
            if (port == 0 || port > 65535)
                throw std::invalid_argument("tcp echo port out of range");
        }
        if (t[2] == "on" && port == 0)
            throw std::invalid_argument("tcp-echo on requires a port");
        e->SetTcpEcho(t[2] == "on", uint16_t(port));
    }
    else if (cmd == "tcp-lite-echo-client")
    {
        if (t.size() < 5)
            throw std::invalid_argument("tcp-lite-echo-client <device> <ip> <port> <text...>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        unsigned port = std::stoul(t[3]);
        if (port == 0 || port > 65535)
            throw std::invalid_argument("tcp port out of range");
        std::string text;
        for (std::size_t i = 4; i < t.size(); ++i)
        {
            if (i > 4) text += " ";
            text += t[i];
        }
        e->TcpEchoClient(Ipv4(t[2]), uint16_t(port), text);
    }
    else if (cmd == "tcp-listen")
    {
        if (t.size() != 3 && t.size() != 4)
            throw std::invalid_argument("tcp-listen <device> on|off [port]");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        if (t[2] != "on" && t[2] != "off")
            throw std::invalid_argument("tcp-listen <device> on|off [port]");
        unsigned port = 0;
        if (t.size() == 4)
        {
            port = std::stoul(t[3]);
            if (port == 0 || port > 65535)
                throw std::invalid_argument("tcp listen port out of range");
        }
        if (t[2] == "on" && port == 0)
            throw std::invalid_argument("tcp-listen on requires a port");
        e->SetTcpListen(t[2] == "on", uint16_t(port));
    }
    else if (cmd == "tcp-keepalive")
    {
        if (t.size() != 3 && t.size() != 6)
            throw std::invalid_argument("tcp-keepalive <device> on [idle interval count]|off");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        if (t[2] != "on" && t[2] != "off")
            throw std::invalid_argument("tcp-keepalive <device> on|off");
        if (t[2] == "off")
        {
            if (t.size() != 3)
                throw std::invalid_argument("tcp-keepalive <device> off");
            e->SetTcpKeepalive(false);
            return;
        }
        uint64_t idle = 300, interval = 75;
        uint8_t count = 3;
        if (t.size() == 6)
        {
            idle = std::stoull(t[3]);
            interval = std::stoull(t[4]);
            unsigned c = std::stoul(t[5]);
            if (idle == 0 || interval == 0 || c == 0 || c > 255)
                throw std::invalid_argument("tcp-keepalive parameters out of range");
            count = uint8_t(c);
        }
        e->SetTcpKeepalive(true, idle, interval, count);
    }
    else if (cmd == "tcp-backlog")
    {
        if (t.size() != 3)
            throw std::invalid_argument("tcp-backlog <device> <1-1024>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        unsigned n = std::stoul(t[2]);
        if (n < 1 || n > 1024)
            throw std::invalid_argument("tcp-backlog must be 1..1024");
        e->tcpBacklog = n;
    }
    else if (cmd == "tcp-congestion")
    {
        if (t.size() != 3)
            throw std::invalid_argument("tcp-congestion <device> reno|cubic");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        if (t[2] == "reno")
            e->SetTcpCongestion(TcpConnection::Reno);
        else if (t[2] == "cubic")
            e->SetTcpCongestion(TcpConnection::Cubic);
        else
            throw std::invalid_argument("tcp-congestion must be reno or cubic");
    }
    else if (cmd == "tcp-tlp")
    {
        if (t.size() != 3)
            throw std::invalid_argument("tcp-tlp <device> on|off");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        if (t[2] != "on" && t[2] != "off")
            throw std::invalid_argument("tcp-tlp <device> on|off");
        e->SetTcpTlp(t[2] == "on");
    }
    else if (cmd == "tcp-prr")
    {
        if (t.size() != 3)
            throw std::invalid_argument("tcp-prr <device> on|off");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        if (t[2] != "on" && t[2] != "off")
            throw std::invalid_argument("tcp-prr <device> on|off");
        e->SetTcpPrr(t[2] == "on");
    }
    else if (cmd == "tcp-rack")
    {
        if (t.size() != 3)
            throw std::invalid_argument("tcp-rack <device> on|off");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        if (t[2] != "on" && t[2] != "off")
            throw std::invalid_argument("tcp-rack <device> on|off");
        e->SetTcpRack(t[2] == "on");
    }
    else if (cmd == "tcp-pacing")
    {
        if (t.size() != 3)
            throw std::invalid_argument("tcp-pacing <device> on|off");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        if (t[2] != "on" && t[2] != "off")
            throw std::invalid_argument("tcp-pacing <device> on|off");
        e->SetTcpPacing(t[2] == "on");
    }
    else if (cmd == "tcp-plpmtud")
    {
        if (t.size() != 3)
            throw std::invalid_argument("tcp-plpmtud <device> on|off");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        if (t[2] != "on" && t[2] != "off")
            throw std::invalid_argument("tcp-plpmtud <device> on|off");
        e->SetTcpPlpmtud(t[2] == "on");
        for (TcpConnection &c : e->tcpConns)
        {
            c.plpmtudEnabled = e->tcpPlpmtud;
            c.plpmtudHigh = 0;
            c.plpmtudLow = 0;
            c.plpmtudProbeInFlight = false;
        }
    }
    else if (cmd == "tcp-port-range")
    {
        if (t.size() != 4)
            throw std::invalid_argument("tcp-port-range <device> <min> <max>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        unsigned minimum = std::stoul(t[2]);
        unsigned maximum = std::stoul(t[3]);
        if (minimum < 1024 || maximum > 65535 || minimum > maximum)
            throw std::invalid_argument("tcp port range must satisfy 1024 <= min <= max <= 65535");
        e->SetTcpPortRange(uint16_t(minimum), uint16_t(maximum));
    }
    else if (cmd == "tcp-status")
    {
        if (t.size() != 2)
            throw std::invalid_argument("tcp-status <device>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");

        e->CleanupTcpConns();
        std::cout << "tcp " << t[1] << ": conns=" << e->tcpConns.size()
                  << " accepted=" << e->tcpAccepted
                  << " dropped=" << e->tcpDropped
                  << " resets=" << e->tcpResetsSent
                  << " backlog=" << e->tcpBacklog
                  << " cookies=" << e->tcpCookiesAccepted
                  << "/" << e->tcpCookiesSent
                  << " keepalive=" << (e->tcpKeepalive ? "on" : "off")
                  << "\n";
        for (const TcpConnection &c : e->tcpConns)
            std::cout << "  conn " << c.localPort
                      << " -> " << c.remoteIp.ToString() << ":" << c.remotePort
                      << " state=" << TcpStateName(c.state)
                      << " rto=" << c.rto
                      << " mss=" << c.mss
                      << " pmtu=" << c.pathMtu
                      << " plpmtud=" << (c.plpmtudEnabled ? "on" : "off")
                      << " cwnd=" << c.cwnd
                      << " wnd=" << c.sndWnd
                      << " unacked=" << c.unacked.size()
                      << " retrans=" << c.totalRetransmits
                      << " dsack=" << c.dsacks
                      << " ecn=" << (c.ecnEnabled ? "on" : "off")
                      << " ce=" << c.ecnCePackets << "\n";
    }
    else if (cmd == "tcp-connect")
    {
        if (t.size() < 4)
            throw std::invalid_argument("tcp-connect <device> <ip> <port> [text...]");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        unsigned port = std::stoul(t[3]);
        if (port == 0 || port > 65535)
            throw std::invalid_argument("tcp port out of range");
        std::string text;
        for (std::size_t i = 4; i < t.size(); ++i)
        {
            if (i > 4) text += " ";
            text += t[i];
        }
        e->TcpConnect(Ipv4(t[2]), uint16_t(port), text);
    }
    else if (cmd == "tcp-send")
    {
        if (t.size() < 2)
            throw std::invalid_argument("tcp-send <device> <text...>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        std::string text;
        for (std::size_t i = 2; i < t.size(); ++i)
        {
            if (i > 2) text += " ";
            text += t[i];
        }
        e->TcpSend(text);
    }
    else if (cmd == "dhcp-server")
    {
        if (t.size() != 3 && t.size() != 7 && t.size() != 8)
            throw std::invalid_argument("dhcp-server <device> on <start> <end> <prefix> <gateway> [dns] | off");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        if (t[2] == "off")
        {
            if (t.size() != 3)
                throw std::invalid_argument("dhcp-server <device> off");
            e->SetDhcpServer(false, Ipv4::Any(), Ipv4::Any(), 0, Ipv4::Any(), Ipv4::Any());
            return;
        }
        if (t[2] != "on" || t.size() < 7)
            throw std::invalid_argument("dhcp-server <device> on <start> <end> <prefix> <gateway> [dns]");

        Ipv4 start(t[3]);
        Ipv4 end(t[4]);
        unsigned prefix = std::stoul(t[5]);
        if (prefix > 32)
            throw std::invalid_argument("dhcp prefix out of range");
        Ipv4 gw(t[6]);
        Ipv4 dns = (t.size() == 8) ? Ipv4(t[7]) : Ipv4::Any();
        if (end.value < start.value)
            throw std::invalid_argument("dhcp pool end is before start");
        e->SetDhcpServer(true, start, end, uint8_t(prefix), gw, dns);
    }
    else if (cmd == "dhcp-client")
    {
        if (t.size() != 2 && t.size() != 3)
            throw std::invalid_argument("dhcp-client <device> [port-index]");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        std::size_t idx = 0;
        if (t.size() == 3)
            idx = std::stoul(t[2]);
        if (idx >= e->portList.size())
            throw std::invalid_argument("dhcp-client port index out of range");
        e->StartDhcpClient(e->portList[idx]);
    }
    else if (cmd == "dhcp-lease-time")
    {
        if (t.size() != 3)
            throw std::invalid_argument("dhcp-lease-time <device> <seconds>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        unsigned long sec = std::stoul(t[2]);
        if (sec == 0 || sec > 604800)
            throw std::invalid_argument("dhcp lease time must be 1..604800 seconds");
        e->SetDhcpLeaseTime(uint32_t(sec));
    }
    else if (cmd == "dhcp-release")
    {
        if (t.size() != 2)
            throw std::invalid_argument("dhcp-release <device>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        e->SendDhcpRelease();
    }
    else if (cmd == "dhcp-relay")
    {
        if (t.size() != 4)
            throw std::invalid_argument("dhcp-relay <router> <dev:idx> <server-ip>|off");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        auto ref = ParsePortRef(t[2]);
        if (ref.first != t[1] || ref.second >= r->portList.size())
            throw std::invalid_argument("dhcp-relay port must belong to the router");
        Port *p = r->portList[ref.second];
        if (t[3] == "off")
        {
            r->SetDhcpRelay(p, false, Ipv4::Any());
            return;
        }
        r->SetDhcpRelay(p, true, Ipv4(t[3]));
    }
    else if (cmd == "dhcp6-relay")
    {
        if (t.size() != 4)
            throw std::invalid_argument("dhcp6-relay <router> <dev:idx> <server6>|off");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        auto ref = ParsePortRef(t[2]);
        if (ref.first != t[1] || ref.second >= r->portList.size())
            throw std::invalid_argument("dhcp6-relay port must belong to the router");
        Port *p = r->portList[ref.second];
        if (t[3] == "off")
        {
            r->SetDhcp6Relay(p, false, Ipv6());
            return;
        }
        r->SetDhcp6Relay(p, true, Ipv6(t[3]));
    }
    else if (cmd == "dhcp6-server")
    {
        if (t.size() != 3 && t.size() != 6 && t.size() != 7)
            throw std::invalid_argument("dhcp6-server <device> on <start6> <end6> <prefix> [dns6] | off");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        if (t[2] == "off")
        {
            if (t.size() != 3)
                throw std::invalid_argument("dhcp6-server <device> off");
            e->dhcp6ServerEnabled = false;
            return;
        }
        if (t[2] != "on" || t.size() < 6)
            throw std::invalid_argument("dhcp6-server <device> on <start6> <end6> <prefix> [dns6]");
        Ipv6 start, end;
        if (!Ipv6::TryParse(t[3], start) || !Ipv6::TryParse(t[4], end))
            throw std::invalid_argument("invalid DHCPv6 pool address");
        unsigned prefix = std::stoul(t[5]);
        if (prefix > 128)
            throw std::invalid_argument("DHCPv6 prefix out of range");
        if (end < start)
            throw std::invalid_argument("DHCPv6 pool end is before start");
        e->dhcp6ServerEnabled = true;
        e->dhcp6PoolStart = start;
        e->dhcp6PoolEnd = end;
        e->dhcp6Prefix = uint8_t(prefix);
        e->dhcp6HasDns = false;
        if (t.size() == 7)
        {
            if (!Ipv6::TryParse(t[6], e->dhcp6Dns))
                throw std::invalid_argument("invalid DHCPv6 DNS address");
            e->dhcp6HasDns = true;
        }
    }
    else if (cmd == "dhcp6-client")
    {
        if (t.size() != 2 && t.size() != 3)
            throw std::invalid_argument("dhcp6-client <device> [port-index]");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        std::size_t idx = 0;
        if (t.size() == 3)
            idx = std::stoul(t[2]);
        if (idx >= e->portList.size())
            throw std::invalid_argument("dhcp6-client port index out of range");
        if (!e->portList[idx]->hasIp6)
            throw std::invalid_argument("dhcp6-client port needs an IPv6 source address");
        e->Dhcp6Client(e->portList[idx]);
    }
    else if (cmd == "dhcp6-lease-time")
    {
        if (t.size() != 3)
            throw std::invalid_argument("dhcp6-lease-time <device> <seconds>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        unsigned long sec = std::stoul(t[2]);
        if (sec == 0 || sec > 604800)
            throw std::invalid_argument("DHCPv6 lease time must be 1..604800 seconds");
        e->dhcp6LeaseTime = uint32_t(sec);
    }
    else if (cmd == "dhcp6-status")
    {
        if (t.size() != 2)
            throw std::invalid_argument("dhcp6-status <device>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        const char *clientState = e->dhcp6ClientPending ? "pending"
            : (e->dhcp6ClientState == 3 ? "bound" : "idle");
        std::cout << "dhcp6 " << t[1]
                  << " server=" << (e->dhcp6ServerEnabled ? "on" : "off")
                  << " client=" << clientState
                  << " bindings=" << e->dhcp6Bindings.size() << "\n";
        if (e->dhcp6ServerEnabled)
            std::cout << "  pool " << e->dhcp6PoolStart.ToString() << "-"
                      << e->dhcp6PoolEnd.ToString() << "/"
                      << int(e->dhcp6Prefix) << "\n";
        for (const auto &b : e->dhcp6Bindings)
            std::cout << "  lease " << b.second.ToString() << "\n";
    }
    else if (cmd == "dhcp6-pd-server")
    {
        if (t.size() < 3)
            throw std::invalid_argument("dhcp6-pd-server <device> on <base6> <length> [count] | off");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        if (t[2] == "off")
        {
            if (t.size() != 3)
                throw std::invalid_argument("dhcp6-pd-server <device> off");
            e->dhcp6PdServerEnabled = false;
            return;
        }
        if (t[2] != "on" || (t.size() != 5 && t.size() != 6))
            throw std::invalid_argument("dhcp6-pd-server <device> on <base6> <length> [count]");
        Ipv6 base;
        if (!Ipv6::TryParse(t[3], base))
            throw std::invalid_argument("invalid DHCPv6-PD base prefix");
        unsigned len = std::stoul(t[4]);
        if (len < 48 || len > 64 || len % 8 != 0)
            throw std::invalid_argument("DHCPv6-PD length must be 48, 56, or 64");
        unsigned long count = 254;
        if (t.size() == 6)
            count = std::stoul(t[5]);
        if (count == 0 || count > 254)
            throw std::invalid_argument("DHCPv6-PD count must be 1..254");
        e->dhcp6PdServerEnabled = true;
        e->dhcp6PdPoolStart = base;
        e->dhcp6PdLength = uint8_t(len);
        e->dhcp6PdCount = uint16_t(count);
    }
    else if (cmd == "dhcp6-pd-client")
    {
        if (t.size() != 2 && t.size() != 3)
            throw std::invalid_argument("dhcp6-pd-client <device> [port-index]");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        std::size_t idx = 0;
        if (t.size() == 3)
            idx = std::stoul(t[2]);
        if (idx >= e->portList.size())
            throw std::invalid_argument("dhcp6-pd-client port index out of range");
        if (!e->portList[idx]->hasIp6)
            throw std::invalid_argument("dhcp6-pd-client port needs an IPv6 source address");
        e->Dhcp6PdClient(e->portList[idx]);
    }
    else if (cmd == "dhcp6-pd-status")
    {
        if (t.size() != 2)
            throw std::invalid_argument("dhcp6-pd-status <device>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        std::cout << "dhcp6-pd " << t[1]
                  << " server=" << (e->dhcp6PdServerEnabled ? "on" : "off")
                  << " client=" << e->Dhcp6PdStatus()
                  << " bindings=" << e->dhcp6PdBindings.size() << "\n";
        if (e->dhcp6PdServerEnabled)
        {
            std::cout << "  pool " << e->dhcp6PdPoolStart.ToString()
                      << "/" << int(e->dhcp6PdLength)
                      << " count " << e->dhcp6PdCount << "\n";
            for (const auto &b : e->dhcp6PdBindings)
                std::cout << "  delegated " << b.second.ToString()
                          << "/" << int(e->dhcp6PdLength) << "\n";
        }
    }
    else if (cmd == "ecn-mark")
    {
        if (t.size() != 4)
            throw std::invalid_argument("ecn-mark <router> <dev:idx> on|off");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        auto ref = ParsePortRef(t[2]);
        if (ref.first != t[1] || ref.second >= r->portList.size())
            throw std::invalid_argument("ecn-mark port must belong to the router");
        if (t[3] != "on" && t[3] != "off")
            throw std::invalid_argument("ecn-mark <router> <dev:idx> on|off");
        r->SetEcnMark(r->portList[ref.second], t[3] == "on");
    }
    else if (cmd == "qos-mark")
    {
        if (t.size() != 4)
            throw std::invalid_argument("qos-mark <router> <dev:idx> <dscp|off>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        auto ref = ParsePortRef(t[2]);
        if (ref.first != t[1] || ref.second >= r->portList.size())
            throw std::invalid_argument("qos-mark port must belong to the router");
        Port *port = r->portList[ref.second];
        if (t[3] == "off")
        {
            port->qosMarkSet = false;
            port->qosMark = 0;
            return;
        }
        unsigned dscp = std::stoul(t[3]);
        if (dscp > 63)
            throw std::invalid_argument("qos-mark DSCP must be 0-63");
        port->qosMarkSet = true;
        port->qosMark = uint8_t(dscp);
    }
    else if (cmd == "qos-remark")
    {
        if (t.size() != 3 && t.size() != 5)
            throw std::invalid_argument("qos-remark <router> <dev:idx> <from-dscp> <to-dscp> | clear");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        auto ref = ParsePortRef(t[2]);
        if (ref.first != t[1] || ref.second >= r->portList.size())
            throw std::invalid_argument("qos-remark port must belong to the router");
        Port *port = r->portList[ref.second];
        if (t.size() == 3 && t[2] == "clear")
        {
            port->qosRemark.clear();
            return;
        }
        if (t.size() != 5)
            throw std::invalid_argument("qos-remark <router> <dev:idx> <from-dscp> <to-dscp> | clear");
        unsigned from = std::stoul(t[3]);
        unsigned to = std::stoul(t[4]);
        if (from > 63 || to > 63)
            throw std::invalid_argument("qos-remark DSCP must be 0-63");
        port->qosRemark[uint8_t(from)] = uint8_t(to);
    }
    else if (cmd == "qos-police")
    {
        if (t.size() != 4)
            throw std::invalid_argument("qos-police <router> <dev:idx> <pps|off>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        auto ref = ParsePortRef(t[2]);
        if (ref.first != t[1] || ref.second >= r->portList.size())
            throw std::invalid_argument("qos-police port must belong to the router");
        Port *port = r->portList[ref.second];
        if (t[3] == "off")
        {
            port->qosPps = 0;
            port->qosTokens = 0;
            port->qosDrops = 0;
            return;
        }
        unsigned long pps = std::stoul(t[3]);
        if (pps == 0 || pps > 1000000)
            throw std::invalid_argument("qos-police pps must be 1-1000000");
        port->qosPps = uint32_t(pps);
        port->qosTokens = double(pps);
        port->qosLast = r->clock ? r->clock->Now() : 0;
        port->qosDrops = 0;
    }
    else if (cmd == "qos-shape")
    {
        if (t.size() != 4)
            throw std::invalid_argument("qos-shape <router> <dev:idx> <pps|off>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        auto ref = ParsePortRef(t[2]);
        if (ref.first != t[1] || ref.second >= r->portList.size())
            throw std::invalid_argument("qos-shape port must belong to the router");
        Port *port = r->portList[ref.second];
        if (t[3] == "off")
        {
            port->qosShapePps = 0;
            r->qosQueues.erase(port);
            return;
        }
        unsigned long pps = std::stoul(t[3]);
        if (pps == 0 || pps > 1000000)
            throw std::invalid_argument("qos-shape pps must be 1-1000000");
        port->qosShapePps = uint32_t(pps);
        port->qosShapeDrops = 0;
        r->StartQos();
    }
    else if (cmd == "qos-priority")
    {
        if (t.size() != 4)
            throw std::invalid_argument("qos-priority <router> <dev:idx> <dscp|clear>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        auto ref = ParsePortRef(t[2]);
        if (ref.first != t[1] || ref.second >= r->portList.size())
            throw std::invalid_argument("qos-priority port must belong to the router");
        Port *port = r->portList[ref.second];
        if (t[3] == "clear")
        {
            port->qosHigh.clear();
            return;
        }
        unsigned dscp = std::stoul(t[3]);
        if (dscp > 63)
            throw std::invalid_argument("qos-priority DSCP must be 0-63");
        port->qosHigh.insert(uint8_t(dscp));
    }
    else if (cmd == "qos-status")
    {
        if (t.size() != 2)
            throw std::invalid_argument("qos-status <router>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        std::cout << "qos " << t[1] << ":\n";
        for (std::size_t i = 0; i < r->portList.size(); ++i)
        {
            Port *p = r->portList[i];
            if (!p->qosMarkSet && p->qosPps == 0 && p->qosRemark.empty() &&
                p->qosShapePps == 0 && p->qosHigh.empty())
                continue;
            std::size_t depth = 0;
            auto qit = r->qosQueues.find(p);
            if (qit != r->qosQueues.end())
                depth = qit->second.high.size() + qit->second.low.size();
            std::cout << "  p" << i
                      << " dscp=" << (p->qosMarkSet ? int(p->qosMark) : -1)
                      << " police=" << p->qosPps
                      << " drops=" << p->qosDrops
                      << " shape=" << p->qosShapePps
                      << " queue=" << depth
                      << " shape-drops=" << p->qosShapeDrops;
            if (!p->qosHigh.empty())
            {
                std::cout << " priority=";
                bool hf = true;
                for (uint8_t d : p->qosHigh)
                {
                    if (!hf) std::cout << ",";
                    hf = false;
                    std::cout << int(d);
                }
            }
            if (!p->qosRemark.empty())
            {
                std::cout << " remark=";
                bool rf = true;
                for (const auto &rv : p->qosRemark)
                {
                    if (!rf) std::cout << ",";
                    rf = false;
                    std::cout << int(rv.first) << ":" << int(rv.second);
                }
            }
            std::cout << "\n";
        }
    }
    else if (cmd == "dns-server")
    {
        if (t.size() != 3)
            throw std::invalid_argument("dns-server <device> on|off");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        if (t[2] != "on" && t[2] != "off")
            throw std::invalid_argument("dns-server <device> on|off");
        e->SetDnsServer(t[2] == "on");
    }
    else if (cmd == "dns-ttl")
    {
        if (t.size() != 3)
            throw std::invalid_argument("dns-ttl <device> <seconds>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        unsigned long sec = std::stoul(t[2]);
        if (sec > 86400)
            throw std::invalid_argument("dns ttl must be 0..86400 seconds");
        e->SetDnsTtl(uint32_t(sec));
    }
    else if (cmd == "dns-negative-ttl")
    {
        if (t.size() != 3)
            throw std::invalid_argument("dns-negative-ttl <device> <seconds>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        unsigned long sec = std::stoul(t[2]);
        if (sec > 86400)
            throw std::invalid_argument("dns negative ttl must be 0..86400 seconds");
        e->SetDnsNegativeTtl(uint32_t(sec));
    }
    else if (cmd == "dns-cache-size")
    {
        if (t.size() != 3)
            throw std::invalid_argument("dns-cache-size <device> <entries>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        unsigned long entries = std::stoul(t[2]);
        if (entries == 0 || entries > 65536)
            throw std::invalid_argument("dns cache size must be 1..65536");
        e->SetDnsCacheLimit(std::size_t(entries));
    }
    else if (cmd == "dns-ttl-bounds")
    {
        if (t.size() != 4)
            throw std::invalid_argument("dns-ttl-bounds <device> <min> <max>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        unsigned long minimum = std::stoul(t[2]);
        unsigned long maximum = std::stoul(t[3]);
        if (maximum > 86400 || minimum > maximum)
            throw std::invalid_argument("dns ttl bounds must satisfy 0 <= min <= max <= 86400");
        e->SetDnsTtlBounds(uint32_t(minimum), uint32_t(maximum));
    }
    else if (cmd == "dns-record")
    {
        if (t.size() != 4 && t.size() != 5)
            throw std::invalid_argument("dns-record <device> <name> <ip> [ttl]");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        uint32_t ttl = e->dnsTtl;
        if (t.size() == 5)
        {
            unsigned long parsed = std::stoul(t[4]);
            if (parsed > 86400)
                throw std::invalid_argument("dns record ttl out of range");
            ttl = uint32_t(parsed);
        }
        e->AddDnsRecord(t[2], Ipv4(t[3]));
        e->SetDnsRrTtl(t[2], 1, ttl);
    }
    else if (cmd == "dns-aaaa")
    {
        if (t.size() != 4 && t.size() != 5)
            throw std::invalid_argument("dns-aaaa <device> <name> <ipv6> [ttl]");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        Ipv6 ip;
        if (!Ipv6::TryParse(t[3], ip))
            throw std::invalid_argument("invalid IPv6 address");
        uint32_t ttl = e->dnsTtl;
        if (t.size() == 5)
        {
            unsigned long parsed = std::stoul(t[4]);
            if (parsed > 86400)
                throw std::invalid_argument("dns AAAA ttl out of range");
            ttl = uint32_t(parsed);
        }
        e->AddDnsAaaa(t[2], ip);
        e->SetDnsRrTtl(t[2], DnsMessage::kTypeAaaa, ttl);
    }
    else if (cmd == "dns-cname")
    {
        if (t.size() != 4 && t.size() != 5)
            throw std::invalid_argument("dns-cname <device> <alias> <target> [ttl]");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        uint32_t ttl = e->dnsTtl;
        if (t.size() == 5)
        {
            unsigned long parsed = std::stoul(t[4]);
            if (parsed > 86400)
                throw std::invalid_argument("dns cname ttl out of range");
            ttl = uint32_t(parsed);
        }
        e->AddDnsCname(t[2], t[3]);
        e->SetDnsRrTtl(t[2], 5, ttl);
    }
    else if (cmd == "dns-mx")
    {
        if (t.size() != 5 && t.size() != 6)
            throw std::invalid_argument("dns-mx <device> <name> <preference> <exchange> [ttl]");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        unsigned long pref = std::stoul(t[3]);
        if (pref > 65535)
            throw std::invalid_argument("dns MX preference out of range");
        uint32_t ttl = e->dnsTtl;
        if (t.size() == 6)
        {
            unsigned long parsed = std::stoul(t[5]);
            if (parsed > 86400)
                throw std::invalid_argument("dns MX ttl out of range");
            ttl = uint32_t(parsed);
        }
        e->AddDnsMx(t[2], uint16_t(pref), t[4]);
        e->SetDnsRrTtl(t[2], 15, ttl);
    }
    else if (cmd == "dns-zone")
    {
        if (t.size() != 3)
            throw std::invalid_argument("dns-zone <device> <zone>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        e->AddDnsZone(t[2]);
    }
    else if (cmd == "dns-secondary")
    {
        if (t.size() != 4)
            throw std::invalid_argument("dns-secondary <device> <zone> <primary-ip>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        e->AddDnsSecondary(t[2], Ipv4(t[3]));
    }
    else if (cmd == "dns-notify-target")
    {
        if (t.size() < 4)
            throw std::invalid_argument("dns-notify-target <device> <zone> <ip> [ip...]");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        if (t.size() > 11)
            throw std::invalid_argument("dns-notify-target supports at most 8 addresses");
        std::vector<Ipv4> targets;
        for (std::size_t i = 3; i < t.size(); ++i)
            targets.push_back(Ipv4(t[i]));
        e->SetDnsNotifyTargets(t[2], targets);
    }
    else if (cmd == "dns-notify")
    {
        if (t.size() != 3)
            throw std::invalid_argument("dns-notify <device> <zone>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        e->NotifyDnsZone(t[2]);
    }
    else if (cmd == "dns-ns")
    {
        if (t.size() != 4)
            throw std::invalid_argument("dns-ns <device> <owner> <nameserver>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        e->AddDnsNs(t[2], t[3]);
    }
    else if (cmd == "dns-soa")
    {
        if (t.size() != 5 && t.size() != 11)
            throw std::invalid_argument("dns-soa <device> <zone> <mname> <rname> [ttl serial refresh retry expire minimum]");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        uint32_t ttl = e->dnsTtl;
        uint32_t serial = 1;
        uint32_t refresh = 3600;
        uint32_t retry = 600;
        uint32_t expire = 86400;
        uint32_t minimum = e->dnsNegativeTtl;
        if (t.size() == 11)
        {
            ttl = uint32_t(std::stoul(t[5]));
            serial = uint32_t(std::stoul(t[6]));
            refresh = uint32_t(std::stoul(t[7]));
            retry = uint32_t(std::stoul(t[8]));
            expire = uint32_t(std::stoul(t[9]));
            minimum = uint32_t(std::stoul(t[10]));
        }
        e->SetDnsSoa(t[2], t[3], t[4], ttl, serial, refresh, retry,
                     expire, minimum);
    }
    else if (cmd == "dns-query")
    {
        if (t.size() != 3 && t.size() != 4 && t.size() != 5)
            throw std::invalid_argument("dns-query <device> [server-ip] <name> [A|AAAA|NS|SOA|PTR|MX]");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");

        uint16_t qtype = DnsMessage::kTypeA;
        auto parseType = [](const std::string &tok, uint16_t &out) -> bool
        {
            std::string ty;
            for(char c : tok)
                ty.push_back(char(std::toupper(static_cast<unsigned char>(c))));
            if (ty == "A" || ty == "1") { out = DnsMessage::kTypeA; return true; }
            if (ty == "NS" || ty == "2") { out = DnsMessage::kTypeNs; return true; }
            if (ty == "SOA" || ty == "6") { out = DnsMessage::kTypeSoa; return true; }
            if (ty == "PTR" || ty == "12") { out = DnsMessage::kTypePtr; return true; }
            if (ty == "MX" || ty == "15") { out = DnsMessage::kTypeMx; return true; }
            if (ty == "AAAA" || ty == "28") { out = DnsMessage::kTypeAaaa; return true; }
            return false;
        };

        std::string name;
        bool explicitServer = false;
        Ipv4 server;
        if (t.size() == 5)
        {
            if (!parseType(t[4], qtype))
                throw std::invalid_argument("dns query type must be A, AAAA, NS, SOA, PTR or MX");
            server = Ipv4(t[2]);
            name = t[3];
            explicitServer = true;
        }
        else if (t.size() == 4)
        {
            Ipv4 maybeServer;
            uint16_t maybeType = DnsMessage::kTypeA;
            if (!Ipv4::TryParse(t[2], maybeServer) && parseType(t[3], maybeType))
            {
                qtype = maybeType;
                name = t[2];
            }
            else
            {
                server = Ipv4(t[2]);
                name = t[3];
                explicitServer = true;
            }
        }
        else
            name = t[2];

        if (explicitServer)
            e->DnsQuery(server, name, qtype);
        else
        {
            if (e->dnsServers.empty())
                throw std::invalid_argument("dns-query: no resolver configured (use dns-resolver, dhcp, or pass a server)");
            e->DnsQuery(name, qtype);
        }
    }
    else if (cmd == "dns-axfr")
    {
        if (t.size() != 4)
            throw std::invalid_argument("dns-axfr <device> <server-ip> <zone>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        e->DnsAxfr(Ipv4(t[2]), t[3]);
    }
    else if (cmd == "dns-ixfr")
    {
        if (t.size() != 5)
            throw std::invalid_argument("dns-ixfr <device> <server-ip> <zone> <serial>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        unsigned long serial = std::stoul(t[4]);
        e->DnsIxfr(Ipv4(t[2]), t[3], uint32_t(serial));
    }
    else if (cmd == "dns-axfr-allow")
    {
        if (t.size() < 3)
            throw std::invalid_argument("dns-axfr-allow <device> <ip> [ip...] | any|none");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        if (t[2] == "any" || t[2] == "none")
        {
            if (t.size() != 3)
                throw std::invalid_argument("dns-axfr-allow <device> any|none");
            e->SetDnsAxfrAllow({}, t[2] == "any");
            return;
        }
        if (t.size() > 10)
            throw std::invalid_argument("dns-axfr-allow supports at most 8 addresses");
        std::vector<Ipv4> allow;
        for (std::size_t i = 2; i < t.size(); ++i)
            allow.push_back(Ipv4(t[i]));
        e->SetDnsAxfrAllow(allow, false);
    }
    else if (cmd == "dns-tsig")
    {
        if (t.size() != 4 && t.size() != 5)
            throw std::invalid_argument("dns-tsig <device> <key-name> <secret> [md5|sha1|sha256]");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        std::string alg = (t.size() == 5) ? t[4] : "sha256";
        for(char &c : alg)
            c = char(std::tolower(static_cast<unsigned char>(c)));
        if (alg != "md5" && alg != "sha1" && alg != "sha256" &&
            alg != "hmac-md5.sig-alg.reg.int." && alg != "hmac-sha1." &&
            alg != "hmac-sha256.")
            throw std::invalid_argument("dns-tsig algorithm must be md5, sha1 or sha256");
        e->AddDnsTsig(t[2], t[3], alg);
    }
    else if (cmd == "dns-tsig-require")
    {
        if (t.size() != 3)
            throw std::invalid_argument("dns-tsig-require <device> on|off");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        if (t[2] != "on" && t[2] != "off")
            throw std::invalid_argument("dns-tsig-require <device> on|off");
        e->SetDnsTsigRequired(t[2] == "on");
    }
    else if (cmd == "dns-update-allow")
    {
        if (t.size() < 3)
            throw std::invalid_argument("dns-update-allow <device> <ip> [ip...] | any|none");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        if (t[2] == "any" || t[2] == "none")
        {
            if (t.size() != 3)
                throw std::invalid_argument("dns-update-allow <device> any|none");
            e->SetDnsUpdateAllow({}, t[2] == "any");
            return;
        }
        if (t.size() > 10)
            throw std::invalid_argument("dns-update-allow supports at most 8 addresses");
        std::vector<Ipv4> allow;
        for (std::size_t i = 2; i < t.size(); ++i)
            allow.push_back(Ipv4(t[i]));
        e->SetDnsUpdateAllow(allow, false);
    }
    else if (cmd == "dns-update-add")
    {
        if (t.size() != 6 && t.size() != 7)
            throw std::invalid_argument("dns-update-add <device> <server-ip> <zone> <name> <ip> [ttl]");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        uint32_t ttl = 60;
        if (t.size() == 7)
        {
            unsigned long parsed = std::stoul(t[6]);
            if (parsed > 86400)
                throw std::invalid_argument("dns update ttl out of range");
            ttl = uint32_t(parsed);
        }
        e->DnsUpdateAdd(Ipv4(t[2]), t[3], t[4], Ipv4(t[5]), ttl);
    }
    else if (cmd == "dns-update-del")
    {
        if (t.size() != 5 && t.size() != 6)
            throw std::invalid_argument("dns-update-del <device> <server-ip> <zone> <name> [A|ANY]");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        uint16_t type = DnsMessage::kTypeA;
        if (t.size() == 6)
        {
            std::string ty;
            for(char c : t[5])
                ty.push_back(char(std::toupper(static_cast<unsigned char>(c))));
            if (ty == "A")
                type = DnsMessage::kTypeA;
            else if (ty == "ANY")
                type = 255;
            else
                throw std::invalid_argument("dns-update-del type must be A or ANY");
        }
        e->DnsUpdateDelete(Ipv4(t[2]), t[3], t[4], type);
    }
    else if (cmd == "dns-update-check")
    {
        if (t.size() != 6)
            throw std::invalid_argument("dns-update-check <device> <server-ip> <zone> <name> <ip>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        e->DnsUpdateCheck(Ipv4(t[2]), t[3], t[4], Ipv4(t[5]));
    }
    else if (cmd == "dns-resolver")
    {
        if (t.size() < 3)
            throw std::invalid_argument("dns-resolver <device> <ip> [ip...] | off");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        if (t[2] == "off")
        {
            if (t.size() != 3)
                throw std::invalid_argument("dns-resolver <device> off");
            e->SetDnsResolvers({});
            return;
        }
        if (t.size() > 10)
            throw std::invalid_argument("dns-resolver supports at most 8 servers");
        std::vector<Ipv4> servers;
        for (std::size_t i = 2; i < t.size(); ++i)
            servers.push_back(Ipv4(t[i]));
        e->SetDnsResolvers(servers);
    }
    else if (cmd == "dns-retry")
    {
        if (t.size() != 4)
            throw std::invalid_argument("dns-retry <device> <timeout> <attempts>");
        EndDevice *e = dynamic_cast<EndDevice *>(topo.FindDevice(t[1]));
        if (!e)
            throw std::invalid_argument("'" + t[1] + "' is not an end device");
        unsigned long timeout = std::stoul(t[2]);
        unsigned long attempts = std::stoul(t[3]);
        if (timeout == 0 || timeout > 10000)
            throw std::invalid_argument("dns retry timeout must be 1..10000");
        if (attempts == 0 || attempts > 10)
            throw std::invalid_argument("dns retry attempts must be 1..10");
        e->SetDnsRetry(uint32_t(timeout), uint8_t(attempts));
    }
    else if (cmd == "nat")
    {
        if (t.size() != 3 && t.size() != 5)
            throw std::invalid_argument("nat <router> on <inside-dev:idx> <outside-dev:idx> | off");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");

        if (t[2] == "off")
        {
            if (t.size() != 3)
                throw std::invalid_argument("nat <router> off");
            r->SetNat(false, nullptr, nullptr);
            return;
        }
        if (t[2] != "on" || t.size() != 5)
            throw std::invalid_argument("nat <router> on <inside-dev:idx> <outside-dev:idx>");

        auto in = ParsePortRef(t[3]);
        auto out = ParsePortRef(t[4]);
        if (in.first != t[1] || out.first != t[1])
            throw std::invalid_argument("nat ports must belong to the router");
        if (in.second >= r->portList.size() || out.second >= r->portList.size())
            throw std::invalid_argument("nat port index out of range");

        Port *pi = r->portList[in.second];
        Port *po = r->portList[out.second];
        if (pi == po)
            throw std::invalid_argument("nat inside and outside ports must differ");
        if (!pi->hasIp || !po->hasIp)
            throw std::invalid_argument("nat ports need an IP address");

        r->SetNat(true, pi, po);
    }
    else if (cmd == "nat-port")
    {
        if (t.size() != 6)
            throw std::invalid_argument("nat-port <router> tcp|udp <public-port> <inside-ip> <inside-port>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");

        uint8_t proto = 0;
        if (t[2] == "tcp") proto = IpPacket::kTcp;
        else if (t[2] == "udp") proto = IpPacket::kUdp;
        else throw std::invalid_argument("nat-port protocol must be tcp or udp");

        unsigned publicPort = std::stoul(t[3]);
        if (publicPort == 0 || publicPort > 65535)
            throw std::invalid_argument("nat public port out of range");
        unsigned insidePort = std::stoul(t[5]);
        if (insidePort == 0 || insidePort > 65535)
            throw std::invalid_argument("nat inside port out of range");

        r->AddNatForward(proto, uint16_t(publicPort), Ipv4(t[4]), uint16_t(insidePort));
    }
    else if (cmd == "nat-table")
    {
        if (t.size() != 2)
            throw std::invalid_argument("nat-table <router>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");

        std::cout << "nat " << t[1] << ": "
                  << (r->natEnabled ? "on" : "off");
        if (r->natEnabled)
            std::cout << " inside=" << r->natInside->ip.ToString()
                      << " outside=" << r->natOutside->ip.ToString();
        std::cout << "\n";

        for (const auto &tr : r->natTable)
            std::cout << "  " << ProtoName(tr.proto) << " "
                      << tr.insideIp.ToString() << ":" << tr.insidePort
                      << " -> " << tr.outsideIp.ToString() << ":" << tr.outsidePort
                      << "\n";
        for (const auto &f : r->natForwards)
            std::cout << "  forward " << ProtoName(f.proto) << " "
                      << f.publicPort << " -> "
                      << f.insideIp.ToString() << ":" << f.insidePort << "\n";
    }
    else if (cmd == "rip")
    {
        if (t.size() != 3)
            throw std::invalid_argument("rip <router> on|off");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        if (t[2] != "on" && t[2] != "off")
            throw std::invalid_argument("rip <router> on|off");
        r->SetRip(t[2] == "on");
    }
    else if (cmd == "rip-status")
    {
        if (t.size() != 2)
            throw std::invalid_argument("rip-status <router>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");

        std::cout << "rip " << t[1] << ": "
                  << (r->ripEnabled ? "on" : "off") << "\n";
        for (const Route &rt : r->routeTable)
        {
            if (rt.direct)
                std::cout << "  connected " << rt.dst.ToString() << "\n";
            else if (rt.dynamic)
                std::cout << "  rip " << rt.dst.ToString() << " via "
                          << rt.nextHop.ToString() << " metric "
                          << rt.metric << "\n";
            else
                std::cout << "  static " << rt.dst.ToString() << " via "
                          << rt.nextHop.ToString() << "\n";
        }
    }
    else if (cmd == "ospf")
    {
        if (t.size() != 3)
            throw std::invalid_argument("ospf <router> on|off");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        if (t[2] != "on" && t[2] != "off")
            throw std::invalid_argument("ospf <router> on|off");
        r->SetOspf(t[2] == "on");
    }
    else if (cmd == "ospf-router-id")
    {
        if (t.size() != 3)
            throw std::invalid_argument("ospf-router-id <router> <id>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        Ipv4 id(t[2]);
        if (id.value == 0)
            throw std::invalid_argument("ospf router-id must be nonzero");
        r->ospfRouterIdCfg = id.value;
        if (r->ospfEnabled)
            r->SetOspf(true);
    }
    else if (cmd == "ospf-status")
    {
        if (t.size() != 2)
            throw std::invalid_argument("ospf-status <router>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");

        std::cout << "ospf " << t[1] << ": "
                  << (r->ospfEnabled ? "on" : "off");
        if (r->ospfEnabled)
        {
            std::map<uint32_t, bool> areas;
            std::size_t lsdb = 0;
            std::size_t neighbors = 0;
            std::size_t extRoutes = 0;
            for (const auto &ifc : r->ospfIfaces)
            {
                areas[ifc.area.value] = true;
                neighbors += ifc.neighbors.size();
            }
            for (const auto &kv : r->ospfLsdb)
            {
                areas[kv.first] = true;
                lsdb += kv.second.size();
            }
            for (const Route &rt : r->routeTable)
                if (rt.external)
                    ++extRoutes;
            std::cout << " id=" << Ipv4(r->ospfRouterId).ToString()
                      << " areas=" << areas.size()
                      << " neighbors=" << neighbors
                      << " lsdb=" << lsdb
                      << " external=" << r->ospfExternalLsdb.size()
                      << " extroutes=" << extRoutes;
        }
        std::cout << "\n";

        for (const auto &ifc : r->ospfIfaces)
        {
            std::cout << "  iface ";
            if (ifc.virtualLink)
                std::cout << "vlink:" << Ipv4(ifc.vlinkRouterId).ToString();
            else if (ifc.port)
                std::cout << ifc.port->ip.ToString();
            else
                std::cout << "-";
            std::cout << " area=" << ifc.area.ToString()
                      << " state=" << OspfIfName(ifc.state)
                      << " cost=" << ifc.cost
                      << " passive=" << (ifc.passive ? "on" : "off")
                      << " dr=" << ifc.dr.ToString()
                      << " bdr=" << ifc.bdr.ToString() << "\n";
            for (const auto &kv : ifc.neighbors)
                std::cout << "    neighbor " << Ipv4(kv.first).ToString()
                          << " state=" << OspfNbrName(kv.second.state)
                          << " pri=" << int(kv.second.priority) << "\n";
        }

        for (const Route &rt : r->routeTable)
            if (rt.ospf)
                std::cout << "  route " << rt.dst.ToString() << " via "
                          << rt.nextHop.ToString() << " metric "
                          << rt.metric << "\n";
    }
    else if (cmd == "ospf6")
    {
        if (t.size() != 3)
            throw std::invalid_argument("ospf6 <router> on|off");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        if (t[2] != "on" && t[2] != "off")
            throw std::invalid_argument("ospf6 <router> on|off");
        r->SetOspf6(t[2] == "on");
    }
    else if (cmd == "ospf6-router-id")
    {
        if (t.size() != 3)
            throw std::invalid_argument("ospf6-router-id <router> <id>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        Ipv4 id(t[2]);
        if (id.value == 0)
            throw std::invalid_argument("ospf6 router-id must be nonzero");
        r->ospf6RouterIdCfg = id.value;
        if (r->ospf6Enabled)
            r->SetOspf6(true);
    }
    else if (cmd == "ospf6-area")
    {
        if (t.size() != 4)
            throw std::invalid_argument("ospf6-area <router> <dev:idx> <area-id>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        auto ref = ParsePortRef(t[2]);
        if (ref.first != t[1] || ref.second >= r->portList.size())
            throw std::invalid_argument("ospf6-area port must belong to the router");
        Ipv4 area(t[3]);
        r->ospf6AreaCfg[r->portList[ref.second]] = area.value;
        if (r->ospf6Enabled)
            r->SetOspf6(true);
    }
    else if (cmd == "ospf6-area-type")
    {
        if (t.size() != 4)
            throw std::invalid_argument("ospf6-area-type <router> <area-id> stub|nssa|normal");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        if (t[3] != "stub" && t[3] != "nssa" && t[3] != "normal")
            throw std::invalid_argument("ospf6-area-type <router> <area-id> stub|nssa|normal");
        Ipv4 area(t[2]);
        if (t[3] == "normal")
        {
            r->ospf6StubAreas.erase(area.value);
            r->ospf6NssaAreas.erase(area.value);
        }
        else
        {
            r->ospf6StubAreas[area.value] = (t[3] == "stub");
            r->ospf6NssaAreas[area.value] = (t[3] == "nssa");
        }
        if (r->ospf6Enabled)
        {
            r->Ospf6Originate();
            r->Ospf6Converge();
        }
    }
    else if (cmd == "ospf6-virtual-link")
    {
        if (t.size() < 3 || t.size() > 5)
            throw std::invalid_argument("ospf6-virtual-link <router> <transit-area> <remote-router-id> <remote-ipv6> | clear");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        if (t[2] == "clear")
        {
            r->ospf6VirtualLinks.clear();
        }
        else
        {
            if (t.size() != 5)
                throw std::invalid_argument("ospf6-virtual-link <router> <transit-area> <remote-router-id> <remote-ipv6> | clear");
            Ipv4 area(t[2]);
            Ipv4 remoteId(t[3]);
            Ipv6 remoteIp;
            if (remoteId.value == 0)
                throw std::invalid_argument("ospf6 virtual-link remote router-id must be nonzero");
            if (!Ipv6::TryParse(t[4], remoteIp))
                throw std::invalid_argument("invalid OSPFv3 virtual-link remote IPv6 address");
            r->ospf6VirtualLinks[remoteId.value] = std::make_pair(area.value, remoteIp);
        }
        if (r->ospf6Enabled)
            r->SetOspf6(true);
    }
    else if (cmd == "ospf6-cost")
    {
        if (t.size() != 4)
            throw std::invalid_argument("ospf6-cost <router> <dev:idx> <cost>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        auto ref = ParsePortRef(t[2]);
        if (ref.first != t[1] || ref.second >= r->portList.size())
            throw std::invalid_argument("ospf6-cost port must belong to the router");
        int cost = std::stoi(t[3]);
        if (cost < 1 || cost > 65535)
            throw std::invalid_argument("ospf6 cost must be 1..65535");
        r->ospf6CostCfg[r->portList[ref.second]] = uint32_t(cost);
        if (r->ospf6Enabled)
            r->SetOspf6(true);
    }
    else if (cmd == "ospf6-passive")
    {
        if (t.size() != 4)
            throw std::invalid_argument("ospf6-passive <router> <dev:idx> on|off");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        auto ref = ParsePortRef(t[2]);
        if (ref.first != t[1] || ref.second >= r->portList.size())
            throw std::invalid_argument("ospf6-passive port must belong to the router");
        if (t[3] != "on" && t[3] != "off")
            throw std::invalid_argument("ospf6-passive <router> <dev:idx> on|off");
        r->ospf6PassiveCfg[r->portList[ref.second]] = (t[3] == "on");
        if (r->ospf6Enabled)
            r->SetOspf6(true);
    }
    else if (cmd == "ospf6-auth")
    {
        if (t.size() < 4)
            throw std::invalid_argument("ospf6-auth <router> <dev:idx> <none|md5|sha1|sha256> [password] [spi]");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        auto ref = ParsePortRef(t[2]);
        if (ref.first != t[1] || ref.second >= r->portList.size())
            throw std::invalid_argument("ospf6-auth port must belong to the router");
        Port *port = r->portList[ref.second];
        if (t[3] == "none")
        {
            if (t.size() != 4)
                throw std::invalid_argument("ospf6-auth <router> <dev:idx> none");
            r->ospf6AuthCfg.erase(port);
            r->ospf6AuthSeq.erase(port);
            r->ospf6AuthSeqIn.erase(port);
            return;
        }
        if (t[3] != "md5" && t[3] != "sha1" && t[3] != "sha256")
            throw std::invalid_argument("OSPFv3 auth must be none, md5, sha1, or sha256");
        if (t.size() != 5 && t.size() != 6)
            throw std::invalid_argument("ospf6-auth <router> <dev:idx> <md5|sha1|sha256> <password> [spi]");
        Router::Ospf6Auth cfg;
        cfg.alg = t[3];
        cfg.key = t[4];
        if (t.size() == 6)
        {
            unsigned long spi = std::stoul(t[5]);
            if (spi == 0)
                throw std::invalid_argument("OSPFv3 auth SPI must be 1..4294967295");
            cfg.spi = uint32_t(spi);
        }
        r->ospf6AuthCfg[port] = cfg;
        r->ospf6AuthSeq[port] = 1;
        r->ospf6AuthSeqIn[port] = 0;
    }
    else if (cmd == "ospf6-status")
    {
        if (t.size() != 2)
            throw std::invalid_argument("ospf6-status <router>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");

        std::cout << "ospf6 " << t[1] << ": "
                  << (r->ospf6Enabled ? "on" : "off");
        if (r->ospf6Enabled)
        {
            std::size_t lsdb = 0;
            std::size_t neighbors = 0;
            for (const auto &kv : r->ospf6Lsdb)
                lsdb += kv.second.size();
            for (const auto &ifc : r->ospf6Ifaces)
                neighbors += ifc.neighbors.size();
            std::cout << " id=" << Ipv4(r->ospf6RouterId).ToString()
                      << " neighbors=" << neighbors
                      << " lsdb=" << lsdb;
        }
        std::cout << "\n";

        for (const auto &ifc : r->ospf6Ifaces)
        {
            std::cout << "  iface ";
            if (ifc.port)
                std::cout << ifc.port->ip6.ToString();
            else
                std::cout << "-";
            std::cout << " area=" << Ipv4(ifc.area).ToString()
                      << " state=" << OspfIfName(ifc.state)
                      << " cost=" << ifc.cost
                      << " passive=" << (ifc.passive ? "on" : "off");
            auto ait = r->ospf6AuthCfg.find(ifc.port);
            if (ait != r->ospf6AuthCfg.end())
                std::cout << " auth=" << ait->second.alg
                          << " spi=" << ait->second.spi;
            std::cout << "\n";
            for (const auto &kv : ifc.neighbors)
                std::cout << "    neighbor " << kv.second.routerId.ToString()
                          << " " << kv.second.ip.ToString()
                          << " state=" << OspfNbrName(kv.second.state) << "\n";
        }

        for (const Ipv6Route &rt : r->route6)
            if (rt.ospf6)
                std::cout << "  route " << rt.dst.ToString() << " via "
                          << rt.nextHop.ToString() << "\n";
    }
    else if (cmd == "ospf6-external")
    {
        if (t.size() < 3 || t.size() > 5)
            throw std::invalid_argument("ospf6-external <router> <ipv6/prefix> [metric] [type1|type2] | clear");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        if (t[2] == "clear")
        {
            r->ospf6Externals.clear();
        }
        else
        {
            Ipv6Subnet dst;
            if (!Ipv6Subnet::TryParse(t[2], dst))
                throw std::invalid_argument("invalid IPv6 external prefix");
            Router::Ospf6External e;
            e.dst = dst;
            if (t.size() >= 4)
            {
                int metric = std::stoi(t[3]);
                if (metric < 0 || metric > 0xFFFFFF)
                    throw std::invalid_argument("ospf6 metric out of range");
                e.metric = uint32_t(metric);
            }
            if (t.size() >= 5)
            {
                if (t[4] != "type1" && t[4] != "type2")
                    throw std::invalid_argument("ospf6 external type must be type1 or type2");
                e.type2 = (t[4] == "type2");
            }
            r->ospf6Externals.push_back(e);
        }
        if (r->ospf6Enabled)
        {
            r->Ospf6Originate();
            r->Ospf6Converge();
        }
    }
    else if (cmd == "ospf6-default-originate")
    {
        if (t.size() < 3 || t.size() > 5)
            throw std::invalid_argument("ospf6-default-originate <router> on|off [metric] [type1|type2]");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        if (t[2] != "on" && t[2] != "off")
            throw std::invalid_argument("ospf6-default-originate <router> on|off [metric] [type1|type2]");
        r->ospf6DefaultOriginate = (t[2] == "on");
        if (t.size() >= 4)
        {
            int metric = std::stoi(t[3]);
            if (metric < 0 || metric > 0xFFFFFF)
                throw std::invalid_argument("ospf6 metric out of range");
            r->ospf6DefaultMetric = uint32_t(metric);
        }
        if (t.size() >= 5)
        {
            if (t[4] != "type1" && t[4] != "type2")
                throw std::invalid_argument("ospf6 default type must be type1 or type2");
            r->ospf6DefaultType2 = (t[4] == "type2");
        }
        if (r->ospf6Enabled)
        {
            r->Ospf6Originate();
            r->Ospf6Converge();
        }
    }
    else if (cmd == "ospf6-redistribute")
    {
        if (t.size() < 3 || t.size() > 5)
            throw std::invalid_argument("ospf6-redistribute <router> connected|static|off [metric] [type1|type2]");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        if (t[2] == "connected")
        {
            r->ospf6RedistConnected = true;
            r->ospf6RedistStatic = false;
        }
        else if (t[2] == "static")
        {
            r->ospf6RedistConnected = false;
            r->ospf6RedistStatic = true;
        }
        else if (t[2] == "off")
        {
            r->ospf6RedistConnected = false;
            r->ospf6RedistStatic = false;
        }
        else
        {
            throw std::invalid_argument("ospf6-redistribute <router> connected|static|off [metric] [type1|type2]");
        }
        if (t.size() >= 4)
        {
            int metric = std::stoi(t[3]);
            if (metric < 0 || metric > 0xFFFFFF)
                throw std::invalid_argument("ospf6 metric out of range");
            r->ospf6RedistMetric = uint32_t(metric);
        }
        if (t.size() >= 5)
        {
            if (t[4] != "type1" && t[4] != "type2")
                throw std::invalid_argument("ospf6 redistribute type must be type1 or type2");
            r->ospf6RedistType2 = (t[4] == "type2");
        }
        if (r->ospf6Enabled)
        {
            r->Ospf6Originate();
            r->Ospf6Converge();
        }
    }
    else if (cmd == "ospf-auth")
    {
        if (t.size() < 3 || t.size() > 5)
            throw std::invalid_argument("ospf-auth <router> none|simple <password>|md5|sha1|sha256 <key-id> <key>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        if (t[2] == "none")
        {
            r->ospfAuthType = OspfPacket::AuthNone;
            for (std::size_t i = 0; i < 8; ++i)
                r->ospfPassword[i] = 0;
            r->ospfKey.clear();
            r->ospfDigestAlg = 0;
            return;
        }
        if (t[2] == "md5" || t[2] == "sha1" || t[2] == "sha256")
        {
            if (t.size() != 5)
                throw std::invalid_argument("ospf-auth <router> md5|sha1|sha256 <key-id> <key>");
            unsigned id = std::stoul(t[3]);
            if (id == 0 || id > 255)
                throw std::invalid_argument("ospf crypto key id must be 1..255");
            uint8_t alg = 0;
            if (t[2] == "sha1") alg = 1;
            else if (t[2] == "sha256") alg = 2;
            if (alg == 0 && t[4].size() != 16)
                throw std::invalid_argument("ospf MD5 key must be exactly 16 bytes");
            if (alg != 0 && (t[4].empty() || t[4].size() > 64))
                throw std::invalid_argument("ospf SHA key must be 1..64 bytes");
            r->ospfAuthType = OspfPacket::AuthMd5;
            r->ospfDigestAlg = alg;
            r->ospfKeyId = uint8_t(id);
            r->ospfKey = t[4];
            r->ospfCryptoSeq = 0;
            return;
        }
        if (t[2] != "simple" || t.size() != 4)
            throw std::invalid_argument("ospf-auth <router> none|simple <password>|md5|sha1|sha256 <key-id> <key>");
        if (t[3].size() > 8)
            throw std::invalid_argument("ospf simple password must be at most 8 bytes");
        r->ospfAuthType = OspfPacket::AuthSimple;
        r->ospfDigestAlg = 0;
        for (std::size_t i = 0; i < 8; ++i)
            r->ospfPassword[i] = i < t[3].size() ? uint8_t(t[3][i]) : 0;
    }
    else if (cmd == "ospf-area")
    {
        if (t.size() != 4)
            throw std::invalid_argument("ospf-area <router> <dev:idx> <area-id>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        auto ref = ParsePortRef(t[2]);
        if (ref.first != t[1] || ref.second >= r->portList.size())
            throw std::invalid_argument("ospf-area port must belong to the router");
        Ipv4 area(t[3]);
        Port *p = r->portList[ref.second];
        r->ospfAreaCfg[p] = area;
        for (auto &ifc : r->ospfIfaces)
        {
            if (ifc.port != p)
                continue;
            ifc.area = area;
            ifc.neighbors.clear();
            ifc.state = Router::OspfIfWaiting;
            ifc.waitUntil = 0;
            ifc.dr = Ipv4::Any();
            ifc.bdr = Ipv4::Any();
            ifc.drIp = Ipv4::Any();
            ifc.bdrIp = Ipv4::Any();
        }
    }
    else if (cmd == "ospf-area-type")
    {
        if (t.size() != 4)
            throw std::invalid_argument("ospf-area-type <router> <area-id> stub|nssa|normal");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        Ipv4 area(t[2]);
        if (t[3] != "stub" && t[3] != "nssa" && t[3] != "normal")
            throw std::invalid_argument("ospf-area-type <router> <area-id> stub|nssa|normal");
        r->ospfStubAreas[area.value] = (t[3] == "stub");
        r->ospfNssaAreas[area.value] = (t[3] == "nssa");
    }
    else if (cmd == "ospf-virtual-link")
    {
        if (t.size() == 3 && t[2] == "clear")
        {
            Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
            if (!r)
                throw std::invalid_argument("'" + t[1] + "' is not a router");
            r->ospfVirtualLinks.clear();
            if (r->ospfEnabled)
                r->SetOspf(true);
            return;
        }
        if (t.size() != 4)
            throw std::invalid_argument("ospf-virtual-link <router> <transit-area> <remote-router-id> | clear");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        Ipv4 area(t[2]);
        Ipv4 remote(t[3]);
        if (remote.value == 0)
            throw std::invalid_argument("virtual-link remote router ID must be non-zero");
        r->ospfVirtualLinks[remote.value] = area.value;
        if (r->ospfEnabled)
            r->SetOspf(true);
    }
    else if (cmd == "ospf-summary")
    {
        if (t.size() != 4 && t.size() != 5)
            throw std::invalid_argument("ospf-summary <router> <area-id> <prefix> [not-advertise] | clear");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        Ipv4 area(t[2]);
        if (t[3] == "clear")
        {
            if (t.size() != 4)
                throw std::invalid_argument("ospf-summary <router> <area-id> clear");
            r->ClearOspfSummaries(area.value);
            return;
        }
        Ipv4Subnet dst(t[3]);
        bool notAdvertise = false;
        if (t.size() == 5)
        {
            if (t[4] != "not-advertise")
                throw std::invalid_argument("ospf-summary option must be not-advertise");
            notAdvertise = true;
        }
        r->AddOspfSummary(area.value, dst, notAdvertise);
    }
    else if (cmd == "ospf-external")
    {
        if (t.size() != 3 && t.size() != 4)
            throw std::invalid_argument("ospf-external <router> <ip/prefix> [metric]");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        if (t.size() == 3 && t[2] == "clear")
        {
            r->ospfExternals.clear();
            return;
        }
        Ipv4Subnet dst(t[2]);
        unsigned metric = 20;
        if (t.size() == 4)
            metric = std::stoul(t[3]);
        if (metric == 0 || metric > 0xFFFFFFu)
            throw std::invalid_argument("ospf external metric out of range");
        r->AddOspfExternal(dst, metric);
    }
    else if (cmd == "ospf-default-originate")
    {
        if (t.size() < 3 || t.size() > 5)
            throw std::invalid_argument("ospf-default-originate <router> on|off [metric] [type1|type2]");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        bool on;
        if (t[2] == "on") on = true;
        else if (t[2] == "off") on = false;
        else throw std::invalid_argument("ospf-default-originate state must be on or off");
        if (!on && t.size() != 3)
            throw std::invalid_argument("ospf-default-originate <router> off");
        unsigned metric = 20;
        bool type2 = true;
        if (t.size() >= 4)
        {
            metric = std::stoul(t[3]);
            if (metric == 0 || metric > 0xFFFFFFu)
                throw std::invalid_argument("ospf default metric out of range");
        }
        if (t.size() == 5)
        {
            if (t[4] == "type2") type2 = true;
            else if (t[4] == "type1") type2 = false;
            else throw std::invalid_argument("ospf default type must be type1 or type2");
        }
        r->SetOspfDefaultOriginate(on, metric, type2);
    }
    else if (cmd == "ospf-redistribute")
    {
        if (t.size() < 3 || t.size() > 5)
            throw std::invalid_argument("ospf-redistribute <router> connected|static|off [metric] [type1|type2]");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        bool connected = r->ospfRedistConnected;
        bool isStatic = r->ospfRedistStatic;
        if (t[2] == "connected") connected = true;
        else if (t[2] == "static") isStatic = true;
        else if (t[2] == "off") { connected = false; isStatic = false; }
        else throw std::invalid_argument("ospf-redistribute source must be connected, static or off");
        unsigned metric = 20;
        bool type2 = true;
        if (t.size() >= 4)
        {
            metric = std::stoul(t[3]);
            if (metric == 0 || metric > 0xFFFFFFu)
                throw std::invalid_argument("ospf redistribute metric out of range");
        }
        if (t.size() == 5)
        {
            if (t[4] == "type2") type2 = true;
            else if (t[4] == "type1") type2 = false;
            else throw std::invalid_argument("ospf redistribute type must be type1 or type2");
        }
        r->SetOspfRedistribute(connected, isStatic, metric, type2);
    }
    else if (cmd == "ospf-cost")
    {
        if (t.size() != 4)
            throw std::invalid_argument("ospf-cost <router> <dev:idx> <1-65535>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        auto ref = ParsePortRef(t[2]);
        if (ref.first != t[1] || ref.second >= r->portList.size())
            throw std::invalid_argument("ospf-cost port must belong to the router");
        unsigned cost = std::stoul(t[3]);
        if (cost == 0 || cost > 65535)
            throw std::invalid_argument("ospf cost must be 1..65535");
        Port *p = r->portList[ref.second];
        r->ospfCostCfg[p] = uint16_t(cost);
        for (auto &ifc : r->ospfIfaces)
            if (ifc.port == p)
                ifc.cost = uint16_t(cost);
    }
    else if (cmd == "ospf-passive")
    {
        if (t.size() != 4)
            throw std::invalid_argument("ospf-passive <router> <dev:idx> on|off");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        auto ref = ParsePortRef(t[2]);
        if (ref.first != t[1] || ref.second >= r->portList.size())
            throw std::invalid_argument("ospf-passive port must belong to the router");
        if (t[3] != "on" && t[3] != "off")
            throw std::invalid_argument("ospf-passive <router> <dev:idx> on|off");
        bool on = t[3] == "on";
        Port *p = r->portList[ref.second];
        r->ospfPassiveCfg[p] = on;
        for (auto &ifc : r->ospfIfaces)
        {
            if (ifc.port != p)
                continue;
            ifc.passive = on;
            if (on)
            {
                ifc.neighbors.clear();
                ifc.state = Router::OspfIfDrOther;
                ifc.dr = Ipv4::Any();
                ifc.bdr = Ipv4::Any();
                ifc.drIp = Ipv4::Any();
                ifc.bdrIp = Ipv4::Any();
            }
            else
            {
                ifc.state = Router::OspfIfWaiting;
                ifc.waitUntil = 0;
            }
        }
    }
    else if (cmd == "acl")
    {
        if (t.size() != 7)
            throw std::invalid_argument("acl <router> in|out allow|deny <src/p> <dst/p> <proto|any>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        bool inbound;
        if (t[2] == "in") inbound = true;
        else if (t[2] == "out") inbound = false;
        else throw std::invalid_argument("acl direction must be in or out");
        bool permit;
        if (t[3] == "allow") permit = true;
        else if (t[3] == "deny") permit = false;
        else throw std::invalid_argument("acl action must be allow or deny");

        Ipv4Subnet src(t[4]);
        Ipv4Subnet dst(t[5]);
        uint8_t proto = 0;
        if (t[6] == "any") proto = 0;
        else if (t[6] == "icmp") proto = IpPacket::kIcmp;
        else if (t[6] == "tcp") proto = IpPacket::kTcp;
        else if (t[6] == "udp") proto = IpPacket::kUdp;
        else throw std::invalid_argument("acl proto must be any, icmp, tcp, or udp");

        r->AddAcl(inbound, permit, src, dst, proto);
        std::cout << "acl added\n";
    }
    else if (cmd == "acl6")
    {
        if (t.size() != 7)
            throw std::invalid_argument("acl6 <router> in|out allow|deny <src6/p> <dst6/p> <proto|any>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        bool inbound;
        if (t[2] == "in") inbound = true;
        else if (t[2] == "out") inbound = false;
        else throw std::invalid_argument("acl6 direction must be in or out");
        bool permit;
        if (t[3] == "allow") permit = true;
        else if (t[3] == "deny") permit = false;
        else throw std::invalid_argument("acl6 action must be allow or deny");

        Ipv6Subnet src;
        Ipv6Subnet dst;
        if (!Ipv6Subnet::TryParse(t[4], src))
            throw std::invalid_argument("invalid IPv6 source prefix");
        if (!Ipv6Subnet::TryParse(t[5], dst))
            throw std::invalid_argument("invalid IPv6 destination prefix");
        uint8_t proto = 0;
        if (t[6] == "any") proto = 0;
        else if (t[6] == "icmp" || t[6] == "icmpv6")
            proto = Icmpv6Message::kNextHeader;
        else if (t[6] == "tcp") proto = 6;
        else if (t[6] == "udp") proto = 17;
        else throw std::invalid_argument("acl6 proto must be any, icmp/icmpv6, tcp, or udp");

        r->AddAcl6(inbound, permit, src, dst, proto);
        std::cout << "acl6 added\n";
    }
    else if (cmd == "bgp")
    {
        if (t.size() != 3)
            throw std::invalid_argument("bgp <router> on|off");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        if (t[2] != "on" && t[2] != "off")
            throw std::invalid_argument("bgp <router> on|off");
        r->bgpEnabled = t[2] == "on";
        if (r->bgpEnabled) r->BgpStart();
        else r->BgpStop();
    }
    else if (cmd == "bgp-as")
    {
        if (t.size() != 3)
            throw std::invalid_argument("bgp-as <router> <asn>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        unsigned asn = std::stoul(t[2]);
        if (asn == 0 || asn > 65535)
            throw std::invalid_argument("bgp ASN out of range");
        r->bgpLocalAs = uint16_t(asn);
        if (r->bgpEnabled) r->BgpStart();
    }
    else if (cmd == "bgp-router-id")
    {
        if (t.size() != 3)
            throw std::invalid_argument("bgp-router-id <router> <ip>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        r->bgpRouterId = Ipv4(t[2]);
        if (r->bgpEnabled) r->BgpStart();
    }
    else if (cmd == "bgp-neighbor")
    {
        if (t.size() != 4)
            throw std::invalid_argument("bgp-neighbor <router> <ip> <remote-as>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        unsigned asn = std::stoul(t[3]);
        if (asn == 0 || asn > 65535)
            throw std::invalid_argument("bgp remote ASN out of range");
        r->bgpNeighbors[Ipv4(t[2])] = uint16_t(asn);
        if (r->bgpEnabled) r->BgpStart();
    }
    else if (cmd == "bgp-network")
    {
        if (t.size() != 3)
            throw std::invalid_argument("bgp-network <router> <prefix>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        r->bgpNetworks.push_back(Ipv4Subnet(t[2]));
    }
    else if (cmd == "bgp-network6")
    {
        if (t.size() != 3)
            throw std::invalid_argument("bgp-network6 <router> <ipv6/prefix>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        Ipv6Subnet dst;
        if (!Ipv6Subnet::TryParse(t[2], dst))
            throw std::invalid_argument("invalid IPv6 prefix");
        r->bgp6Networks.push_back(dst);
    }
    else if (cmd == "bgp-aggregate")
    {
        if (t.size() == 3 && t[2] == "clear")
        {
            Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
            if (!r)
                throw std::invalid_argument("'" + t[1] + "' is not a router");
            r->bgpAggregates.clear();
            r->BgpRefreshAdvertisements();
            return;
        }
        if (t.size() != 3 && t.size() != 4)
            throw std::invalid_argument("bgp-aggregate <router> <prefix> [summary-only] | clear");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        BgpAggregate agg;
        agg.prefix = Ipv4Subnet(t[2]);
        if (t.size() == 4)
        {
            if (t[3] != "summary-only")
                throw std::invalid_argument("bgp-aggregate option must be summary-only");
            agg.summaryOnly = true;
        }
        r->bgpAggregates.push_back(agg);
        r->BgpRefreshAdvertisements();
    }
    else if (cmd == "bgp-local-pref")
    {
        if (t.size() != 4)
            throw std::invalid_argument("bgp-local-pref <router> <neighbor> <value>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        unsigned long long value = std::stoull(t[3]);
        if (value > 0xFFFFFFFFull)
            throw std::invalid_argument("bgp local-pref out of range");
        r->bgpLocalPrefIn[Ipv4(t[2])] = uint32_t(value);
        r->BgpReapplyPolicy();
    }
    else if (cmd == "bgp-med")
    {
        if (t.size() != 4)
            throw std::invalid_argument("bgp-med <router> <prefix> <value>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        unsigned long long value = std::stoull(t[3]);
        if (value > 0xFFFFFFFFull)
            throw std::invalid_argument("bgp MED out of range");
        r->bgpMedOut[Ipv4Subnet(t[2])] = uint32_t(value);
    }
    else if (cmd == "bgp-prepend")
    {
        if (t.size() != 4)
            throw std::invalid_argument("bgp-prepend <router> <prefix> <count>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        unsigned count = std::stoul(t[3]);
        if (count > 10)
            throw std::invalid_argument("bgp prepend count must be 0..10");
        Ipv4Subnet prefix(t[2]);
        if (count == 0)
            r->bgpPrependOut.erase(prefix);
        else
            r->bgpPrependOut[prefix] = uint8_t(count);
    }
    else if (cmd == "bgp-filter")
    {
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        if (t.size() == 3 && t[2] == "clear")
        {
            r->bgpInFilters.clear();
            r->bgpOutFilters.clear();
            r->BgpReapplyPolicy();
            return;
        }
        if (t.size() != 6)
            throw std::invalid_argument("bgp-filter <router> <neighbor> in|out allow|deny <prefix>");
        bool inbound;
        if (t[3] == "in") inbound = true;
        else if (t[3] == "out") inbound = false;
        else throw std::invalid_argument("bgp-filter direction must be in or out");
        bool permit;
        if (t[4] == "allow") permit = true;
        else if (t[4] == "deny") permit = false;
        else throw std::invalid_argument("bgp-filter action must be allow or deny");
        BgpFilter f;
        f.prefix = Ipv4Subnet(t[5]);
        f.permit = permit;
        (inbound ? r->bgpInFilters : r->bgpOutFilters)[Ipv4(t[2])].push_back(f);
        if (inbound)
            r->BgpReapplyPolicy();
    }
    else if (cmd == "bgp-as-filter")
    {
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        if (t.size() == 3 && t[2] == "clear")
        {
            r->bgpInAsFilters.clear();
            r->BgpReapplyPolicy();
            return;
        }
        if (t.size() != 5)
            throw std::invalid_argument("bgp-as-filter <router> <neighbor> allow|deny <asn>");
        bool permit;
        if (t[3] == "allow") permit = true;
        else if (t[3] == "deny") permit = false;
        else throw std::invalid_argument("bgp-as-filter action must be allow or deny");
        unsigned asn = std::stoul(t[4]);
        if (asn == 0 || asn > 65535)
            throw std::invalid_argument("bgp AS-filter ASN out of range");
        BgpAsFilter f;
        f.asn = uint16_t(asn);
        f.permit = permit;
        r->bgpInAsFilters[Ipv4(t[2])].push_back(f);
        r->BgpReapplyPolicy();
    }
    else if (cmd == "bgp-community")
    {
        if (t.size() != 4)
            throw std::invalid_argument("bgp-community <router> <prefix> <ASN:VALUE|clear>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        Ipv4Subnet prefix(t[2]);
        if (t[3] == "clear")
        {
            r->bgpCommunitiesOut.erase(prefix);
            r->BgpRefreshAdvertisements();
            return;
        }
        uint32_t community = ParseBgpCommunity(t[3]);
        r->bgpCommunitiesOut[prefix].push_back(community);
        r->BgpRefreshAdvertisements();
    }
    else if (cmd == "bgp-community-filter")
    {
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        if (t.size() == 3 && t[2] == "clear")
        {
            r->bgpCommunityFilters.clear();
            r->BgpReapplyPolicy();
            return;
        }
        if (t.size() != 5)
            throw std::invalid_argument("bgp-community-filter <router> <neighbor> allow|deny <ASN:VALUE>");
        bool permit;
        if (t[3] == "allow") permit = true;
        else if (t[3] == "deny") permit = false;
        else throw std::invalid_argument("bgp-community-filter action must be allow or deny");
        BgpCommunityFilter f;
        f.community = ParseBgpCommunity(t[4]);
        f.permit = permit;
        r->bgpCommunityFilters[Ipv4(t[2])].push_back(f);
        r->BgpReapplyPolicy();
    }
    else if (cmd == "bgp-route-target")
    {
        if (t.size() != 4)
            throw std::invalid_argument("bgp-route-target <router> <prefix> <ASN:VALUE|clear>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        Ipv4Subnet prefix(t[2]);
        if (t[3] == "clear")
        {
            r->bgpExtCommunitiesOut.erase(prefix);
            r->BgpRefreshAdvertisements();
            return;
        }
        r->bgpExtCommunitiesOut[prefix].push_back(ParseBgpRouteTarget(t[3]));
        r->BgpRefreshAdvertisements();
    }
    else if (cmd == "bgp-route-target-filter")
    {
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        if (t.size() == 3 && t[2] == "clear")
        {
            r->bgpExtFilters.clear();
            r->BgpReapplyPolicy();
            return;
        }
        if (t.size() != 5)
            throw std::invalid_argument("bgp-route-target-filter <router> <neighbor> allow|deny <ASN:VALUE>");
        bool permit;
        if (t[3] == "allow") permit = true;
        else if (t[3] == "deny") permit = false;
        else throw std::invalid_argument("bgp-route-target-filter action must be allow or deny");
        BgpExtFilter f;
        f.value = ParseBgpRouteTarget(t[4]);
        f.permit = permit;
        r->bgpExtFilters[Ipv4(t[2])].push_back(f);
        r->BgpReapplyPolicy();
    }
    else if (cmd == "bgp-max-prefix")
    {
        if (t.size() != 4)
            throw std::invalid_argument("bgp-max-prefix <router> <neighbor> <max>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        unsigned long long value = std::stoull(t[3]);
        if (value > 0xFFFFFFFFull)
            throw std::invalid_argument("bgp max-prefix out of range");
        Ipv4 peer(t[2]);
        if (value == 0)
            r->bgpMaxPrefix.erase(peer);
        else
            r->bgpMaxPrefix[peer] = uint32_t(value);
    }
    else if (cmd == "bgp-shutdown")
    {
        if (t.size() != 4)
            throw std::invalid_argument("bgp-shutdown <router> <neighbor> on|off");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        if (t[3] != "on" && t[3] != "off")
            throw std::invalid_argument("bgp-shutdown state must be on or off");
        Ipv4 peer(t[2]);
        if (t[3] == "off")
            r->bgpShutdown.erase(peer);
        else
        {
            r->bgpShutdown[peer] = true;
            r->BgpWithdrawPeer(peer);
        }
        if (r->bgpEnabled)
            r->BgpStart();
    }
    else if (cmd == "bgp-reflector")
    {
        if (t.size() != 3 || (t[2] != "on" && t[2] != "off"))
            throw std::invalid_argument("bgp-reflector <router> on|off");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        r->bgpReflector = t[2] == "on";
        if (r->bgpEnabled)
            r->BgpRefreshAdvertisements();
    }
    else if (cmd == "bgp-rr-client")
    {
        if (t.size() != 4 || (t[3] != "on" && t[3] != "off"))
            throw std::invalid_argument("bgp-rr-client <router> <neighbor> on|off");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        Ipv4 peer(t[2]);
        if (t[3] == "on")
            r->bgpRrClients[peer] = true;
        else
            r->bgpRrClients.erase(peer);
        if (r->bgpEnabled)
            r->BgpRefreshAdvertisements();
    }
    else if (cmd == "bgp-path")
    {
        if (t.size() < 6)
            throw std::invalid_argument("bgp-path <router> <peer> <prefix> <next-hop> <asn...>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        BgpPath p;
        p.peer = Ipv4(t[2]);
        p.prefix = Ipv4Subnet(t[3]);
        p.nextHop = Ipv4(t[4]);
        p.routerId = p.peer;
        for (std::size_t i = 5; i < t.size(); ++i)
        {
            unsigned asn = std::stoul(t[i]);
            if (asn == 0 || asn > 65535)
                throw std::invalid_argument("bgp AS path value out of range");
            p.asPath.push_back(uint16_t(asn));
        }
        p.ebgp = p.asPath.empty() || p.asPath.front() != r->bgpLocalAs;
        r->BgpAddPath(p);
    }
    else if (cmd == "bgp-status")
    {
        if (t.size() != 2)
            throw std::invalid_argument("bgp-status <router>");
        Router *r = dynamic_cast<Router *>(topo.FindDevice(t[1]));
        if (!r)
            throw std::invalid_argument("'" + t[1] + "' is not a router");
        std::cout << "bgp " << t[1] << ": "
                  << (r->bgpEnabled ? "on" : "off")
                  << " as=" << r->bgpLocalAs
                  << " id=" << r->bgpRouterId.ToString()
                  << " neighbors=" << r->bgpNeighbors.size()
                  << " networks=" << r->bgpNetworks.size()
                  << " paths=" << r->bgpPaths.size()
                  << " rib=" << r->bgpRib.size()
                  << " networks6=" << r->bgp6Networks.size()
                  << " rib6=" << r->bgp6Rib.size() << "\n";
        for (const auto &kv : r->bgpNeighbors)
            std::cout << "  neighbor " << kv.first.ToString()
                      << " as=" << kv.second << "\n";
        auto stateName = [](uint8_t state) {
            switch(state)
            {
                case 1: return "OpenSent";
                case 2: return "OpenConfirm";
                case 3: return "Established";
                default: return "Idle";
            }
        };
        for (const auto &s : r->bgpSessions)
        {
            if (s.state == 0)
                continue;
            std::cout << "  session " << s.peerIp.ToString()
                      << " state=" << stateName(s.state) << "\n";
        }
        for (const BgpSelected &s : r->bgpRib)
        {
            std::cout << "  rib " << s.prefix.ToString() << " via "
                      << s.peer.ToString() << " aspath=";
            for (std::size_t i = 0; i < s.asPath.size(); ++i)
            {
                if (i) std::cout << " ";
                std::cout << s.asPath[i];
            }
            std::cout << "\n";
        }
        for (const Bgp6Selected &s : r->bgp6Rib)
        {
            std::cout << "  rib6 " << s.prefix.ToString() << " via "
                      << s.peer.ToString() << " aspath=";
            for (std::size_t i = 0; i < s.asPath.size(); ++i)
            {
                if (i) std::cout << " ";
                std::cout << s.asPath[i];
            }
            std::cout << "\n";
        }
    }
    else
    {
        throw std::invalid_argument("unknown command '" + cmd + "'");
    }
}
