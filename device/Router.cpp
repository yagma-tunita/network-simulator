#include "Router.hpp"
#include "Port.hpp"
#include "../link/Link.hpp"
#include "../core/IcmpMessage.hpp"
#include "../core/ARP.hpp"
#include "../core/UdpDatagram.hpp"
#include "../core/TcpSegment.hpp"
#include "../core/RipMessage.hpp"
#include "../core/IpsecAh.hpp"
#include "../engine/Clock.hpp"
#include "../engine/Scheduler.hpp"
#include "../engine/Event.hpp"
#include <memory>
#include <algorithm>
#include <cstddef>
#include <vector>
#include <set>
#include <tuple>

namespace
{
    struct RipEvent : Event
    {
        Router *router;
        uint64_t gen;

        RipEvent(Router *r, uint64_t g) : router(r), gen(g) {}

        void Execute(Engine &) override { router->RipTick(gen); }
        const char *Name() const override { return "rip-tick"; }
    };

    struct RipTriggerEvent : Event
    {
        Router *router;
        uint64_t gen;

        RipTriggerEvent(Router *r, uint64_t g) : router(r), gen(g) {}

        void Execute(Engine &) override { router->RipTriggerTick(gen); }
        const char *Name() const override { return "rip-trigger"; }
    };

    Mac Ipv4MulticastMac(const Ipv4 &ip)
    {
        return Mac(0x01, 0x00, 0x5e,
                   uint8_t((ip.value >> 16) & 0x7F),
                   uint8_t((ip.value >> 8) & 0xFF),
                   uint8_t(ip.value & 0xFF));
    }

    Mac Ipv6MulticastMac(const Ipv6 &ip)
    {
        return Mac(0x33, 0x33, ip.bytes[12], ip.bytes[13],
                   ip.bytes[14], ip.bytes[15]);
    }



    uint8_t PrefixFromMask(const Ipv4 &mask)
    {
        uint32_t v = mask.value;
        uint8_t n = 0;
        while(n < 32 && (v & 0x80000000u))
        {
            ++n;
            v <<= 1;
        }
        return n;
    }
}

Route::Route(const Ipv4Subnet &dst, const Ipv4 &nextHop, bool direct)
    : dst(dst), nextHop(nextHop), direct(direct)
{}

void Router::AddPort(Port *p)
{
    if(!p) return;

    Device::AddPort(p);
    if(p->hasIp)
        AddRoute(p->subnet, Ipv4::Any(), true);
    if(p->hasIp6)
        AddRoute6(Ipv6Subnet(p->ip6, p->prefix6), Ipv6(), true, p);
    RebuildVrfTables();
}

void Router::RebuildVrfTables()
{
    vrfTables.clear();
    std::set<std::string> names;
    for(const auto &kv : vrfStatic)
        names.insert(kv.first);
    for(const auto &kv : portVrf)
        if(!kv.second.empty())
            names.insert(kv.second);

    for(const std::string &name : names)
    {
        std::vector<Route> &table = vrfTables[name];
        auto sit = vrfStatic.find(name);
        if(sit != vrfStatic.end())
            table.insert(table.end(), sit->second.begin(), sit->second.end());
        for(Port *p : portList)
        {
            auto vit = portVrf.find(p);
            if(vit == portVrf.end() || vit->second != name || !p->hasIp)
                continue;
            table.push_back(Route(p->subnet, Ipv4::Any(), true));
        }
    }
}

void Router::RebuildConnected()
{
    routeTable.erase(std::remove_if(routeTable.begin(), routeTable.end(),
                     [](const Route &r) {
                         return r.direct || (r.dynamic && !r.bgp);
                     }),
                     routeTable.end());
    MarkRoutesDirty();
    for(Port *p : portList)
        if(p->hasIp) AddRoute(p->subnet, Ipv4::Any(), true);
    RebuildConnected6();
    BgpSelect();
    RebuildVrfTables();
}

void Router::RebuildConnected6()
{
    route6.erase(std::remove_if(route6.begin(), route6.end(),
                 [](const Ipv6Route &r) { return r.direct; }),
                 route6.end());
    for(Port *p : portList)
        if(p->hasIp6)
            route6.push_back(Ipv6Route(
                Ipv6Subnet(p->ip6, p->prefix6), Ipv6(), true, p));
}

void Router::SetClock(Clock *c)
{
    Device::SetClock(c);
    arp.SetClock(c);
}

bool Router::IsMyIp(Ipv4 ip) const
{
    for (const Port *p : portList)
    {
        if (p->hasIp && p->ip == ip)
            return true;
    }
    return false;
}

bool Router::IsMyIp6(const Ipv6 &ip) const
{
    for(const Port *p : portList)
        if(p->hasIp6 && p->ip6 == ip)
            return true;
    return false;
}

void Router::AddRoute6(const Ipv6Subnet &dst, const Ipv6 &nextHop, bool direct,
                       Port *p)
{
    route6.push_back(Ipv6Route(dst, nextHop, direct, p));
    if(ospf6Enabled)
        Ospf6Originate();
}

const Ipv6Route* Router::FindRoute6(const Ipv6 &dstip) const
{
    const Ipv6Route *best = nullptr;
    for(const Ipv6Route &r : route6)
        if(r.dst.Contains(dstip) && (!best || r.dst.prefix > best->dst.prefix))
            best = &r;
    return best;
}

Port* Router::PortForIpv6NextHop(const Ipv6 &ip) const
{
    for(Port *p : portList)
        if(p->hasIp6 && Ipv6Subnet(p->ip6, p->prefix6).Contains(ip))
            return p;
    return nullptr;
}

namespace
{
    bool BgpBetter(const BgpPath &a, const BgpPath &b)
    {
        if(a.localPref != b.localPref)
            return a.localPref > b.localPref;
        if(a.asPath.size() != b.asPath.size())
            return a.asPath.size() < b.asPath.size();
        if(a.origin != b.origin)
            return a.origin < b.origin;
        if(a.med != b.med)
            return a.med < b.med;
        if(a.ebgp != b.ebgp)
            return a.ebgp;
        if(!(a.routerId == b.routerId))
            return a.routerId.value < b.routerId.value;
        return a.peer.value < b.peer.value;
    }
}

void Router::BgpAddPath(const BgpPath &path)
{
    bgpPaths.erase(std::remove_if(bgpPaths.begin(), bgpPaths.end(),
                   [&](const BgpPath &p) {
                       return p.prefix == path.prefix && p.peer == path.peer;
                   }), bgpPaths.end());
    bgpPaths.push_back(path);
    BgpSelect();
}

void Router::BgpWithdraw(const Ipv4 &peer, const Ipv4Subnet &prefix)
{
    bgpPaths.erase(std::remove_if(bgpPaths.begin(), bgpPaths.end(),
                   [&](const BgpPath &p) {
                       return p.peer == peer && p.prefix == prefix;
                   }), bgpPaths.end());
    BgpSelect();
}

void Router::BgpWithdrawPeer(const Ipv4 &peer)
{
    bgpPaths.erase(std::remove_if(bgpPaths.begin(), bgpPaths.end(),
                   [&](const BgpPath &p) { return p.peer == peer; }),
                   bgpPaths.end());
    BgpWithdrawPeer6(peer);
    BgpSelect();
}

void Router::BgpReapplyPolicy()
{
    for(auto it = bgpPaths.begin(); it != bgpPaths.end();)
    {
        auto fit = bgpInFilters.find(it->peer);
        if(fit != bgpInFilters.end() &&
           !BgpFilterAllows(fit->second, it->prefix))
        {
            it = bgpPaths.erase(it);
            continue;
        }
        auto ait = bgpInAsFilters.find(it->peer);
        if(ait != bgpInAsFilters.end() &&
           !BgpAsFilterAllows(ait->second, it->asPath))
        {
            it = bgpPaths.erase(it);
            continue;
        }
        auto cit = bgpCommunityFilters.find(it->peer);
        if(cit != bgpCommunityFilters.end() &&
           !BgpCommunityFilterAllows(cit->second, it->communities))
        {
            it = bgpPaths.erase(it);
            continue;
        }
        auto eit = bgpExtFilters.find(it->peer);
        if(eit != bgpExtFilters.end() &&
           !BgpExtFilterAllows(eit->second, it->extCommunities))
        {
            it = bgpPaths.erase(it);
            continue;
        }
        auto pit = bgpLocalPrefIn.find(it->peer);
        it->localPref = pit != bgpLocalPrefIn.end()
            ? pit->second : it->receivedLocalPref;
        ++it;
    }
    BgpSelect();
}

bool Router::BgpFilterAllows(const std::vector<BgpFilter> &filters,
                             const Ipv4Subnet &prefix) const
{
    for(const BgpFilter &f : filters)
        if(f.prefix == prefix)
            return f.permit;
    return true;
}

bool Router::BgpAsFilterAllows(const std::vector<BgpAsFilter> &filters,
                               const std::vector<uint16_t> &asPath) const
{
    for(const BgpAsFilter &f : filters)
        for(uint16_t asn : asPath)
            if(asn == f.asn)
                return f.permit;
    return true;
}

bool Router::BgpCommunityFilterAllows(
    const std::vector<BgpCommunityFilter> &filters,
    const std::vector<uint32_t> &communities) const
{
    for(const BgpCommunityFilter &f : filters)
        for(uint32_t community : communities)
            if(community == f.community)
                return f.permit;
    return true;
}

bool Router::BgpExtFilterAllows(
    const std::vector<BgpExtFilter> &filters,
    const std::vector<uint64_t> &communities) const
{
    for(const BgpExtFilter &f : filters)
        for(uint64_t community : communities)
            if(community == f.value)
                return f.permit;
    return true;
}

void Router::BgpSelect()
{
    bgpRib.clear();
    routeTable.erase(std::remove_if(routeTable.begin(), routeTable.end(),
                     [](const Route &r) { return r.bgp; }),
                     routeTable.end());
    MarkRoutesDirty();

    std::map<Ipv4Subnet, const BgpPath *> best;
    for(const BgpPath &p : bgpPaths)
    {
        auto it = best.find(p.prefix);
        if(it == best.end() || BgpBetter(p, *it->second))
            best[p.prefix] = &p;
    }
    for(const auto &kv : best)
    {
        const BgpPath &p = *kv.second;
        bgpRib.push_back(BgpSelected{ p.prefix, p.nextHop, p.peer,
                                       p.asPath, p.ebgp,
                                       p.hasOriginator, p.originatorId,
                                       p.clusterList, p.communities,
                                       p.extCommunities });
        if(!bgpEnabled)
            continue;
        Port *egress = PortForNextHop(p.nextHop);
        if(!egress)
            continue;
        Route r(p.prefix, p.nextHop, false);
        r.dynamic = true;
        r.bgp = true;
        r.learnedFromPort = egress;
        routeTable.push_back(r);
        MarkRoutesDirty();
    }
    BgpSelect6();
    BgpRefreshAdvertisements();
}

void Router::AddRoute(const Ipv4Subnet &dst, const Ipv4 &nextHop, bool direct)
{
    routeTable.push_back(Route(dst, nextHop, direct));
    MarkRoutesDirty();
    if(ripEnabled)
        ScheduleRipTrigger();
    if(ospfEnabled && (ospfRedistConnected || ospfRedistStatic))
        OspfOriginateExternals();
}

void Router::AddRoute(const Route &r)
{
    routeTable.push_back(r);
    MarkRoutesDirty();
    if(ripEnabled)
        ScheduleRipTrigger();
    if(ospfEnabled && (ospfRedistConnected || ospfRedistStatic))
        OspfOriginateExternals();
}

void Router::RebuildRouteTrie() const
{
    routeTrie.clear();
    routeTrie.push_back(RouteTrieNode{});
    for(std::size_t i = 0; i < routeTable.size(); ++i)
    {
        const Route &r = routeTable[i];
        int node = 0;
        uint32_t net = r.dst.network.value;
        for(int bit = 31; bit >= 32 - int(r.dst.prefix); --bit)
        {
            int b = int((net >> bit) & 1u);
            int next = routeTrie[node].child[b];
            if(next < 0)
            {
                next = int(routeTrie.size());
                routeTrie[node].child[b] = next;
                routeTrie.push_back(RouteTrieNode{});
            }
            node = next;
        }
        int &slot = routeTrie[node].route;
        if(slot < 0 || r.metric < routeTable[slot].metric)
            slot = int(i);
    }
    routeTrieDirty = false;
}

const Route *Router::FindRoute(const Ipv4 &dstip) const
{
    if(routeTrieDirty)
        RebuildRouteTrie();

    int node = 0;
    int best = routeTrie[0].route;
    uint32_t v = dstip.value;
    for(int bit = 31; bit >= 0; --bit)
    {
        int b = int((v >> bit) & 1u);
        node = routeTrie[node].child[b];
        if(node < 0)
            break;
        if(routeTrie[node].route >= 0)
            best = routeTrie[node].route;
    }
    if(best < 0 || std::size_t(best) >= routeTable.size())
        return nullptr;
    return &routeTable[std::size_t(best)];
}

const Route *Router::FindRouteIn(const std::string &vrf,
                                 const Ipv4 &dstip) const
{
    if(vrf.empty())
        return FindRoute(dstip);
    auto it = vrfTables.find(vrf);
    if(it == vrfTables.end())
        return nullptr;
    const Route *best = nullptr;
    for(const Route &r : it->second)
        if(r.dst.Contains(dstip))
            if(!best || r.dst.prefix > best->dst.prefix ||
               (r.dst.prefix == best->dst.prefix && r.metric < best->metric))
                best = &r;
    return best;
}

Port *Router::PortForNextHop(const Ipv4 &ip)
{
    for (Port *p : portList)
    {
        if (p->hasIp && p->subnet.Contains(ip))
            return p;
    }
    return nullptr;
}

Port *Router::PortForNextHopIn(const std::string &vrf, const Ipv4 &ip)
{
    if(vrf.empty())
        return PortForNextHop(ip);
    for(Port *p : portList)
    {
        auto it = portVrf.find(p);
        if(it == portVrf.end() || it->second != vrf || !p->hasIp)
            continue;
        if(p->subnet.Contains(ip))
            return p;
    }
    return nullptr;
}

void Router::AddAcl(bool inbound, bool permit, const Ipv4Subnet &src,
                    const Ipv4Subnet &dst, uint8_t proto)
{
    AclRule r;
    r.permit = permit;
    r.src = src;
    r.dst = dst;
    r.proto = proto;
    (inbound ? aclIn : aclOut).push_back(r);
}

bool Router::AclAllows(const std::vector<AclRule> &rules, const IpPacket &pkt) const
{
    for(const AclRule &r : rules)
    {
        if(r.src.Contains(pkt.srcIp) && r.dst.Contains(pkt.dstIp) &&
           (r.proto == 0 || r.proto == pkt.protocol))
            return r.permit;
    }
    return true;
}

void Router::AddAcl6(bool inbound, bool permit, const Ipv6Subnet &src,
                     const Ipv6Subnet &dst, uint8_t proto)
{
    Acl6Rule r;
    r.permit = permit;
    r.src = src;
    r.dst = dst;
    r.proto = proto;
    (inbound ? acl6In : acl6Out).push_back(r);
}

bool Router::Acl6Allows(const std::vector<Acl6Rule> &rules,
                        const Ipv6Packet &pkt) const
{
    for(const Acl6Rule &r : rules)
    {
        if(r.src.Contains(pkt.srcIp) && r.dst.Contains(pkt.dstIp) &&
           (r.proto == 0 || r.proto == pkt.nextHeader))
            return r.permit;
    }
    return true;
}

void Router::SetNat(bool on, Port *inside, Port *outside)
{
    natInside = inside;
    natOutside = outside;
    natEnabled = on && inside && outside && inside != outside;
    natTable.clear();
}

void Router::AddNatForward(uint8_t proto, uint16_t publicPort,
                           const Ipv4 &insideIp, uint16_t insidePort)
{
    for(NatForward &f : natForwards)
    {
        if(f.proto == proto && f.publicPort == publicPort)
        {
            f.insideIp = insideIp;
            f.insidePort = insidePort;
            return;
        }
    }
    if(natForwards.size() < kMaxNat)
        natForwards.push_back(NatForward{ proto, publicPort, insideIp, insidePort });
}

uint16_t Router::AllocNatPort(uint8_t proto, const Ipv4 &outsideIp)
{
    for(std::size_t i = 0; i < 65536; ++i)
    {
        uint16_t p = nextNatPort++;
        if(p == 0)
            continue;
        bool used = false;
        for(const NatTranslation &t : natTable)
            if(t.proto == proto && t.outsideIp == outsideIp && t.outsidePort == p)
            {
                used = true;
                break;
            }
        for(const NatForward &f : natForwards)
            if(f.proto == proto && f.publicPort == p)
            {
                used = true;
                break;
            }
        if(!used)
            return p;
    }
    return nextNatPort++;
}

bool Router::ApplyNatIngress(Port *ingress, IpPacket &pkt)
{
    if(!natEnabled || !natOutside || ingress != natOutside)
        return false;

    uint8_t proto = pkt.protocol;
    uint16_t dport = 0;
    bool hasPort = false;

    UdpDatagram udp;
    TcpSegment tcp;
    IcmpMessage icmp;
    bool haveUdp = false;
    bool haveTcp = false;
    bool haveIcmp = false;

    if(proto == IpPacket::kUdp && UdpDatagram::TryFromBytes(pkt.payload, udp))
    {
        dport = udp.dstPort;
        hasPort = true;
        haveUdp = true;
    }
    else if(proto == IpPacket::kTcp && TcpSegment::TryFromBytes(pkt.payload, tcp))
    {
        dport = tcp.dstPort;
        hasPort = true;
        haveTcp = true;
    }
    else if(proto == IpPacket::kIcmp && IcmpMessage::TryFromBytes(pkt.payload, icmp))
    {
        if(icmp.type == IcmpMessage::kEchoReply)
        {
            dport = icmp.id;
            hasPort = true;
            haveIcmp = true;
        }
    }

    if(!hasPort)
        return false;

    const NatTranslation *tr = nullptr;
    for(const NatTranslation &t : natTable)
    {
        if(t.proto == proto && t.outsideIp == pkt.dstIp && t.outsidePort == dport)
        {
            tr = &t;
            break;
        }
    }

    if(!tr)
    {
        if(!(haveUdp || haveTcp) || !(pkt.dstIp == ingress->ip))
            return false;

        for(const NatForward &f : natForwards)
        {
            if(f.proto != proto || f.publicPort != dport)
                continue;

            for(const NatTranslation &t : natTable)
                if(t.proto == proto && t.insideIp == f.insideIp &&
                   t.insidePort == f.insidePort)
                {
                    tr = &t;
                    break;
                }

            if(!tr)
            {
                if(natTable.size() >= kMaxNat)
                    natTable.erase(natTable.begin());
                natTable.push_back(NatTranslation{
                    proto, f.insideIp, f.insidePort, ingress->ip, f.publicPort });
                tr = &natTable.back();
            }
            break;
        }
    }

    if(!tr)
        return false;

    Ipv4 newDst = tr->insideIp;
    uint16_t newPort = tr->insidePort;

    if(haveUdp)
    {
        udp.dstPort = newPort;
        pkt.payload = udp.ToBytes();
    }
    else if(haveTcp)
    {
        tcp.dstPort = newPort;
        pkt.payload = tcp.ToBytes(pkt.srcIp, newDst);
    }
    else if(haveIcmp)
    {
        icmp.id = newPort;
        pkt.payload = icmp.ToBytes();
    }

    pkt.dstIp = newDst;
    return true;
}

void Router::ApplyNatEgress(Port *ingress, Port *egress, IpPacket &pkt)
{
    if(!natEnabled || !natInside || !natOutside)
        return;
    if(ingress != natInside || egress != natOutside)
        return;

    uint8_t proto = pkt.protocol;
    uint16_t sport = 0;
    bool hasPort = false;

    UdpDatagram udp;
    TcpSegment tcp;
    IcmpMessage icmp;
    bool haveUdp = false;
    bool haveTcp = false;
    bool haveIcmp = false;

    if(proto == IpPacket::kUdp && UdpDatagram::TryFromBytes(pkt.payload, udp))
    {
        sport = udp.srcPort;
        hasPort = true;
        haveUdp = true;
    }
    else if(proto == IpPacket::kTcp && TcpSegment::TryFromBytes(pkt.payload, tcp))
    {
        sport = tcp.srcPort;
        hasPort = true;
        haveTcp = true;
    }
    else if(proto == IpPacket::kIcmp && IcmpMessage::TryFromBytes(pkt.payload, icmp))
    {
        if(icmp.type == IcmpMessage::kEchoRequest)
        {
            sport = icmp.id;
            hasPort = true;
            haveIcmp = true;
        }
    }

    if(!hasPort)
        return;

    Ipv4 outsideIp = egress->ip;
    uint16_t outsidePort = 0;
    bool found = false;

    for(const NatTranslation &t : natTable)
    {
        if(t.proto == proto && t.insideIp == pkt.srcIp &&
           t.insidePort == sport && t.outsideIp == outsideIp)
        {
            outsidePort = t.outsidePort;
            found = true;
            break;
        }
    }

    if(!found)
    {
        outsidePort = AllocNatPort(proto, outsideIp);
        if(natTable.size() >= kMaxNat)
            natTable.erase(natTable.begin());
        natTable.push_back(NatTranslation{
            proto, pkt.srcIp, sport, outsideIp, outsidePort });
    }

    if(haveUdp)
    {
        udp.srcPort = outsidePort;
        pkt.payload = udp.ToBytes();
    }
    else if(haveTcp)
    {
        tcp.srcPort = outsidePort;
        pkt.payload = tcp.ToBytes(outsideIp, pkt.dstIp);
    }
    else if(haveIcmp)
    {
        icmp.id = outsidePort;
        pkt.payload = icmp.ToBytes();
    }

    pkt.srcIp = outsideIp;
}

void Router::SetRip(bool on)
{
    ++ripGen;
    ripEnabled = on;

    if(!on)
    {
        routeTable.erase(std::remove_if(routeTable.begin(), routeTable.end(),
                         [](const Route &r) {
                             return r.dynamic && !r.ospf && !r.bgp;
                         }),
                         routeTable.end());
        MarkRoutesDirty();
        return;
    }

    uint64_t now = clock ? clock->Now() : 0;
    ripNextUpdate = now + kRipInterval;
    if(scheduler)
        scheduler->ScheduleAfter(kRipInterval,
            std::make_unique<RipEvent>(this, ripGen));
    SendRipUpdates();
}

void Router::RipTick(uint64_t gen)
{
    if(!ripEnabled || gen != ripGen)
        return;

    uint64_t now = clock ? clock->Now() : 0;

    size_t before = routeTable.size();
    routeTable.erase(std::remove_if(routeTable.begin(), routeTable.end(),
                     [now](const Route &r) {
                         return r.dynamic && !r.ospf && !r.bgp && now >= r.expiresAt;
                     }),
                     routeTable.end());
    bool changed = routeTable.size() != before;
    MarkRoutesDirty();

    SendRipUpdates();
    if(changed)
        ScheduleRipTrigger();

    ripNextUpdate = now + kRipInterval;
    if(scheduler)
        scheduler->ScheduleAfter(kRipInterval,
            std::make_unique<RipEvent>(this, ripGen));
}

void Router::ScheduleRipTrigger()
{
    if(!ripEnabled || !scheduler || ripTriggerPending)
        return;
    ++ripTriggerGen;
    ripTriggerPending = true;
    scheduler->ScheduleAfter(Seconds(1),
        std::make_unique<RipTriggerEvent>(this, ripTriggerGen));
}

void Router::RipTriggerTick(uint64_t gen)
{
    if(!ripEnabled || gen != ripTriggerGen)
        return;
    ripTriggerPending = false;
    SendRipUpdates();
}

void Router::SendRipUpdates()
{
    for(Port *p : portList)
        if(p->hasIp)
            SendRipOnPort(p);
}

void Router::SendRipOnPort(Port *p)
{
    if(!p || !p->hasIp)
        return;

    RipMessage m;
    m.command = RipMessage::kResponse;

    for(const Route &r : routeTable)
    {
        if(r.dst.prefix == 0)
            continue;
        if(r.ospf)
            continue;

        uint16_t metric = 1;
        if(r.dynamic)
            metric = r.metric;
        else if(!r.direct)
            metric = 1;

        if(r.dynamic && r.learnedFromPort == p)
            metric = kRipInfinity;
        if(metric > kRipInfinity)
            metric = kRipInfinity;

        RipEntry entry{ r.dst.network, r.dst.Mask(), metric, 0, Ipv4::Any() };
        m.entries.push_back(entry);
    }

    UdpDatagram d;
    d.srcPort = 520;
    d.dstPort = 520;
    d.payload = m.ToBytes();

    IpPacket pkt(p->ip, Ipv4(224, 0, 0, 9), IpPacket::kUdp, d.ToBytes());
    pkt.ttl = 1;

    p->Send(std::make_shared<const EthernetFrame>(
        Mac(0x01, 0x00, 0x5e, 0x00, 0x00, 0x09), p->mac,
        EthernetFrame::kIPv4, pkt.ToBytes()));
}

void Router::HandleRip(Port *ingress, const IpPacket &pkt, const UdpDatagram &dgram)
{
    if(!ingress)
        return;

    RipMessage m;
    if(!RipMessage::TryFromBytes(dgram.payload, m))
        return;

    if(m.command == RipMessage::kRequest)
    {
        SendRipOnPort(ingress);
        return;
    }
    if(m.command != RipMessage::kResponse)
        return;

    uint64_t now = clock ? clock->Now() : 0;
    bool changed = false;

    for(const RipEntry &e : m.entries)
    {
        Ipv4Subnet dst(e.dst & e.mask, PrefixFromMask(e.mask));
        if(dst.prefix == 0)
            continue;

        uint32_t metric = uint32_t(e.metric) + 1;
        Ipv4 nextHop = e.nextHop.value ? e.nextHop : pkt.srcIp;

        Route *dyn = nullptr;
        bool blocked = false;

        for(Route &r : routeTable)
        {
            if(!(r.dst == dst))
                continue;
            if(r.direct || r.ospf || !r.dynamic)
            {
                blocked = true;
                break;
            }
            dyn = &r;
        }

        if(blocked)
            continue;

        if(metric >= kRipInfinity)
        {
            if(dyn)
            {
                routeTable.erase(std::remove_if(routeTable.begin(), routeTable.end(),
                                 [&dst](const Route &r) {
                                     return r.dynamic && !r.ospf && !r.bgp && r.dst == dst;
                                 }),
                                 routeTable.end());
                changed = true;
            }
            continue;
        }

        if(dyn)
        {
            if(dyn->learnedFromPort == ingress || metric < dyn->metric)
            {
                if(dyn->metric != metric)
                    changed = true;
                dyn->metric = uint16_t(metric);
                dyn->nextHop = nextHop;
                dyn->learnedFromPort = ingress;
                dyn->expiresAt = now + kRipTimeout;
            }
        }
        else
        {
            routeTable.push_back(Route(dst, nextHop, false));
            Route &nr = routeTable.back();
            nr.metric = uint16_t(metric);
            nr.dynamic = true;
            nr.learnedFromPort = ingress;
            nr.expiresAt = now + kRipTimeout;
            changed = true;
        }
    }
    MarkRoutesDirty();
    if(changed)
        ScheduleRipTrigger();
}

void Router::OnFrame(Port *port, const FramePtr &frame)
{
    if(!port) return;

    if(frame->type == EthernetFrame::kLLDP)
    {
        HandleLldp(port, frame);
        return;
    }

    if(HandleSnmp(port, frame))
        return;

    if((port->mac != frame->dst) && !frame->IsBroadcast() && !frame->dst.IsGroup())
    {
        bool vrrpMac = false;
        for(const VrrpGroup &g : vrrpGroups)
            if(g.port == port && g.state == VrrpGroup::Master &&
               frame->dst == VrrpVirtualMac(g.vrid))
            {
                vrrpMac = true;
                break;
            }
        if(!vrrpMac)
            return;
    }

    if(frame->type == EthernetFrame::kARP)
    {
        ARP msg;
        if(ARP::TryFromBytes(frame->payload, msg) && msg.IsRequest())
            for(const VrrpGroup &g : vrrpGroups)
                if(g.port == port && g.state == VrrpGroup::Master &&
                   msg.targetIp == g.vip)
                {
                    ARP reply = ARP::MakeReply(g.vip, VrrpVirtualMac(g.vrid),
                                               msg.senderIp, msg.senderMac);
                    port->Send(std::make_shared<const EthernetFrame>(
                        msg.senderMac, VrrpVirtualMac(g.vrid),
                        EthernetFrame::kARP, reply.ToBytes()));
                    return;
                }
        arp.HandleArp(port, *frame);
        FlushPending();
        return;
    }

    if(frame->type == EthernetFrame::kIPv6)
    {
        HandleIpv6(port, frame);
        return;
    }

    if(frame->type != EthernetFrame::kIPv4) return;

    IpPacket pkt;
    if(!IpPacket::TryFromBytes(frame->payload, pkt)) return;

    if(pkt.protocol == IpPacket::kVrrp)
    {
        HandleVrrp(port, pkt, frame->src);
        return;
    }

    if(pkt.protocol == IpPacket::kTcp && IsMyIp(pkt.dstIp) &&
       pkt.payload.size() >= 4 &&
       ((uint16_t(pkt.payload[2]) << 8) | pkt.payload[3]) == 179)
    {
        HandleBgpTcp(port, pkt, frame->src);
        return;
    }

    if(pkt.protocol == IpPacket::kUdp)
    {
        UdpDatagram d;
        if(UdpDatagram::TryFromBytes(pkt.payload, d))
        {
            if(d.dstPort == 520)
            {
                if(ripEnabled)
                    HandleRip(port, pkt, d);
                return;
            }
            if(d.dstPort == 67 || d.dstPort == 68)
            {
                HandleDhcpRelay(port, pkt, d);
                return;
            }
        }
    }

    if(pkt.protocol == IpPacket::kOspf)
    {
        bool allSpf = pkt.dstIp.value == 0xE0000005u ||
                      pkt.dstIp.value == 0xE0000006u;
        if(ospfEnabled &&
           (allSpf || IsMyIp(pkt.dstIp) ||
            (ospfRouterId != 0 && pkt.dstIp.value == ospfRouterId)))
        {
            HandleOspf(port, pkt, frame->src);
            return;
        }
        if(allSpf)
            return;
    }

    if(pimEnabled && pkt.protocol == IpPacket::kPim)
    {
        HandlePim(port, pkt, frame->src);
        return;
    }
    if(pimEnabled && pkt.protocol == IpPacket::kIgmp)
    {
        HandlePimIgmp(port, pkt);
        return;
    }

    if(!AclAllows(aclIn, pkt))
    {
        port->CountDrop(DropReason::Acl);
        return;
    }

    ApplyNatIngress(port, pkt);

    if((pkt.dstIp.value & 0xF0000000u) == 0xE0000000u)
    {
        bool pimForwarded = false;
        if(pimEnabled)
        {
            auto ait = pimAssertLoser.find({ pkt.dstIp, port });
            if(ait != pimAssertLoser.end() && ait->second)
                return;
            std::set<Port *> *outs = nullptr;
            auto sit = pimSgOutPorts.find(pkt.dstIp);
            if(sit != pimSgOutPorts.end() && !sit->second.empty())
            {
                outs = &sit->second;
                const Route *rpf = FindRoute(pkt.srcIp);
                Port *rpfPort = nullptr;
                if(rpf)
                {
                    Ipv4 next = rpf->direct ? pkt.srcIp : rpf->nextHop;
                    rpfPort = PortForNextHop(next);
                }
                if(rpfPort != port)
                {
                    port->CountDrop(DropReason::NoRoute);
                    return;
                }
            }
            else
            {
                auto pit = pimOutPorts.find(pkt.dstIp);
                if(pit != pimOutPorts.end() && !pit->second.empty())
                    outs = &pit->second;
            }
            if(outs && outs->count(port))
                SendPimAssert(port, pkt.dstIp, pkt.srcIp);
            if(outs)
            {
                if(pkt.ttl <= 1)
                {
                    port->CountDrop(DropReason::Ttl);
                    return;
                }
                pkt.DecTtl();
                Mac mac = Ipv4MulticastMac(pkt.dstIp);
                for(Port *out : *outs)
                    if(out && out != port)
                        out->Send(std::make_shared<const EthernetFrame>(
                            mac, out->mac, EthernetFrame::kIPv4,
                            pkt.ToBytes()));
                pimForwarded = true;
            }

            const Route *sr = FindRoute(pkt.srcIp);
            bool localSource = sr && sr->direct &&
                               PortForNextHop(pkt.srcIp) == port;
            if(localSource)
            {
                auto dit = pimDr.find(port);
                bool isDr = dit == pimDr.end() || dit->second == port->ip;
                if(!PimIsRpForGroup(pkt.dstIp) && isDr)
                {
                    SendPimRegister(pkt);
                    if(!pimForwarded)
                        return;
                }
            }
            else if(!PimIsRpForGroup(pkt.dstIp) && pimSpt.insert(pkt.dstIp).second)
            {
                SendPimSourceJoin(pkt.dstIp, pkt.srcIp);
                SendPimPruneUpstream(pkt.dstIp);
                ++pimSptJoins;
            }
        }
        if(pimForwarded)
            return;

        auto mit = mroutes.find(pkt.dstIp);
        if(mit == mroutes.end() || mit->second.in != port)
        {
            port->CountDrop(DropReason::NoRoute);
            return;
        }
        if(pkt.ttl <= 1)
        {
            port->CountDrop(DropReason::Ttl);
            return;
        }
        pkt.DecTtl();
        Mac mac = Ipv4MulticastMac(pkt.dstIp);
        for(Port *out : mit->second.out)
            if(out && out != port)
                out->Send(std::make_shared<const EthernetFrame>(
                    mac, out->mac, EthernetFrame::kIPv4, pkt.ToBytes()));
        return;
    }

    VrrpGroup *vipGroup = nullptr;
    if(!IsMyIp(pkt.dstIp) && pkt.protocol == IpPacket::kIcmp)
        vipGroup = VrrpMasterOnPort(port, pkt.dstIp);

    if(IsMyIp(pkt.dstIp) || vipGroup)
    {
        Port *me = nullptr;
        for(Port *p : portList)
            if(p->hasIp && p->ip == pkt.dstIp) { me = p; break; }
        if(!me && vipGroup)
            me = port;

        if(me && pkt.protocol == IpPacket::kIcmp)
        {
            IcmpMessage req;
            if(IcmpMessage::TryFromBytes(pkt.payload, req) &&
               req.type == IcmpMessage::kEchoRequest)
            {
                IcmpMessage rep = req;
                rep.type = IcmpMessage::kEchoReply;
                Ipv4 src = vipGroup ? pkt.dstIp : me->ip;
                IpPacket out(src, pkt.srcIp, IpPacket::kIcmp, rep.ToBytes());
                port->Send(std::make_shared<const EthernetFrame>(
                    frame->src, port->mac, EthernetFrame::kIPv4, out.ToBytes()));
            }
        }
        return;
    }

    if(pkt.ttl <= 1)
    {
        port->CountDrop(DropReason::Ttl);
        SendIcmpError(port, *frame, pkt, IcmpMessage::kTimeExceeded);
        return;
    }
    pkt.DecTtl();

    std::string vrf;
    auto vit = portVrf.find(port);
    if(vit != portVrf.end())
        vrf = vit->second;

    const PbrRule *pbr = nullptr;
    for(const PbrRule &rule : pbrRules)
        if(rule.src.Contains(pkt.srcIp) && rule.dst.Contains(pkt.dstIp) &&
           (rule.proto == 0 || rule.proto == pkt.protocol))
        {
            pbr = &rule;
            break;
        }

    Ipv4 nextIp;
    if(pbr)
    {
        const Route *nr = FindRouteIn(vrf, pbr->nextHop);
        if(!nr)
        {
            port->CountDrop(DropReason::NoRoute);
            SendIcmpError(port, *frame, pkt, IcmpMessage::kDestUnreachable);
            return;
        }
        nextIp = nr->direct ? pbr->nextHop : nr->nextHop;
    }
    else
    {
        const Route* r = FindRouteIn(vrf, pkt.dstIp);
        if(!r)
        {
            port->CountDrop(DropReason::NoRoute);
            SendIcmpError(port, *frame, pkt, IcmpMessage::kDestUnreachable);
            return;
        }
        nextIp = r->direct ? pkt.dstIp : r->nextHop;
    }

    Port* egress = PortForNextHopIn(vrf, nextIp);
    if(!egress)
    {
        port->CountDrop(DropReason::NoEgress);
        SendIcmpError(port, *frame, pkt, IcmpMessage::kDestUnreachable);
        return;
    }

    if(!AclAllows(aclOut, pkt))
    {
        port->CountDrop(DropReason::Acl);
        return;
    }

    ApplyNatEgress(port, egress, pkt);

    if(egress->qos.markSet)
        pkt.dscp = egress->qos.mark;
    if(!egress->qos.remark.empty())
    {
        auto rit = egress->qos.remark.find(pkt.dscp);
        if(rit != egress->qos.remark.end())
            pkt.dscp = rit->second;
    }

    if(egress->qos.pps > 0)
    {
        uint64_t now = clock ? clock->Now() : 0;
        if(now > egress->qos.last)
        {
            egress->qos.tokens += double(now - egress->qos.last) * double(egress->qos.pps) /
                                 double(kSecond);
            egress->qos.last = now;
            if(egress->qos.tokens > double(egress->qos.pps))
                egress->qos.tokens = double(egress->qos.pps);
        }
        if(egress->qos.tokens >= 1.0)
            egress->qos.tokens -= 1.0;
        else
        {
            ++egress->qos.drops;
            egress->CountDrop(DropReason::Qos);
            return;
        }
    }

    auto eit = ecnMark.find(egress);
    if(eit != ecnMark.end() && eit->second && pkt.ecn == 2)
        pkt.ecn = 3;

    if(pkt.dontFragment && egress->link &&
       pkt.payload.size() + IpPacket::kHeaderSize > egress->link->mtu)
    {
        port->CountDrop(DropReason::Mtu);
        SendIcmpError(port, *frame, pkt, IcmpMessage::kDestUnreachable,
                      IcmpMessage::kFragNeeded, egress->link->mtu,
                      egress->ip);
        return;
    }

    Mac nextMac;
    if(!arp.Lookup(nextIp, nextMac))
    {
        uint64_t now = clock ? clock->Now() : 0;
        std::vector<Pending> &q = pending[nextIp];
        if(q.size() >= kMaxPendingPerDest)
        {
            ++droppedPending;
            port->CountDrop(DropReason::ArpPending);
            return;
        }
        q.push_back(Pending{egress, pkt, now});
        arp.SendArpRequest(nextIp, egress);
        return;
    }

    SendEgress(egress, std::make_shared<const EthernetFrame>(
        nextMac, egress->mac, EthernetFrame::kIPv4, pkt.ToBytes()), pkt.dscp);
}

void Router::SendIcmp6(Port *egress, const Ipv6 &src, const Ipv6 &dst,
                       const Mac &dstMac, const Icmpv6Message &msg)
{
    if(!egress)
        return;
    Ipv6Packet pkt(src, dst, Icmpv6Message::kNextHeader,
                   msg.ToBytes(src, dst));
    if(msg.type == Icmpv6Message::kNeighborSolicit ||
       msg.type == Icmpv6Message::kNeighborAdvert ||
       msg.type == Icmpv6Message::kRouterSolicit ||
       msg.type == Icmpv6Message::kRouterAdvert)
        pkt.hopLimit = 255;
    egress->Send(std::make_shared<const EthernetFrame>(
        dstMac, egress->mac, EthernetFrame::kIPv6, pkt.ToBytes()));
}

void Router::SendNs6(Port *egress, const Ipv6 &target)
{
    if(!egress || !egress->hasIp6)
        return;
    Icmpv6Message ns;
    ns.type = Icmpv6Message::kNeighborSolicit;
    ns.target = target;
    ns.options = NdpLinkLayerOption(1, egress->mac);
    SendIcmp6(egress, egress->ip6, NdpSolicitedNode(target),
              NdpSolicitedMac(target), ns);
}

void Router::SendIcmp6Error(Port *ingress, const EthernetFrame &origin,
                            const Ipv6Packet &pkt, uint8_t type, uint8_t code,
                            uint32_t mtu)
{
    if(!ingress || !ingress->hasIp6)
        return;
    Icmpv6Message err;
    err.type = type;
    err.code = code;
    err.mtu = mtu;
    std::vector<uint8_t> quoted = pkt.ToBytes();
    if(quoted.size() > 1280)
        quoted.resize(1280);
    err.payload = quoted;
    SendIcmp6(ingress, ingress->ip6, pkt.srcIp, origin.src, err);
}

void Router::FlushPending6(const Ipv6 &neighbor, const Mac &mac)
{
    auto it = pending6.find(neighbor);
    if(it == pending6.end())
        return;
    uint64_t now = clock ? clock->Now() : 0;
    for(const Pending6 &p : it->second)
    {
        if(now - p.enqueuedAt > kPendingTimeout)
        {
            ++droppedPending6;
            continue;
        }
        SendEgress(p.egress, std::make_shared<const EthernetFrame>(
            mac, p.egress->mac, EthernetFrame::kIPv6, p.pkt.ToBytes()));
    }
    pending6.erase(it);
}

void Router::AgePending6(uint64_t now)
{
    if(now >= lastPending6Sweep && now - lastPending6Sweep < kPendingSweep)
        return;
    lastPending6Sweep = now;

    for(auto it = pending6.begin(); it != pending6.end();)
    {
        std::vector<Pending6> &q = it->second;
        std::size_t before = q.size();
        q.erase(std::remove_if(q.begin(), q.end(),
                [now](const Pending6 &p) {
                    return now - p.enqueuedAt > kPendingTimeout;
                }), q.end());
        droppedPending6 += (before - q.size());
        if(q.empty()) it = pending6.erase(it);
        else ++it;
    }
}

void Router::HandleIpv6(Port *port, const FramePtr &frame)
{
    if(!port)
        return;
    AgePending6(clock ? clock->Now() : 0);

    Ipv6Packet pkt;
    if(!Ipv6Packet::TryFromBytes(frame->payload, pkt))
    {
        port->CountDrop(DropReason::Parse);
        return;
    }
    if(pkt.nextHeader == IpPacket::kUdp)
    {
        UdpDatagram udp;
        if(UdpDatagram::TryFromBytes(pkt.payload, udp) &&
           udp.dstPort == 547)
        {
            HandleDhcp6Relay(port, pkt, udp, frame->src);
            return;
        }
    }
    if(pim6Enabled && pkt.nextHeader == IpPacket::kPim)
    {
        HandlePim6(port, pkt, frame->src);
        return;
    }
    if(pim6Enabled && pkt.nextHeader == Icmpv6Message::kNextHeader)
    {
        Icmpv6Message m;
        if(Icmpv6Message::TryFromBytes(pkt.payload, pkt.srcIp, pkt.dstIp, m) &&
           (m.type == 131 || m.type == 132 || m.type == 143))
        {
            HandlePim6Mld(port, pkt, m);
            return;
        }
    }
    if(!Acl6Allows(acl6In, pkt))
    {
        port->CountDrop(DropReason::Acl);
        return;
    }

    bool linkLocal6 = pkt.dstIp.bytes[0] == 0xFF &&
                      pkt.dstIp.bytes[1] == 0x02;
    if(pkt.dstIp.bytes[0] == 0xFF && !linkLocal6)
    {
        bool pim6Forwarded = false;
        if(pim6Enabled)
        {
            auto ait = pim6AssertLoser.find({ pkt.dstIp, port });
            if(ait != pim6AssertLoser.end() && ait->second)
                return;
            std::set<Port *> *outs = nullptr;
            auto sit = pim6SgOutPorts.find(pkt.dstIp);
            if(sit != pim6SgOutPorts.end() && !sit->second.empty())
            {
                outs = &sit->second;
                const Ipv6Route *rpf = FindRoute6(pkt.srcIp);
                Port *rpfPort = nullptr;
                if(rpf)
                {
                    Ipv6 next = rpf->direct ? pkt.srcIp : rpf->nextHop;
                    rpfPort = rpf->port ? rpf->port
                                        : PortForIpv6NextHop(next);
                }
                if(rpfPort != port)
                {
                    port->CountDrop(DropReason::NoRoute);
                    return;
                }
            }
            else
            {
                auto pit = pim6OutPorts.find(pkt.dstIp);
                if(pit != pim6OutPorts.end() && !pit->second.empty())
                    outs = &pit->second;
            }
            if(outs && outs->count(port))
                SendPim6Assert(port, pkt.dstIp, pkt.srcIp);
            if(outs)
            {
                if(pkt.hopLimit <= 1)
                {
                    port->CountDrop(DropReason::Ttl);
                    return;
                }
                --pkt.hopLimit;
                Mac mac = Ipv6MulticastMac(pkt.dstIp);
                for(Port *out : *outs)
                    if(out && out != port)
                        out->Send(std::make_shared<const EthernetFrame>(
                            mac, out->mac, EthernetFrame::kIPv6,
                            pkt.ToBytes()));
                pim6Forwarded = true;
            }

            const Ipv6Route *sr = FindRoute6(pkt.srcIp);
            bool localSource = sr && sr->direct && sr->port == port;
            if(localSource)
            {
                auto dit = pim6Dr.find(port);
                bool isDr = dit == pim6Dr.end() || dit->second == port->ip6;
                if(!Pim6IsRpForGroup(pkt.dstIp) && isDr)
                {
                    SendPim6Register(pkt);
                    if(!pim6Forwarded)
                        return;
                }
            }
            else if(!Pim6IsRpForGroup(pkt.dstIp) &&
                    pim6Spt.insert(pkt.dstIp).second)
            {
                SendPim6SourceJoin(pkt.dstIp, pkt.srcIp);
                SendPim6PruneUpstream(pkt.dstIp);
                ++pim6SptJoins;
            }
        }
        if(pim6Forwarded)
            return;

        auto mit = mroutes6.find(pkt.dstIp);
        if(mit != mroutes6.end())
        {
            if(mit->second.in != port)
            {
                port->CountDrop(DropReason::NoRoute);
                return;
            }
            if(pkt.hopLimit <= 1)
            {
                port->CountDrop(DropReason::Ttl);
                return;
            }
            --pkt.hopLimit;
            Mac mac = Ipv6MulticastMac(pkt.dstIp);
            for(Port *out : mit->second.out)
                if(out && out != port)
                    out->Send(std::make_shared<const EthernetFrame>(
                        mac, out->mac, EthernetFrame::kIPv6, pkt.ToBytes()));
            return;
        }
    }

    if(pkt.nextHeader == IpsecAh::kNextHeader)
    {
        auto ait = ospf6AuthCfg.find(port);
        if(ait == ospf6AuthCfg.end() || ait->second.alg.empty() ||
           ait->second.alg == "none")
            return;
        IpsecAh ah;
        if(!IpsecAh::TryFromBytes(pkt.payload, pkt.srcIp, pkt.dstIp,
                                  ait->second.alg, ait->second.key, ah))
        {
            port->CountDrop(DropReason::Acl);
            return;
        }
        if(ah.nextHeader == 89)
        {
            uint32_t &lastSeq = ospf6AuthSeqIn[port];
            if(ah.seq != 0 && ah.seq <= lastSeq)
            {
                port->CountDrop(DropReason::Acl);
                return;
            }
            lastSeq = ah.seq;
            Ipv6Packet inner = pkt;
            inner.nextHeader = 89;
            inner.payload = ah.payload;
            HandleOspf6(port, inner, frame->src);
        }
        return;
    }

    if(pkt.nextHeader == 89)
    {
        HandleOspf6(port, pkt, frame->src);
        return;
    }
    if(pim6Enabled && pkt.nextHeader == IpPacket::kPim)
    {
        HandlePim6(port, pkt, frame->src);
        return;
    }
    if(pkt.nextHeader == 112)
    {
        HandleVrrp6(port, pkt, frame->src);
        return;
    }

    if(pkt.nextHeader != Icmpv6Message::kNextHeader)
    {
        if(pkt.dstIp.bytes[0] == 0xFF || IsMyIp6(pkt.dstIp))
            return;
        ForwardIpv6(port, frame, pkt);
        return;
    }

    Icmpv6Message msg;
    if(!Icmpv6Message::TryFromBytes(pkt.payload, pkt.srcIp, pkt.dstIp, msg))
        return;

    if(pim6Enabled && (msg.type == 131 || msg.type == 132 || msg.type == 143))
    {
        HandlePim6Mld(port, pkt, msg);
        return;
    }

    bool multicast = pkt.dstIp.bytes[0] == 0xFF;
    if(multicast || IsMyIp6(pkt.dstIp))
    {
        if(msg.type == Icmpv6Message::kRouterSolicit)
        {
            auto it = raEnabled.find(port);
            if(it != raEnabled.end() && it->second)
                SendRa(port);
            return;
        }
        if(msg.type == Icmpv6Message::kNeighborSolicit)
        {
            Port *targetPort = nullptr;
            for(Port *p : portList)
                if(p->hasIp6 && p->ip6 == msg.target)
                {
                    targetPort = p;
                    break;
                }
            if(!targetPort)
            {
                Vrrp6Group *g = Vrrp6MasterOnPort(port, msg.target);
                if(!g)
                    return;
                Icmpv6Message gna;
                gna.type = Icmpv6Message::kNeighborAdvert;
                gna.ndFlags = 0x60000000u;
                gna.target = msg.target;
                gna.options = NdpLinkLayerOption(2, Vrrp6VirtualMac(g->vrid));
                SendIcmp6(port, msg.target, pkt.srcIp, frame->src, gna);
                return;
            }
            Icmpv6Message na;
            na.type = Icmpv6Message::kNeighborAdvert;
            na.ndFlags = 0x60000000u;
            na.target = msg.target;
            na.options = NdpLinkLayerOption(2, targetPort->mac);
            SendIcmp6(targetPort, msg.target, pkt.srcIp, frame->src, na);
            return;
        }
        if(msg.type == Icmpv6Message::kNeighborAdvert)
        {
            nd6Cache[msg.target] = frame->src;
            FlushPending6(msg.target, frame->src);
            return;
        }
        if(msg.type == Icmpv6Message::kEchoRequest)
        {
            Port *targetPort = nullptr;
            for(Port *p : portList)
                if(p->hasIp6 && p->ip6 == pkt.dstIp)
                {
                    targetPort = p;
                    break;
                }
            if(!targetPort)
                return;
            Icmpv6Message rep = msg;
            rep.type = Icmpv6Message::kEchoReply;
            SendIcmp6(targetPort, pkt.dstIp, pkt.srcIp, frame->src, rep);
        }
        return;
    }

    if(msg.type == Icmpv6Message::kEchoRequest &&
       Vrrp6MasterOnPort(port, pkt.dstIp))
    {
        Icmpv6Message rep = msg;
        rep.type = Icmpv6Message::kEchoReply;
        SendIcmp6(port, pkt.dstIp, pkt.srcIp, frame->src, rep);
        return;
    }

    ForwardIpv6(port, frame, pkt);
}

void Router::ForwardIpv6(Port *ingress, const FramePtr &frame, Ipv6Packet pkt)
{
    const Ipv6Route *r = FindRoute6(pkt.dstIp);
    if(!r)
    {
        ingress->CountDrop(DropReason::NoRoute);
        SendIcmp6Error(ingress, *frame, pkt,
                       Icmpv6Message::kDestUnreachable, 0);
        return;
    }
    Ipv6 nextHop = r->direct ? pkt.dstIp : r->nextHop;
    Port *egress = r->port ? r->port : PortForIpv6NextHop(nextHop);
    if(!egress)
    {
        ingress->CountDrop(DropReason::NoEgress);
        SendIcmp6Error(ingress, *frame, pkt,
                       Icmpv6Message::kDestUnreachable, 0);
        return;
    }
    if(!Acl6Allows(acl6Out, pkt))
    {
        ingress->CountDrop(DropReason::Acl);
        return;
    }
    if(egress->link &&
       pkt.payload.size() + Ipv6Packet::kHeaderSize > egress->link->mtu)
    {
        ingress->CountDrop(DropReason::Mtu);
        SendIcmp6Error(ingress, *frame, pkt,
                       Icmpv6Message::kPacketTooBig, 0, egress->link->mtu);
        return;
    }
    if(pkt.hopLimit <= 1)
    {
        ingress->CountDrop(DropReason::Ttl);
        SendIcmp6Error(ingress, *frame, pkt,
                       Icmpv6Message::kTimeExceeded, 0);
        return;
    }
    pkt.hopLimit--;

    auto cit = nd6Cache.find(nextHop);
    if(cit != nd6Cache.end())
    {
        egress->Send(std::make_shared<const EthernetFrame>(
            cit->second, egress->mac, EthernetFrame::kIPv6, pkt.ToBytes()));
        return;
    }

    std::vector<Pending6> &q = pending6[nextHop];
    if(q.size() >= kMaxPendingPerDest)
    {
        ++droppedPending6;
        ingress->CountDrop(DropReason::Resource);
        return;
    }
    q.push_back(Pending6{ egress, pkt, clock ? clock->Now() : 0 });
    SendNs6(egress, nextHop);
}

void Router::SendIcmpError(Port *ingress, const EthernetFrame &origin,
                           const IpPacket &pkt, uint8_t type,
                           uint8_t code, uint16_t mtu, Ipv4 source)
{
    if(!ingress || !ingress->hasIp) return;

    IcmpMessage err;
    err.type = type;
    err.code = code;
    err.nextHopMtu = mtu;

    std::vector<uint8_t> orig = pkt.ToBytes();
    if(orig.size() > 28) orig.resize(28);
    err.payload = orig;

    Ipv4 saddr = (source == Ipv4::Any()) ? ingress->ip : source;
    IpPacket out(saddr, pkt.srcIp, IpPacket::kIcmp, err.ToBytes());
    ingress->Send(std::make_shared<const EthernetFrame>(
        origin.src, ingress->mac, EthernetFrame::kIPv4, out.ToBytes()));
}

void Router::AgeOutPending(uint64_t now)
{
    if(now >= lastPendingSweep && now - lastPendingSweep < kPendingSweep)
        return;
    lastPendingSweep = now;

    for(auto it = pending.begin(); it != pending.end(); )
    {
        std::vector<Pending> &q = it->second;
        std::size_t before = q.size();
        q.erase(std::remove_if(q.begin(), q.end(),
                [now](const Pending &p){ return now - p.enqueuedAt > kPendingTimeout; }),
                q.end());
        droppedPending += (before - q.size());
        if(q.empty()) it = pending.erase(it);
        else ++it;
    }
}

void Router::FlushPending()
{
    AgeOutPending(clock ? clock->Now() : 0);
    uint64_t now = clock ? clock->Now() : 0;

    for(auto it = pending.begin(); it != pending.end(); )
    {
        const Ipv4& ip = it->first;
        std::vector<Pending>& list = it->second;

        Mac mac;
        if(arp.Lookup(ip, mac))
        {
            for(const Pending& pd : list)
            {
                if(now - pd.enqueuedAt > kPendingTimeout)
                {
                    ++droppedPending;
                    continue;
                }
                SendEgress(pd.egress, std::make_shared<const EthernetFrame>(
                    mac, pd.egress->mac, EthernetFrame::kIPv4, pd.pkt.ToBytes()),
                    pd.pkt.dscp);
            }
            it = pending.erase(it);
        }
        else
            ++it;
    }
}
