#include "../Router.hpp"
#include "../Port.hpp"
#include "../../core/Ipv6Packet.hpp"
#include "../../core/Ospf6Packet.hpp"
#include "../../engine/Clock.hpp"
#include "../../engine/Event.hpp"
#include "../../engine/Scheduler.hpp"
#include <algorithm>
#include <cstddef>
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <vector>

namespace
{
    struct Ospf6HelloEvent : Event
    {
        Router *router;
        uint64_t gen;

        Ospf6HelloEvent(Router *r, uint64_t g) : router(r), gen(g) {}

        void Execute(Engine &) override { router->Ospf6Tick(gen); }
        const char *Name() const override { return "ospf6-hello"; }
    };

    Ipv6 Ospf6AllSpf()
    {
        return Ipv6("ff02::5");
    }

    Mac Ospf6AllSpfMac()
    {
        return Mac(0x33, 0x33, 0x00, 0x00, 0x00, 0x05);
    }

    void FillOspf6Header(Ospf6Packet &p, Router &r, uint32_t area)
    {
        p.routerId = Ipv4(r.ospf6RouterId);
        p.areaId = Ipv4(area);
    }

    uint32_t KeyId(const Ipv4 &ip)
    {
        return ip.value;
    }

    uint32_t PrefixKey(const Ipv6Subnet &subnet)
    {
        uint32_t h = 2166136261u;
        for(uint8_t b : subnet.network.bytes)
            h = (h ^ b) * 16777619u;
        h = (h ^ subnet.prefix) * 16777619u;
        return h ? h : 1;
    }

    constexpr std::size_t kMaxOspf6Neighbors = 256;
    constexpr std::size_t kMaxOspf6Lsas = 4096;
}

uint32_t Router::ComputeOspf6RouterId() const
{
    if(ospf6RouterIdCfg != 0)
        return ospf6RouterIdCfg;

    uint32_t id = 0;
    for(const Port *p : portList)
        if(p->hasIp && p->ip.value > id)
            id = p->ip.value;
    if(id != 0)
        return id;

    for(const Port *p : portList)
    {
        id = (uint32_t(0x01000000) | (uint32_t(p->mac.bytes[2]) << 16) |
              (uint32_t(p->mac.bytes[3]) << 8) | uint32_t(p->mac.bytes[4]));
        if(id != 0)
            break;
    }
    return id ? id : 1;
}

void Router::SetOspf6(bool on)
{
    ++ospf6Gen;
    ospf6Enabled = on;
    ospf6Ifaces.clear();
    ospf6Lsdb.clear();

    if(!on)
    {
        route6.erase(std::remove_if(route6.begin(), route6.end(),
                     [](const Ipv6Route &r) { return r.ospf6; }),
                     route6.end());
        return;
    }

    ospf6RouterId = ComputeOspf6RouterId();
    uint64_t now = clock ? clock->Now() : 0;
    uint32_t id = 1;

    for(Port *p : portList)
    {
        if(!p->hasIp6)
            continue;
        Ospf6Interface ifc;
        ifc.port = p;
        auto ai = ospf6AreaCfg.find(p);
        ifc.area = ai == ospf6AreaCfg.end() ? 0 : ai->second;
        ifc.state = OspfIfWaiting;
        ifc.ifaceId = id++;
        auto ci = ospf6CostCfg.find(p);
        ifc.cost = ci == ospf6CostCfg.end() ? 10 : ci->second;
        auto pi = ospf6PassiveCfg.find(p);
        ifc.passive = pi != ospf6PassiveCfg.end() && pi->second;
        ospf6Ifaces.push_back(ifc);
    }

    for(Ospf6Interface &ifc : ospf6Ifaces)
        Ospf6Elect(ifc);

    Ospf6Originate();
    Ospf6SendHellos();
    ospf6NextHello = now + kOspfHelloInterval;
    if(scheduler)
        scheduler->ScheduleAfter(kOspfHelloInterval,
            std::make_unique<Ospf6HelloEvent>(this, ospf6Gen));
}

Router::Ospf6Interface *Router::Ospf6IfcForPort(Port *p)
{
    for(Ospf6Interface &ifc : ospf6Ifaces)
        if(ifc.port == p)
            return &ifc;
    return nullptr;
}

void Router::Ospf6Tick(uint64_t gen)
{
    if(!ospf6Enabled || gen != ospf6Gen)
        return;

    uint64_t now = clock ? clock->Now() : 0;
    bool changed = false;

    for(Ospf6Interface &ifc : ospf6Ifaces)
    {
        for(auto it = ifc.neighbors.begin(); it != ifc.neighbors.end();)
        {
            if(now - it->second.lastHeard > kOspfDeadInterval)
            {
                it = ifc.neighbors.erase(it);
                changed = true;
            }
            else
            {
                ++it;
            }
        }
    }

    if(changed)
    {
        for(Ospf6Interface &ifc : ospf6Ifaces)
            Ospf6Elect(ifc);
        Ospf6Originate();
        Ospf6Converge();
    }

    Ospf6SendHellos();
    ospf6NextHello = now + kOspfHelloInterval;
    if(scheduler)
        scheduler->ScheduleAfter(kOspfHelloInterval,
            std::make_unique<Ospf6HelloEvent>(this, ospf6Gen));
}

void Router::Ospf6SendHellos()
{
    for(Ospf6Interface &ifc : ospf6Ifaces)
        Ospf6SendHello(ifc.port);
}

void Router::Ospf6SendHello(Port *p)
{
    Ospf6Interface *ifc = Ospf6IfcForPort(p);
    if(!ifc || !p || !p->hasIp6 || ifc->state == OspfIfDown ||
       ifc->passive)
        return;

    Ospf6Packet h;
    h.type = Ospf6Packet::Hello;
    FillOspf6Header(h, *this, ifc->area);
    h.helloInterfaceId = ifc->ifaceId;
    h.helloPriority = ifc->priority;
    h.helloInterval = uint16_t(kOspfHelloInterval);
    h.deadInterval = uint16_t(kOspfDeadInterval);
    h.dr = ifc->dr;
    h.bdr = ifc->bdr;

    for(const auto &kv : ifc->neighbors)
        if(kv.second.state >= OspfNbrTwoWay)
            h.neighbors.push_back(kv.second.routerId);

    Ospf6SendPacket(p, h);
}

void Router::Ospf6SendPacket(Port *egress, const Ospf6Packet &pkt)
{
    if(!egress || !egress->hasIp6)
        return;
    std::vector<uint8_t> payload = pkt.ToBytes();
    Ipv6Packet ip(egress->ip6, Ospf6AllSpf(), 89, payload);
    ip.hopLimit = 1;
    egress->Send(std::make_shared<const EthernetFrame>(
        Ospf6AllSpfMac(), egress->mac, EthernetFrame::kIPv6, ip.ToBytes()));
}

void Router::HandleOspf6(Port *ingress, const Ipv6Packet &pkt,
                         const Mac &srcMac)
{
    if(!ingress)
        return;
    Ospf6Interface *ifc = Ospf6IfcForPort(ingress);
    if(!ifc || ifc->passive || ifc->state == OspfIfDown)
        return;

    Ospf6Packet msg;
    if(!Ospf6Packet::TryFromBytes(pkt.payload, msg))
        return;
    if(msg.areaId.value != ifc->area)
        return;
    if(msg.routerId.value == ospf6RouterId)
        return;

    switch(msg.type)
    {
    case Ospf6Packet::Hello:
        Ospf6HandleHello(*ifc, ingress, msg, srcMac, pkt.srcIp);
        break;
    case Ospf6Packet::DatabaseDescription:
        Ospf6HandleDd(*ifc, ingress, msg, srcMac, pkt.srcIp);
        break;
    case Ospf6Packet::LinkStateRequest:
        Ospf6HandleLsr(*ifc, ingress, msg, srcMac, pkt.srcIp);
        break;
    case Ospf6Packet::LinkStateUpdate:
        Ospf6HandleLsu(*ifc, ingress, msg, srcMac, pkt.srcIp);
        break;
    case Ospf6Packet::LinkStateAck:
        Ospf6HandleAck(msg);
        break;
    default:
        break;
    }
}

void Router::Ospf6HandleHello(Ospf6Interface &ifc, Port *,
                              const Ospf6Packet &pkt, const Mac &srcMac,
                              const Ipv6 &srcIp)
{
    auto it = ifc.neighbors.find(pkt.routerId.value);
    Ospf6Neighbor *n = nullptr;
    uint64_t now = clock ? clock->Now() : 0;

    if(it == ifc.neighbors.end())
    {
        if(ifc.neighbors.size() >= kMaxOspf6Neighbors)
            return;
        Ospf6Neighbor nn;
        nn.routerId = pkt.routerId;
        nn.ip = srcIp;
        nn.mac = srcMac;
        nn.priority = pkt.helloPriority;
        nn.interfaceId = pkt.helloInterfaceId;
        nn.state = OspfNbrInit;
        nn.lastHeard = now;
        n = &ifc.neighbors[pkt.routerId.value];
        *n = nn;
    }
    else
    {
        n = &it->second;
        n->ip = srcIp;
        n->mac = srcMac;
        n->priority = pkt.helloPriority;
        n->interfaceId = pkt.helloInterfaceId;
        n->lastHeard = now;
    }

    if(n->state < OspfNbrTwoWay)
        n->state = OspfNbrTwoWay;

    bool elected = Ospf6Elect(ifc);
    if(elected)
    {
        Ospf6Originate();
        Ospf6Converge();
    }

    if(n->state == OspfNbrTwoWay)
    {
        n->state = OspfNbrExchange;
        Ospf6SendDd(ifc, *n);
    }
}

bool Router::Ospf6Elect(Ospf6Interface &ifc)
{
    struct Cand
    {
        uint8_t priority;
        uint32_t id;
    };
    std::vector<Cand> candidates;
    if(ifc.priority > 0)
        candidates.push_back(Cand{ ifc.priority, ospf6RouterId });

    for(const auto &kv : ifc.neighbors)
    {
        const Ospf6Neighbor &n = kv.second;
        if(n.state < OspfNbrTwoWay || n.priority == 0)
            continue;
        candidates.push_back(Cand{ n.priority, n.routerId.value });
    }

    std::sort(candidates.begin(), candidates.end(),
              [](const Cand &a, const Cand &b) {
                  if(a.priority != b.priority)
                      return a.priority > b.priority;
                  return a.id > b.id;
              });

    uint32_t dr = candidates.empty() ? 0 : candidates[0].id;
    uint32_t bdr = candidates.size() < 2 ? 0 : candidates[1].id;
    uint8_t state = (dr == ospf6RouterId) ? OspfIfDr :
                    (bdr == ospf6RouterId) ? OspfIfBdr :
                    candidates.empty() ? OspfIfWaiting : OspfIfDrOther;

    bool changed = (ifc.dr.value != dr) || (ifc.bdr.value != bdr) ||
                   (ifc.state != state);
    ifc.dr = Ipv4(dr);
    ifc.bdr = Ipv4(bdr);
    ifc.state = state;
    return changed;
}

void Router::Ospf6SendDd(Ospf6Interface &ifc, Ospf6Neighbor &n)
{
    Ospf6Packet d;
    d.type = Ospf6Packet::DatabaseDescription;
    FillOspf6Header(d, *this, ifc.area);
    d.ddSeq = ++ospf6Seq;
    n.ddSeq = d.ddSeq;
    d.ddMtu = 1500;
    d.ddOptions = 0x000013;
    d.ddFlags = 0;

    auto lit = ospf6Lsdb.find(ifc.area);
    if(lit != ospf6Lsdb.end())
        for(const auto &kv : lit->second)
            d.ddHeaders.push_back(kv.second.header);

    Ospf6SendPacket(ifc.port, d);
}

void Router::Ospf6HandleDd(Ospf6Interface &ifc, Port *,
                           const Ospf6Packet &pkt, const Mac &srcMac,
                           const Ipv6 &srcIp)
{
    auto it = ifc.neighbors.find(pkt.routerId.value);
    if(it == ifc.neighbors.end())
        return;
    Ospf6Neighbor &n = it->second;
    n.ip = srcIp;
    n.mac = srcMac;
    n.lastHeard = clock ? clock->Now() : 0;
    n.state = OspfNbrExchange;
    Ospf6ProcessHeaders(ifc, n, pkt.ddHeaders);
}

void Router::Ospf6ProcessHeaders(Ospf6Interface &ifc, Ospf6Neighbor &n,
                                 const std::vector<Ospf6LsaHeader> &headers)
{
    auto lit = ospf6Lsdb.find(ifc.area);

    for(const Ospf6LsaHeader &h : headers)
    {
        Ospf6Key key(h.type, KeyId(h.linkStateId), KeyId(h.advRouter));
        bool need = true;
        if(lit != ospf6Lsdb.end())
        {
            auto eit = lit->second.find(key);
            if(eit != lit->second.end() && eit->second.header.seq >= h.seq)
                need = false;
        }
        if(need)
        {
            Ospf6LsrItem r;
            r.type = h.type;
            r.id = h.linkStateId;
            r.advRouter = h.advRouter;
            n.requests.push_back(r);
        }
    }

    if(!n.requests.empty())
    {
        n.state = OspfNbrLoading;
        Ospf6SendLsr(ifc, n);
    }
    else if(n.state < OspfNbrFull)
    {
        n.state = OspfNbrFull;
        Ospf6Originate();
    }
}

void Router::Ospf6SendLsr(Ospf6Interface &ifc, Ospf6Neighbor &n)
{
    if(n.requests.empty())
        return;

    Ospf6Packet p;
    p.type = Ospf6Packet::LinkStateRequest;
    FillOspf6Header(p, *this, ifc.area);
    p.requests = n.requests;
    Ospf6SendPacket(ifc.port, p);
}

void Router::Ospf6HandleLsr(Ospf6Interface &ifc, Port *,
                            const Ospf6Packet &pkt, const Mac &srcMac,
                            const Ipv6 &srcIp)
{
    auto it = ifc.neighbors.find(pkt.routerId.value);
    if(it == ifc.neighbors.end())
        return;
    Ospf6Neighbor &n = it->second;
    n.ip = srcIp;
    n.mac = srcMac;
    n.lastHeard = clock ? clock->Now() : 0;

    std::vector<Ospf6Lsa> found;
    auto lit = ospf6Lsdb.find(ifc.area);
    if(lit != ospf6Lsdb.end())
    {
        for(const Ospf6LsrItem &r : pkt.requests)
        {
            Ospf6Key key(uint16_t(r.type), KeyId(r.id), KeyId(r.advRouter));
            auto eit = lit->second.find(key);
            if(eit != lit->second.end())
                found.push_back(eit->second);
        }
    }
    if(!found.empty())
        Ospf6SendLsu(ifc, n, found);
}

void Router::Ospf6HandleLsu(Ospf6Interface &ifc, Port *ingress,
                            const Ospf6Packet &pkt, const Mac &srcMac,
                            const Ipv6 &srcIp)
{
    auto it = ifc.neighbors.find(pkt.routerId.value);
    if(it == ifc.neighbors.end())
        return;
    Ospf6Neighbor &n = it->second;
    n.ip = srcIp;
    n.mac = srcMac;
    n.lastHeard = clock ? clock->Now() : 0;

    bool changed = false;
    bool becameFull = false;
    std::map<Ospf6Key, Ospf6Lsa> &lsdb = ospf6Lsdb[ifc.area];

    for(const Ospf6Lsa &lsa : pkt.lsas)
    {
        if(lsa.header.type != Ospf6Packet::RouterLsa &&
           lsa.header.type != Ospf6Packet::NetworkLsa &&
           lsa.header.type != Ospf6Packet::IntraAreaPrefixLsa &&
           lsa.header.type != Ospf6Packet::InterAreaPrefixLsa &&
           lsa.header.type != Ospf6Packet::AsExternalLsa)
            continue;
        if(lsa.header.advRouter.value == ospf6RouterId)
            continue;

        Ospf6Key key(lsa.header.type, KeyId(lsa.header.linkStateId),
                     KeyId(lsa.header.advRouter));
        auto eit = lsdb.find(key);
        if(eit != lsdb.end() && eit->second.header.seq > lsa.header.seq)
            continue;

        if(lsa.header.age >= 3600)
        {
            bool had = (eit != lsdb.end());
            if(had)
                lsdb.erase(eit);
            if(lsa.header.type == Ospf6Packet::AsExternalLsa)
            {
                for(auto &ar : ospf6Lsdb)
                {
                    if(ar.first == ifc.area)
                        continue;
                    if(ar.second.erase(key) != 0)
                        had = true;
                    Ospf6Flood(ar.first, lsa, nullptr);
                }
                Ospf6Flood(ifc.area, lsa, ingress);
            }
            else
            {
                Ospf6Flood(ifc.area, lsa, ingress);
            }
            if(had)
                changed = true;
            continue;
        }

        if(eit != lsdb.end() && eit->second.header.seq >= lsa.header.seq)
            continue;
        if(eit == lsdb.end() && lsdb.size() >= kMaxOspf6Lsas)
            continue;

        lsdb[key] = lsa;
        changed = true;
        if(lsa.header.type == Ospf6Packet::AsExternalLsa)
        {
            for(auto &ar : ospf6Lsdb)
            {
                if(ar.first == ifc.area)
                    continue;
                ar.second[key] = lsa;
                Ospf6Flood(ar.first, lsa, nullptr);
            }
            Ospf6Flood(ifc.area, lsa, ingress);
        }
        else
        {
            Ospf6Flood(ifc.area, lsa, ingress);
        }
    }

    Ospf6Packet ack;
    ack.type = Ospf6Packet::LinkStateAck;
    FillOspf6Header(ack, *this, ifc.area);
    for(const Ospf6Lsa &lsa : pkt.lsas)
        ack.acks.push_back(lsa.header);
    if(!ack.acks.empty())
        Ospf6SendPacket(ifc.port, ack);

    if(n.state < OspfNbrFull)
    {
        n.state = OspfNbrFull;
        becameFull = true;
    }

    if(becameFull)
        Ospf6Originate();
    if(changed || becameFull)
        Ospf6Converge();
}

void Router::Ospf6HandleAck(const Ospf6Packet &pkt)
{
    for(Ospf6Interface &ifc : ospf6Ifaces)
    {
        auto it = ifc.neighbors.find(pkt.routerId.value);
        if(it == ifc.neighbors.end())
            continue;
        for(const Ospf6LsaHeader &h : pkt.acks)
        {
            Ospf6Key key(h.type, KeyId(h.linkStateId), KeyId(h.advRouter));
            auto &r = it->second.retrans;
            r.erase(std::remove_if(r.begin(), r.end(),
                    [&key](const Ospf6Lsa &l) {
                        return Ospf6Key(l.header.type,
                                        KeyId(l.header.linkStateId),
                                        KeyId(l.header.advRouter)) == key;
                    }), r.end());
        }
    }
}

void Router::Ospf6SendLsu(Ospf6Interface &ifc, Ospf6Neighbor &n,
                          const std::vector<Ospf6Lsa> &lsas)
{
    if(lsas.empty())
        return;

    Ospf6Packet p;
    p.type = Ospf6Packet::LinkStateUpdate;
    FillOspf6Header(p, *this, ifc.area);
    p.lsas = lsas;
    Ospf6SendPacket(ifc.port, p);

    for(const Ospf6Lsa &lsa : lsas)
        n.retrans.push_back(lsa);
}

void Router::Ospf6Flood(uint32_t area, const Ospf6Lsa &lsa, Port *except)
{
    for(Ospf6Interface &ifc : ospf6Ifaces)
    {
        if(ifc.area != area || ifc.port == except || ifc.passive)
            continue;
        for(auto &kv : ifc.neighbors)
        {
            Ospf6Neighbor &n = kv.second;
            if(n.state < OspfNbrTwoWay)
                continue;
            Ospf6SendLsu(ifc, n, { lsa });
        }
    }
}

Ospf6Lsa Router::Ospf6BuildRouterLsa(uint32_t area)
{
    Ospf6Lsa lsa;
    lsa.header.type = Ospf6Packet::RouterLsa;
    lsa.header.linkStateId = Ipv4::Any();
    lsa.header.advRouter = Ipv4(ospf6RouterId);
    lsa.header.seq = ++ospf6Seq;
    lsa.flags = 0;

    for(const Ospf6Interface &ifc : ospf6Ifaces)
    {
        if(ifc.area != area)
            continue;
        if(ifc.passive || ifc.neighbors.empty() || ifc.dr.value == 0)
            continue;

        bool attached = false;
        for(const auto &kv : ifc.neighbors)
            if(kv.second.state >= OspfNbrTwoWay)
            {
                attached = true;
                break;
            }
        if(!attached)
            continue;

        uint32_t dr = ifc.dr.value;
        uint32_t drIf = ifc.ifaceId;
        if(dr != ospf6RouterId)
        {
            auto it = ifc.neighbors.find(dr);
            if(it == ifc.neighbors.end())
                continue;
            drIf = it->second.interfaceId;
        }

        Ospf6RouterLink link;
        link.interfaceId = ifc.ifaceId;
        link.neighborRouter = Ipv4(dr);
        link.neighborInterfaceId = drIf;
        link.type = 2;
        link.metric = uint16_t(ifc.cost);
        lsa.links.push_back(link);
    }
    return lsa;
}

Ospf6Lsa Router::Ospf6BuildPrefixLsa(uint32_t area)
{
    Ospf6Lsa lsa;
    lsa.header.type = Ospf6Packet::IntraAreaPrefixLsa;
    lsa.header.linkStateId = Ipv4(1);
    lsa.header.advRouter = Ipv4(ospf6RouterId);
    lsa.header.seq = ++ospf6Seq;
    lsa.refType = Ospf6Packet::RouterLsa;
    lsa.refId = Ipv4::Any();
    lsa.refAdv = Ipv4(ospf6RouterId);

    for(const Ospf6Interface &ifc : ospf6Ifaces)
    {
        if(ifc.area != area || !ifc.port || !ifc.port->hasIp6)
            continue;
        if(!ifc.passive && !ifc.neighbors.empty() && ifc.dr.value != 0)
            continue;
        Ospf6Prefix p;
        p.subnet = Ipv6Subnet(ifc.port->ip6, ifc.port->prefix6);
        p.metric = 0;
        lsa.prefixes.push_back(p);
    }
    return lsa;
}

void Router::Ospf6Originate()
{
    if(!ospf6Enabled)
        return;

    std::set<uint32_t> areas;
    for(const Ospf6Interface &ifc : ospf6Ifaces)
        areas.insert(ifc.area);

    std::map<uint32_t, std::vector<Ospf6Lsa>> oldOwn;
    for(const auto &area : ospf6Lsdb)
        for(const auto &kv : area.second)
            if(kv.second.header.advRouter.value == ospf6RouterId)
                oldOwn[area.first].push_back(kv.second);
    std::map<uint32_t, std::set<Ospf6Key>> newKeys;

    for(uint32_t area : areas)
    {
        Ospf6Lsa r = Ospf6BuildRouterLsa(area);
        Ospf6Lsa p = Ospf6BuildPrefixLsa(area);
        Ospf6Key rk(r.header.type, KeyId(r.header.linkStateId),
                    KeyId(r.header.advRouter));
        Ospf6Key pk(p.header.type, KeyId(p.header.linkStateId),
                    KeyId(p.header.advRouter));
        ospf6Lsdb[area][rk] = r;
        ospf6Lsdb[area][pk] = p;
        newKeys[area].insert(rk);
        newKeys[area].insert(pk);
        Ospf6Flood(area, r, nullptr);
        Ospf6Flood(area, p, nullptr);
    }

    for(uint32_t area : areas)
    {
        for(const Ospf6Interface &ifc : ospf6Ifaces)
        {
            if(ifc.area != area || ifc.passive || !ifc.port ||
               !ifc.port->hasIp6 || ifc.dr.value != ospf6RouterId)
                continue;

            std::vector<Ipv4> attached;
            attached.push_back(Ipv4(ospf6RouterId));
            for(const auto &kv : ifc.neighbors)
                if(kv.second.state >= OspfNbrTwoWay)
                    attached.push_back(kv.second.routerId);
            if(attached.size() < 2)
                continue;

            Ospf6Lsa net;
            net.header.type = Ospf6Packet::NetworkLsa;
            net.header.linkStateId = Ipv4(ifc.ifaceId);
            net.header.advRouter = Ipv4(ospf6RouterId);
            net.header.seq = ++ospf6Seq;
            net.options = 0x13;
            net.attached = attached;
            Ospf6Key nk(net.header.type, KeyId(net.header.linkStateId),
                        KeyId(net.header.advRouter));
            ospf6Lsdb[area][nk] = net;
            newKeys[area].insert(nk);
            Ospf6Flood(area, net, nullptr);

            Ipv6Subnet subnet(ifc.port->ip6, ifc.port->prefix6);
            Ospf6Lsa pref;
            pref.header.type = Ospf6Packet::IntraAreaPrefixLsa;
            pref.header.linkStateId = Ipv4(PrefixKey(subnet));
            pref.header.advRouter = Ipv4(ospf6RouterId);
            pref.header.seq = ++ospf6Seq;
            pref.refType = Ospf6Packet::NetworkLsa;
            pref.refId = Ipv4(ifc.ifaceId);
            pref.refAdv = Ipv4(ospf6RouterId);
            Ospf6Prefix p;
            p.subnet = subnet;
            pref.prefixes.push_back(p);
            Ospf6Key pk(pref.header.type, KeyId(pref.header.linkStateId),
                        KeyId(pref.header.advRouter));
            ospf6Lsdb[area][pk] = pref;
            newKeys[area].insert(pk);
            Ospf6Flood(area, pref, nullptr);
        }
    }

    if(areas.size() >= 2)
    {
    for(uint32_t area : areas)
    {
        std::map<Ipv6Subnet, uint32_t> prefixes;
        std::set<Ipv6Subnet> localArea;

        for(const Ospf6Interface &ifc : ospf6Ifaces)
        {
            if(ifc.area != area || !ifc.port || !ifc.port->hasIp6)
                continue;
            localArea.insert(Ipv6Subnet(ifc.port->ip6, ifc.port->prefix6));
        }

        for(const Ospf6Interface &ifc : ospf6Ifaces)
        {
            if(ifc.area == area || !ifc.port || !ifc.port->hasIp6)
                continue;
            Ipv6Subnet subnet(ifc.port->ip6, ifc.port->prefix6);
            auto it = prefixes.find(subnet);
            uint32_t metric = ifc.cost;
            if(it == prefixes.end() || metric < it->second)
                prefixes[subnet] = metric;
        }

        for(const auto &other : ospf6Lsdb)
        {
            if(other.first == area)
                continue;
            for(const auto &kv : other.second)
            {
                const Ospf6Lsa &lsa = kv.second;
                if(lsa.header.type != Ospf6Packet::InterAreaPrefixLsa ||
                   lsa.prefixes.empty())
                    continue;
                const Ipv6Subnet &subnet = lsa.prefixes[0].subnet;
                auto it = prefixes.find(subnet);
                if(it == prefixes.end() || lsa.metric < it->second)
                    prefixes[subnet] = lsa.metric;
            }
        }

        for(const auto &kv : prefixes)
        {
            if(localArea.count(kv.first))
                continue;
            Ospf6Lsa s;
            s.header.type = Ospf6Packet::InterAreaPrefixLsa;
            s.header.linkStateId = Ipv4(PrefixKey(kv.first));
            s.header.advRouter = Ipv4(ospf6RouterId);
            s.header.seq = ++ospf6Seq;
            s.metric = kv.second;
            Ospf6Prefix p;
            p.subnet = kv.first;
            s.prefixes.push_back(p);
            Ospf6Key sk(s.header.type, KeyId(s.header.linkStateId),
                        KeyId(s.header.advRouter));
            ospf6Lsdb[area][sk] = s;
            newKeys[area].insert(sk);
            Ospf6Flood(area, s, nullptr);
        }
    }
    }

    std::map<Ipv6Subnet, Ospf6External> externals;
    for(const Ospf6External &e : ospf6Externals)
        externals[e.dst] = e;
    if(ospf6DefaultOriginate)
    {
        Ospf6External def;
        def.dst = Ipv6Subnet(Ipv6(), 0);
        def.metric = ospf6DefaultMetric;
        def.type2 = ospf6DefaultType2;
        externals[def.dst] = def;
    }
    for(const Ipv6Route &r : route6)
    {
        if(r.ospf6)
            continue;
        bool use = (r.direct && ospf6RedistConnected) ||
                   (!r.direct && ospf6RedistStatic);
        if(!use)
            continue;
        Ospf6External e;
        e.dst = r.dst;
        e.metric = ospf6RedistMetric;
        e.type2 = ospf6RedistType2;
        auto it = externals.find(e.dst);
        if(it == externals.end())
            externals[e.dst] = e;
    }

    for(uint32_t area : areas)
    {
        for(const auto &kv : externals)
        {
            Ospf6Lsa s;
            s.header.type = Ospf6Packet::AsExternalLsa;
            s.header.linkStateId = Ipv4(PrefixKey(kv.first));
            s.header.advRouter = Ipv4(ospf6RouterId);
            s.header.seq = ++ospf6Seq;
            uint32_t metric = kv.second.metric & 0x00FFFFFFu;
            if(kv.second.type2)
                metric |= 0x80000000u;
            s.metric = metric;
            Ospf6Prefix p;
            p.subnet = kv.first;
            s.prefixes.push_back(p);
            s.refLsType = Ospf6Packet::AsExternalLsa;
            Ospf6Key sk(s.header.type, KeyId(s.header.linkStateId),
                        KeyId(s.header.advRouter));
            ospf6Lsdb[area][sk] = s;
            newKeys[area].insert(sk);
            Ospf6Flood(area, s, nullptr);
        }
    }

    for(const auto &area : oldOwn)
    {
        for(const Ospf6Lsa &lsa : area.second)
        {
            Ospf6Key key(lsa.header.type, KeyId(lsa.header.linkStateId),
                         KeyId(lsa.header.advRouter));
            auto nit = newKeys.find(area.first);
            if(nit != newKeys.end() && nit->second.count(key))
                continue;
            Ospf6Lsa w = lsa;
            w.header.seq = ++ospf6Seq;
            w.header.age = 3600;
            Ospf6Flood(area.first, w, nullptr);
            ospf6Lsdb[area.first].erase(key);
        }
    }
}

void Router::Ospf6Converge()
{
    if(!ospf6Enabled)
        return;

    using Node = std::pair<uint8_t, uint64_t>;
    auto routerNode = [](uint32_t id) { return Node{ 0, id }; };
    auto networkNode = [](uint32_t adv, uint32_t iface) {
        return Node{ 1, (uint64_t(adv) << 32) | iface };
    };

    std::map<Node, std::map<Node, uint32_t>> edges;

    for(const auto &area : ospf6Lsdb)
    {
        for(const auto &kv : area.second)
        {
            const Ospf6Lsa &lsa = kv.second;
            if(lsa.header.type == Ospf6Packet::RouterLsa)
            {
                Node from = routerNode(lsa.header.advRouter.value);
                for(const Ospf6RouterLink &l : lsa.links)
                {
                    Node to;
                    if(l.type == 1)
                        to = routerNode(l.neighborRouter.value);
                    else if(l.type == 2)
                        to = networkNode(l.neighborRouter.value,
                                         l.neighborInterfaceId);
                    else
                        continue;
                    uint32_t cost = l.metric ? l.metric : 1;
                    auto &m = edges[from];
                    auto it = m.find(to);
                    if(it == m.end() || cost < it->second)
                        m[to] = cost;
                }
            }
            else if(lsa.header.type == Ospf6Packet::NetworkLsa)
            {
                Node from = networkNode(lsa.header.advRouter.value,
                                        lsa.header.linkStateId.value);
                for(const Ipv4 &r : lsa.attached)
                    edges[from][routerNode(r.value)] = 0;
            }
        }
    }

    std::map<Node, uint32_t> dist;
    std::map<Node, Node> first;
    std::set<Node> done;
    Node start = routerNode(ospf6RouterId);
    dist[start] = 0;
    first[start] = start;

    while(true)
    {
        Node u;
        uint32_t best = std::numeric_limits<uint32_t>::max();
        bool found = false;
        for(const auto &kv : dist)
        {
            if(done.count(kv.first))
                continue;
            if(kv.second < best)
            {
                best = kv.second;
                u = kv.first;
                found = true;
            }
        }
        if(!found)
            break;
        done.insert(u);

        auto eit = edges.find(u);
        if(eit == edges.end())
            continue;
        for(const auto &kv : eit->second)
        {
            Node v = kv.first;
            uint32_t nd = best + kv.second;
            auto dit = dist.find(v);
            if(dit == dist.end() || nd < dit->second)
            {
                dist[v] = nd;
                if(u == start)
                    first[v] = v;
                else if(u.first == 1 && v.first == 0 &&
                        first[u].first == 1)
                    first[v] = v;
                else
                    first[v] = first[u];
            }
        }
    }

    std::map<uint32_t, std::pair<Ipv6, Port *>> nextInfo;
    for(const Ospf6Interface &ifc : ospf6Ifaces)
        for(const auto &kv : ifc.neighbors)
            nextInfo[kv.first] = std::make_pair(kv.second.ip, ifc.port);

    std::vector<Ipv6Subnet> local;
    for(const Port *p : portList)
        if(p->hasIp6)
            local.push_back(Ipv6Subnet(p->ip6, p->prefix6));

    struct Best
    {
        uint32_t cost = 0;
        Ipv6 nextHop;
        Port *port = nullptr;
    };
    std::map<Ipv6Subnet, Best> add;

    for(const auto &area : ospf6Lsdb)
    {
        for(const auto &kv : area.second)
        {
            const Ospf6Lsa &lsa = kv.second;
            bool inter = (lsa.header.type == Ospf6Packet::InterAreaPrefixLsa);
            bool ext = (lsa.header.type == Ospf6Packet::AsExternalLsa);
            if(!inter && !ext &&
               lsa.header.type != Ospf6Packet::IntraAreaPrefixLsa)
                continue;
            if(lsa.prefixes.empty())
                continue;
            if(lsa.header.advRouter.value == ospf6RouterId)
                continue;

            Node ref = routerNode(lsa.header.advRouter.value);
            if(lsa.header.type == Ospf6Packet::IntraAreaPrefixLsa &&
               lsa.refType == Ospf6Packet::NetworkLsa)
                ref = networkNode(lsa.refAdv.value, lsa.refId.value);

            auto dit = dist.find(ref);
            if(dit == dist.end())
                continue;
            Node fnode = first[ref];
            uint32_t hopRouter = fnode.first
                               ? uint32_t(fnode.second >> 32)
                               : uint32_t(fnode.second);
            auto nit = nextInfo.find(hopRouter);
            if(nit == nextInfo.end())
                continue;

            for(const Ospf6Prefix &p : lsa.prefixes)
            {
                bool isLocal = false;
                for(const Ipv6Subnet &l : local)
                    if(l == p.subnet)
                    {
                        isLocal = true;
                        break;
                    }
                if(isLocal)
                    continue;

                uint32_t cost;
                if(ext)
                {
                    uint32_t em = lsa.metric & 0x00FFFFFFu;
                    cost = (lsa.metric & 0x80000000u) ? em : dit->second + em;
                }
                else
                {
                    cost = dit->second + (inter ? lsa.metric : p.metric);
                }
                auto ait = add.find(p.subnet);
                if(ait == add.end() || cost < ait->second.cost)
                {
                    Best b;
                    b.cost = cost;
                    b.nextHop = nit->second.first;
                    b.port = nit->second.second;
                    add[p.subnet] = b;
                }
            }
        }
    }

    route6.erase(std::remove_if(route6.begin(), route6.end(),
                 [](const Ipv6Route &r) { return r.ospf6; }),
                 route6.end());

    for(const auto &kv : add)
    {
        Ipv6Route r(kv.first, kv.second.nextHop, false, kv.second.port);
        r.ospf6 = true;
        route6.push_back(r);
    }
}

void Router::Ospf6LinkChange(Port *port, bool up)
{
    if(!ospf6Enabled || !port)
        return;

    Ospf6Interface *ifc = Ospf6IfcForPort(port);
    if(!ifc)
        return;

    if(!up)
    {
        ifc->state = OspfIfDown;
        ifc->dr = Ipv4::Any();
        ifc->bdr = Ipv4::Any();
        ifc->neighbors.clear();
    }
    else if(port->hasIp6)
    {
        ifc->state = OspfIfWaiting;
        Ospf6Elect(*ifc);
        Ospf6SendHello(port);
    }

    Ospf6Originate();
    Ospf6Converge();
}
