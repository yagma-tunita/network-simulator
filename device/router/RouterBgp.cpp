#include "../Router.hpp"
#include "../Port.hpp"
#include "../../link/Link.hpp"
#include "../../core/TcpSegment.hpp"
#include "../../engine/Clock.hpp"
#include "../../engine/Scheduler.hpp"
#include "../../engine/Event.hpp"
#include <memory>
#include <algorithm>
#include <cstddef>
#include <vector>
#include <map>
#include <set>

namespace
{
    struct BgpKeepaliveEvent : Event
    {
        Router *router;
        Router::BgpSession *session;
        uint64_t routerGen;
        uint64_t keepGen;

        BgpKeepaliveEvent(Router *r, Router::BgpSession *s,
                          uint64_t rg, uint64_t kg)
            : router(r), session(s), routerGen(rg), keepGen(kg) {}

        void Execute(Engine &) override
        {
            if(router->bgpGen != routerGen)
                return;
            router->BgpKeepaliveTick(*session, keepGen);
        }
        const char *Name() const override { return "bgp-keepalive"; }
    };

    struct BgpReconnectEvent : Event
    {
        Router *router;
        Router::BgpSession *session;
        uint64_t routerGen;
        uint64_t reconnectGen;

        BgpReconnectEvent(Router *r, Router::BgpSession *s,
                          uint64_t rg, uint64_t cg)
            : router(r), session(s), routerGen(rg), reconnectGen(cg) {}

        void Execute(Engine &) override
        {
            if(router->bgpGen != routerGen)
                return;
            router->BgpReconnectTick(*session, reconnectGen);
        }
        const char *Name() const override { return "bgp-reconnect"; }
    };
}

void Router::BgpStart()
{
    BgpStop();
    if(!bgpEnabled)
        return;
    if(bgpRouterId == Ipv4::Any())
        bgpRouterId = Ipv4(ComputeOspfRouterId());

    for(Port *p : portList)
    {
        if(!p->hasIp)
            continue;
        bgpSessions.emplace_back();
        BgpSession &s = bgpSessions.back();
        s.listener = true;
        s.localIp = p->ip;
        BgpSetupSession(s);
        s.conn.Listen(p->ip, 179);
    }

    for(const auto &kv : bgpNeighbors)
    {
        Ipv4 peer = kv.first;
        auto shut = bgpShutdown.find(peer);
        if(shut != bgpShutdown.end() && shut->second)
            continue;
        const Route *r = FindRoute(peer);
        if(!r)
            continue;
        Ipv4 nextHop = r->direct ? peer : r->nextHop;
        Port *egress = PortForNextHop(nextHop);
        if(!egress || egress->ip.value >= peer.value)
            continue;

        bgpSessions.emplace_back();
        BgpSession &s = bgpSessions.back();
        s.listener = false;
        s.localIp = egress->ip;
        s.peerIp = peer;
        s.remoteAs = kv.second;
        BgpSetupSession(s);
        s.conn.OpenActive(egress->ip, 179, peer, 179);
    }
    BgpSelect();
}

void Router::BgpStop()
{
    ++bgpGen;
    for(BgpSession &s : bgpSessions)
        s.conn.Abort();
    bgpSessions.clear();
    routeTable.erase(std::remove_if(routeTable.begin(), routeTable.end(),
                     [](const Route &r) { return r.bgp; }),
                     routeTable.end());
    route6.erase(std::remove_if(route6.begin(), route6.end(),
                 [](const Ipv6Route &r) { return r.bgp6; }),
                 route6.end());
    bgp6Paths.clear();
    bgp6Rib.clear();
    MarkRoutesDirty();
}

void Router::BgpScheduleKeepalive(BgpSession &s)
{
    if(!scheduler || !bgpEnabled)
        return;
    uint64_t gen = ++s.keepGen;
    scheduler->ScheduleAfter(Seconds(30),
        std::make_unique<BgpKeepaliveEvent>(this, &s, bgpGen, gen));
}

void Router::BgpKeepaliveTick(BgpSession &s, uint64_t gen)
{
    if(!bgpEnabled || gen != s.keepGen)
        return;
    if(s.state == 0)
        return;

    uint64_t now = clock ? clock->Now() : 0;
    if(now - s.lastRx > Seconds(90))
    {
        s.state = 0;
        s.conn.Abort();
        BgpWithdrawPeer(s.peerIp);
        BgpScheduleReconnect(s);
        return;
    }

    if(s.state == 3)
    {
        BgpMessage keep;
        keep.type = BgpMessage::Keepalive;
        BgpSend(s, keep);
    }
    BgpScheduleKeepalive(s);
}

void Router::BgpScheduleReconnect(BgpSession &s)
{
    if(!scheduler || !bgpEnabled)
        return;
    uint64_t gen = ++s.reconnectGen;
    scheduler->ScheduleAfter(Seconds(30),
        std::make_unique<BgpReconnectEvent>(this, &s, bgpGen, gen));
}

void Router::BgpReconnectTick(BgpSession &s, uint64_t gen)
{
    if(!bgpEnabled || gen != s.reconnectGen || s.state != 0)
        return;
    s.rx.clear();
    s.sentUpdates = false;
    s.sentPrefixes.clear();
    if(s.listener)
        s.conn.Listen(s.localIp, 179);
    else
        s.conn.OpenActive(s.localIp, 179, s.peerIp, 179);
}

void Router::BgpSetupSession(BgpSession &s)
{
    s.conn.SetScheduler(scheduler);
    s.lastRx = clock ? clock->Now() : 0;
    s.conn.out = [this, &s](const TcpSegment &seg) {
        SendBgpTcpSegment(s.conn, seg);
    };
    s.conn.onConnected = [this, &s]() { BgpOnConnected(s); };
    s.conn.onData = [this, &s](const std::vector<uint8_t> &data) {
        BgpOnData(s, data);
    };
    s.conn.onReset = [this, &s]() {
        s.state = 0;
        s.rx.clear();
        s.sentUpdates = false;
        s.sentPrefixes.clear();
        if(!(s.peerIp == Ipv4::Any()))
            BgpWithdrawPeer(s.peerIp);
        BgpScheduleReconnect(s);
    };
}

void Router::BgpSend(BgpSession &s, const BgpMessage &msg)
{
    s.conn.SendData(msg.ToBytes());
}

void Router::BgpRefreshAdvertisements()
{
    if(!bgpEnabled)
        return;
    for(BgpSession &s : bgpSessions)
        if(s.state == 3)
            BgpRefreshSession(s);
}

void Router::BgpRefreshSession(BgpSession &s)
{
    if(!bgpEnabled || s.state < 3)
        return;

    struct Adv
    {
        BgpPath path;
        bool local = false;
    };

    auto outAllows = [&](const Ipv4Subnet &prefix) {
        auto fit = bgpOutFilters.find(s.peerIp);
        return fit == bgpOutFilters.end() ||
               BgpFilterAllows(fit->second, prefix);
    };

    std::map<Ipv4Subnet, Adv> desired;
    bool targetIbgp = s.remoteAs == bgpLocalAs;
    bool ebgp = !targetIbgp;
    bool targetClient = targetIbgp && bgpReflector &&
                        bgpRrClients.find(s.peerIp) != bgpRrClients.end() &&
                        bgpRrClients.at(s.peerIp);

    auto addCommunity = [](std::vector<uint32_t> &list, uint32_t c) {
        if(std::find(list.begin(), list.end(), c) == list.end())
            list.push_back(c);
    };
    auto hasCommunity = [](const std::vector<uint32_t> &list, uint32_t c) {
        return std::find(list.begin(), list.end(), c) != list.end();
    };
    auto blocked = [&](const std::vector<uint32_t> &list) {
        if(hasCommunity(list, kBgpNoAdvertise))
            return true;
        if(ebgp && (hasCommunity(list, kBgpNoExport) ||
                    hasCommunity(list, kBgpNoExportSubconfed)))
            return true;
        return false;
    };
    for(const BgpSelected &sel : bgpRib)
    {
        if(sel.peer == s.peerIp)
            continue;
        if(std::find(sel.asPath.begin(), sel.asPath.end(), bgpLocalAs) !=
           sel.asPath.end())
            continue;
        if(targetIbgp && !sel.ebgp)
        {
            if(!bgpReflector)
                continue;
            auto cit = bgpRrClients.find(sel.peer);
            bool sourceClient = cit != bgpRrClients.end() && cit->second;
            if(!sourceClient && !targetClient)
                continue;
        }
        if(!outAllows(sel.prefix))
            continue;

        Adv a;
        a.path.prefix = sel.prefix;
        a.path.nextHop = sel.nextHop;
        a.path.peer = sel.peer;
        a.path.asPath = sel.asPath;
        a.path.ebgp = sel.ebgp;
        a.path.communities = sel.communities;
        a.path.extCommunities = sel.extCommunities;
        auto cfit = bgpCommunitiesOut.find(sel.prefix);
        if(cfit != bgpCommunitiesOut.end())
            for(uint32_t c : cfit->second)
                addCommunity(a.path.communities, c);
        auto xfit = bgpExtCommunitiesOut.find(sel.prefix);
        if(xfit != bgpExtCommunitiesOut.end())
            a.path.extCommunities.insert(a.path.extCommunities.end(),
                                         xfit->second.begin(),
                                         xfit->second.end());
        if(blocked(a.path.communities))
            continue;

        if(targetIbgp && bgpReflector && bgpRouterId.value != 0)
        {
            if(sel.ebgp)
            {
                a.path.hasOriginator = true;
                a.path.originatorId = bgpRouterId;
            }
            else
            {
                a.path.hasOriginator = true;
                a.path.originatorId = sel.hasOriginator
                    ? sel.originatorId : Ipv4(sel.peer.value);
            }
            if(sel.hasOriginator && sel.originatorId == bgpRouterId)
                continue;
            a.path.clusterList = sel.clusterList;
            uint32_t clusterId = bgpRouterId.value;
            if(std::find(a.path.clusterList.begin(), a.path.clusterList.end(),
                         clusterId) != a.path.clusterList.end())
                continue;
            a.path.clusterList.push_back(clusterId);
        }
        desired[sel.prefix] = a;
    }

    for(const Ipv4Subnet &prefix : bgpNetworks)
    {
        if(!outAllows(prefix))
            continue;
        Adv a;
        a.local = true;
        a.path.prefix = prefix;
        a.path.nextHop = s.conn.localIp;
        a.path.asPath = { bgpLocalAs };
        auto cfit = bgpCommunitiesOut.find(prefix);
        if(cfit != bgpCommunitiesOut.end())
            a.path.communities = cfit->second;
        auto xfit = bgpExtCommunitiesOut.find(prefix);
        if(xfit != bgpExtCommunitiesOut.end())
            a.path.extCommunities = xfit->second;
        if(blocked(a.path.communities))
            continue;
        desired[prefix] = a;
    }

    for(const BgpAggregate &agg : bgpAggregates)
    {
        if(!outAllows(agg.prefix))
            continue;
        bool contributes = false;
        for(auto it = desired.begin(); it != desired.end();)
        {
            if(it->first == agg.prefix)
            {
                contributes = true;
                ++it;
            }
            else if(it->first.prefix > agg.prefix.prefix &&
                    agg.prefix.Contains(it->first.network))
            {
                contributes = true;
                if(agg.summaryOnly)
                    it = desired.erase(it);
                else
                    ++it;
            }
            else
                ++it;
        }
        if(!contributes)
            continue;

        Adv a;
        a.local = true;
        a.path.prefix = agg.prefix;
        a.path.nextHop = s.conn.localIp;
        a.path.asPath = { bgpLocalAs };
        auto cfit = bgpCommunitiesOut.find(agg.prefix);
        if(cfit != bgpCommunitiesOut.end())
            a.path.communities = cfit->second;
        auto xfit = bgpExtCommunitiesOut.find(agg.prefix);
        if(xfit != bgpExtCommunitiesOut.end())
            a.path.extCommunities = xfit->second;
        if(blocked(a.path.communities))
            continue;
        desired[agg.prefix] = a;
    }

    std::set<Ipv4Subnet> now;
    for(const auto &kv : desired)
    {
        const Adv &a = kv.second;
        BgpMessage u;
        u.type = BgpMessage::Update;
        u.origin = 0;
        if(ebgp)
            u.asPath.push_back(bgpLocalAs);
        if(!a.local)
            u.asPath.insert(u.asPath.end(), a.path.asPath.begin(),
                            a.path.asPath.end());
        if(ebgp)
        {
            auto pit = bgpPrependOut.find(a.path.prefix);
            if(pit != bgpPrependOut.end())
                for(uint8_t i = 0; i < pit->second; ++i)
                    u.asPath.push_back(bgpLocalAs);
        }
        u.nextHop = s.conn.localIp;
        auto mit = bgpMedOut.find(a.path.prefix);
        if(mit != bgpMedOut.end())
        {
            u.hasMed = true;
            u.med = mit->second;
        }
        auto cit = bgpCommunitiesOut.find(a.path.prefix);
        if(cit != bgpCommunitiesOut.end() && a.local)
            u.communities = cit->second;
        else
            u.communities = a.path.communities;
        u.extCommunities = a.path.extCommunities;
        if(!ebgp)
        {
            u.hasOriginatorId = a.path.hasOriginator;
            u.originatorId = a.path.originatorId;
            u.clusterList = a.path.clusterList;
        }
        u.nlri.push_back(a.path.prefix);
        BgpSend(s, u);
        now.insert(a.path.prefix);
    }

    for(const Ipv4Subnet &prefix : s.sentPrefixes)
        if(now.find(prefix) == now.end())
        {
            BgpMessage w;
            w.type = BgpMessage::Update;
            w.withdrawn.push_back(prefix);
            BgpSend(s, w);
        }
    s.sentPrefixes = now;

    Port *localPort = nullptr;
    for(Port *p : portList)
        if(p->hasIp && p->ip == s.conn.localIp)
        {
            localPort = p;
            break;
        }
    if(!localPort || !localPort->hasIp6)
        return;
    Ipv6 local6 = localPort->ip6;

    struct Adv6
    {
        Bgp6Path path;
        bool local = false;
    };
    std::map<Ipv6Subnet, Adv6> desired6;
    for(const Bgp6Selected &sel : bgp6Rib)
    {
        if(sel.peer == s.peerIp)
            continue;
        if(std::find(sel.asPath.begin(), sel.asPath.end(), bgpLocalAs) !=
           sel.asPath.end())
            continue;
        Adv6 a;
        a.path.prefix = sel.prefix;
        a.path.nextHop = sel.nextHop;
        a.path.peer = sel.peer;
        a.path.asPath = sel.asPath;
        a.path.ebgp = sel.ebgp;
        desired6[sel.prefix] = a;
    }
    for(const Ipv6Subnet &prefix : bgp6Networks)
    {
        Adv6 a;
        a.local = true;
        a.path.prefix = prefix;
        a.path.asPath = { bgpLocalAs };
        desired6[prefix] = a;
    }

    std::set<Ipv6Subnet> now6;
    for(const auto &kv : desired6)
    {
        const Adv6 &a = kv.second;
        BgpMessage u;
        u.type = BgpMessage::Update;
        u.origin = 0;
        if(ebgp)
            u.asPath.push_back(bgpLocalAs);
        if(!a.local)
            u.asPath.insert(u.asPath.end(), a.path.asPath.begin(),
                            a.path.asPath.end());
        u.nextHop6 = local6;
        u.nlri6.push_back(a.path.prefix);
        BgpSend(s, u);
        now6.insert(a.path.prefix);
    }

    for(const Ipv6Subnet &prefix : s.sentPrefixes6)
        if(now6.find(prefix) == now6.end())
        {
            BgpMessage w;
            w.type = BgpMessage::Update;
            w.withdrawn6.push_back(prefix);
            BgpSend(s, w);
        }
    s.sentPrefixes6 = now6;
}

void Router::BgpOnConnected(BgpSession &s)
{
    if(s.listener)
    {
        auto it = bgpNeighbors.find(s.conn.remoteIp);
        if(it == bgpNeighbors.end())
        {
            s.conn.Abort();
            s.state = 0;
            BgpScheduleReconnect(s);
            return;
        }
        auto shut = bgpShutdown.find(s.conn.remoteIp);
        if(shut != bgpShutdown.end() && shut->second)
        {
            s.conn.Abort();
            s.state = 0;
            BgpScheduleReconnect(s);
            return;
        }
        s.peerIp = s.conn.remoteIp;
        s.remoteAs = it->second;
    }

    s.lastRx = clock ? clock->Now() : 0;
    s.state = 1;
    s.sentPrefixes.clear();
    BgpMessage open;
    open.type = BgpMessage::Open;
    open.version = 4;
    open.myAs = bgpLocalAs;
    open.holdTime = 90;
    open.bgpId = bgpRouterId;
    BgpSend(s, open);
    BgpScheduleKeepalive(s);
}

void Router::BgpOnData(BgpSession &s, const std::vector<uint8_t> &data)
{
    s.lastRx = clock ? clock->Now() : 0;
    s.rx.insert(s.rx.end(), data.begin(), data.end());
    while(s.rx.size() >= BgpMessage::kHeaderSize)
    {
        uint16_t length = uint16_t((uint16_t(s.rx[16]) << 8) | s.rx[17]);
        if(length < BgpMessage::kHeaderSize || length > BgpMessage::kMaxLength)
        {
            s.conn.Abort();
            s.state = 0;
            return;
        }
        if(s.rx.size() < length)
            return;
        std::vector<uint8_t> frame(s.rx.begin(),
                                   s.rx.begin() + std::ptrdiff_t(length));
        s.rx.erase(s.rx.begin(), s.rx.begin() + std::ptrdiff_t(length));
        BgpMessage msg;
        if(!BgpMessage::TryFromBytes(frame, msg))
        {
            s.conn.Abort();
            s.state = 0;
            return;
        }
        BgpHandle(s, msg);
    }
}

void Router::BgpHandle(BgpSession &s, const BgpMessage &msg)
{
    if(msg.type == BgpMessage::Open)
    {
        if(msg.version != 4 ||
           (s.remoteAs != 0 && msg.myAs != s.remoteAs))
        {
            s.conn.Abort();
            s.state = 0;
            return;
        }
        s.state = 2;
        BgpMessage keep;
        keep.type = BgpMessage::Keepalive;
        BgpSend(s, keep);
        return;
    }

    if(msg.type == BgpMessage::Keepalive)
    {
        if(s.state < 1)
            return;
        bool first = s.state < 3;
        s.state = 3;
        if(!first || s.sentUpdates)
            return;
        s.sentUpdates = true;
        BgpRefreshSession(s);
        return;
    }

    if(msg.type == BgpMessage::Update)
    {
        bool ibgp = s.remoteAs == bgpLocalAs;
        if(ibgp && bgpRouterId.value != 0)
        {
            if(msg.hasOriginatorId && msg.originatorId == bgpRouterId)
                return;
            if(std::find(msg.clusterList.begin(), msg.clusterList.end(),
                         bgpRouterId.value) != msg.clusterList.end())
                return;
        }
        for(const Ipv4Subnet &prefix : msg.withdrawn)
            BgpWithdraw(s.peerIp, prefix);
        for(const Ipv4Subnet &prefix : msg.nlri)
        {
            if(std::find(msg.asPath.begin(), msg.asPath.end(), bgpLocalAs) !=
               msg.asPath.end())
                continue;
            auto fit = bgpInFilters.find(s.peerIp);
            if(fit != bgpInFilters.end() &&
               !BgpFilterAllows(fit->second, prefix))
                continue;
            auto ait = bgpInAsFilters.find(s.peerIp);
            if(ait != bgpInAsFilters.end() &&
               !BgpAsFilterAllows(ait->second, msg.asPath))
                continue;
            auto cfit = bgpCommunityFilters.find(s.peerIp);
            if(cfit != bgpCommunityFilters.end() &&
               !BgpCommunityFilterAllows(cfit->second, msg.communities))
                continue;
            auto xfit = bgpExtFilters.find(s.peerIp);
            if(xfit != bgpExtFilters.end() &&
               !BgpExtFilterAllows(xfit->second, msg.extCommunities))
                continue;
            auto mitLimit = bgpMaxPrefix.find(s.peerIp);
            if(mitLimit != bgpMaxPrefix.end() && mitLimit->second > 0)
            {
                std::size_t count = 0;
                bool exists = false;
                for(const BgpPath &p : bgpPaths)
                    if(p.peer == s.peerIp)
                    {
                        ++count;
                        if(p.prefix == prefix)
                            exists = true;
                    }
                if(!exists && count >= mitLimit->second)
                    continue;
            }
            BgpPath p;
            p.prefix = prefix;
            p.peer = s.peerIp;
            p.nextHop = msg.nextHop == Ipv4::Any() ? s.peerIp : msg.nextHop;
            p.asPath = msg.asPath;
            p.receivedLocalPref = msg.hasLocalPref ? msg.localPref : 100;
            auto pit = bgpLocalPrefIn.find(s.peerIp);
            p.localPref = pit != bgpLocalPrefIn.end()
                ? pit->second : p.receivedLocalPref;
            p.med = msg.hasMed ? msg.med : 0;
            p.origin = msg.origin;
            p.routerId = s.peerIp;
            p.ebgp = s.remoteAs != bgpLocalAs;
            p.communities = msg.communities;
            p.extCommunities = msg.extCommunities;
            if(ibgp)
            {
                p.hasOriginator = msg.hasOriginatorId;
                p.originatorId = msg.originatorId;
                p.clusterList = msg.clusterList;
            }
            BgpAddPath(p);
        }
        for(const Ipv6Subnet &prefix : msg.withdrawn6)
            BgpWithdraw6(s.peerIp, prefix);
        for(const Ipv6Subnet &prefix : msg.nlri6)
        {
            if(std::find(msg.asPath.begin(), msg.asPath.end(), bgpLocalAs) !=
               msg.asPath.end())
                continue;
            Bgp6Path p;
            p.prefix = prefix;
            p.peer = s.peerIp;
            p.nextHop = msg.nextHop6;
            p.asPath = msg.asPath;
            p.receivedLocalPref = msg.hasLocalPref ? msg.localPref : 100;
            auto pit = bgpLocalPrefIn.find(s.peerIp);
            p.localPref = pit != bgpLocalPrefIn.end()
                ? pit->second : p.receivedLocalPref;
            p.med = msg.hasMed ? msg.med : 0;
            p.origin = msg.origin;
            p.routerId = s.peerIp;
            p.ebgp = s.remoteAs != bgpLocalAs;
            BgpAddPath6(p);
        }
        return;
    }

    if(msg.type == BgpMessage::Notification)
    {
        s.conn.Abort();
        s.state = 0;
        BgpWithdrawPeer(s.peerIp);
        BgpScheduleReconnect(s);
    }
}

void Router::SendBgpTcpSegment(TcpConnection &conn, const TcpSegment &seg)
{
    const Route *r = FindRoute(conn.remoteIp);
    if(!r)
        return;
    Ipv4 nextHop = r->direct ? conn.remoteIp : r->nextHop;
    Port *egress = PortForNextHop(nextHop);
    if(!egress)
        return;

    Mac dstMac;
    if(!arp.Lookup(nextHop, dstMac))
    {
        arp.SendArpRequest(nextHop, egress);
        return;
    }

    std::vector<uint8_t> bytes = seg.ToBytes(conn.localIp, conn.remoteIp);
    IpPacket pkt(conn.localIp, conn.remoteIp, IpPacket::kTcp, bytes);
    pkt.ttl = 64;
    egress->Send(std::make_shared<const EthernetFrame>(
        dstMac, egress->mac, EthernetFrame::kIPv4, pkt.ToBytes()));
}

void Router::HandleBgpTcp(Port *port, const IpPacket &pkt, const Mac &srcMac)
{
    (void)port;
    (void)srcMac;
    TcpSegment seg;
    if(!TcpSegment::TryFromBytes(pkt.payload, seg, pkt.srcIp, pkt.dstIp))
        return;

    for(BgpSession &s : bgpSessions)
    {
        TcpConnection &c = s.conn;
        bool match;
        if(s.listener)
            match = c.localIp == pkt.dstIp && c.localPort == seg.dstPort &&
                    (c.state == TcpConnection::Listening ||
                     (c.remoteIp == pkt.srcIp &&
                      c.remotePort == seg.srcPort));
        else
            match = c.state != TcpConnection::Closed &&
                    c.localPort == seg.dstPort &&
                    c.remoteIp == pkt.srcIp &&
                    c.remotePort == seg.srcPort;
        if(match)
        {
            c.OnSegment(seg, pkt.srcIp, pkt.ecn);
            return;
        }
    }
}

