#include "../Router.hpp"
#include "../Port.hpp"
#include "../../core/Pim6Message.hpp"
#include "../../core/Icmpv6Message.hpp"
#include "../../core/Ipv6Packet.hpp"
#include "../../core/Ipv6Subnet.hpp"
#include "../../core/EthernetFrame.hpp"
#include "../../link/Link.hpp"
#include "../../engine/Clock.hpp"
#include "../../engine/Scheduler.hpp"
#include "../../engine/Event.hpp"
#include <memory>
#include <algorithm>

namespace
{
    struct Pim6TickEvent : Event
    {
        Router *router;
        uint64_t gen;
        Pim6TickEvent(Router *r, uint64_t g) : router(r), gen(g) {}
        void Execute(Engine &) override { router->Pim6Tick(gen); }
        const char *Name() const override { return "pim6-tick"; }
    };

    Mac Pim6MulticastMac(const Ipv6 &ip)
    {
        return Mac(0x33, 0x33, ip.bytes[12], ip.bytes[13],
                   ip.bytes[14], ip.bytes[15]);
    }

    uint32_t Pim6RpHash(const Ipv6 &group, const Ipv6 &rp)
    {
        uint32_t h = 0;
        for(int i = 0; i < 16; ++i)
            h = (h * 33u) ^ uint32_t(group.bytes[i] ^ rp.bytes[i]);
        return h;
    }
}

bool Router::Pim6IsRp() const
{
    if(!pim6Enabled)
        return false;
    if(!pim6Rp.IsAny())
        return IsMyIp6(pim6Rp);
    for(const Pim6RpAdv &a : pim6RpSet)
        if(IsMyIp6(a.rp))
            return true;
    return false;
}

Ipv6 Router::Pim6ActiveRp() const
{
    if(!pim6Rp.IsAny())
        return pim6Rp;
    Ipv6 best;
    int bestPri = -1;
    for(const Pim6RpAdv &a : pim6RpSet)
    {
        if(a.priority > bestPri ||
           (a.priority == bestPri && best < a.rp))
        {
            best = a.rp;
            bestPri = a.priority;
        }
    }
    return best;
}

Ipv6 Router::Pim6RpForGroup(const Ipv6 &group) const
{
    if(!pim6Rp.IsAny())
        return pim6Rp;
    const Pim6RpAdv *best = nullptr;
    for(const Pim6RpAdv &a : pim6RpSet)
    {
        if(!Ipv6Subnet(a.group, a.prefixLen).Contains(group))
            continue;
        if(!best || a.prefixLen > best->prefixLen)
        {
            best = &a;
            continue;
        }
        if(a.prefixLen < best->prefixLen)
            continue;
        if(a.priority > best->priority)
        {
            best = &a;
            continue;
        }
        if(a.priority < best->priority)
            continue;
        uint32_t ha = Pim6RpHash(group, a.rp);
        uint32_t hb = Pim6RpHash(group, best->rp);
        if(ha < hb || (ha == hb && a.rp < best->rp))
            best = &a;
    }
    return best ? best->rp : Ipv6();
}

bool Router::Pim6IsRpForGroup(const Ipv6 &group) const
{
    Ipv6 rp = Pim6RpForGroup(group);
    return pim6Enabled && !rp.IsAny() && IsMyIp6(rp);
}

void Router::Pim6AddCrp(const Pim6RpAdv &adv)
{
    bool found = false;
    for(Pim6RpAdv &a : pim6LocalRp)
        if(a.rp == adv.rp && a.group == adv.group &&
           a.prefixLen == adv.prefixLen)
        {
            a.priority = adv.priority;
            found = true;
            break;
        }
    if(!found)
        pim6LocalRp.push_back(adv);
    if(pim6Bsr.IsAny())
    {
        SendPim6Bootstrap();
        return;
    }
    if(IsMyIp6(pim6Bsr))
    {
        SendPim6Bootstrap();
        return;
    }
    Pim6Message msg;
    msg.type = Pim6Message::kCandidateRp;
    msg.upstream = adv.rp;
    msg.action = adv.priority;
    msg.group = adv.group;
    msg.payload = { adv.prefixLen };
    SendPim6(pim6Bsr, msg, 1);
}

void Router::SetPim6(bool on, const Ipv6 &rp)
{
    pim6Enabled = on;
    pim6Rp = rp;
    pim6OutPorts.clear();
    pim6Joined.clear();
    pim6Neighbors.clear();
    if(!on)
        return;

    Pim6Message hello;
    hello.type = Pim6Message::kHello;
    hello.payload = { pim6DrPriority };
    Ipv6 allPim("ff02::d");
    for(Port *p : portList)
    {
        if(!p->hasIp6)
            continue;
        Ipv6Packet ip(p->ip6, allPim, IpPacket::kPim,
                        hello.ToBytes(&p->ip6, &allPim));
        ip.hopLimit = 1;
        p->Send(std::make_shared<const EthernetFrame>(
            Pim6MulticastMac(allPim), p->mac, EthernetFrame::kIPv6,
            ip.ToBytes()));
    }
    if(scheduler)
    {
        uint64_t gen = ++pim6Gen;
        scheduler->ScheduleAfter(60,
            std::make_unique<Pim6TickEvent>(this, gen));
    }
}

void Router::Pim6Tick(uint64_t gen)
{
    if(gen != pim6Gen)
        return;
    uint64_t now = clock ? clock->Now() : 0;
    for(auto it = pim6Expiry.begin(); it != pim6Expiry.end();)
    {
        if(it->second <= now)
        {
            auto pit = pim6OutPorts.find(it->first.first);
            if(pit != pim6OutPorts.end())
            {
                pit->second.erase(it->first.second);
                if(pit->second.empty())
                    pim6OutPorts.erase(pit);
            }
            it = pim6Expiry.erase(it);
        }
        else
            ++it;
    }
    for(auto it = pim6SgExpiry.begin(); it != pim6SgExpiry.end();)
    {
        if(it->second <= now)
            it = pim6SgExpiry.erase(it);
        else
            ++it;
    }
    for(auto &kv : pim6Nbrs)
        kv.second.erase(std::remove_if(kv.second.begin(), kv.second.end(),
            [&](const Pim6Nbr &n) { return n.expires <= now; }),
            kv.second.end());
    for(Port *p : portList)
    {
        if(!p->hasIp6)
            continue;
        Ipv6 winner = p->ip6;
        uint8_t bestPri = pim6DrPriority;
        for(const Pim6Nbr &n : pim6Nbrs[p])
            if(n.priority > bestPri ||
               (n.priority == bestPri && winner < n.ip))
            {
                winner = n.ip;
                bestPri = n.priority;
            }
        pim6Dr[p] = winner;
    }
    pim6Joined.clear();
    for(const auto &kv : pim6OutPorts)
        if(!Pim6IsRpForGroup(kv.first))
            SendPim6JoinUpstream(kv.first);
    for(const auto &sg : pim6RegStopped)
        SendPim6NullRegister(sg.second, sg.first);
    SendPim6LocalCrps();
    if(scheduler)
    {
        uint64_t next = ++pim6Gen;
        scheduler->ScheduleAfter(60,
            std::make_unique<Pim6TickEvent>(this, next));
    }
}

void Router::SendPim6Assert(Port *port, const Ipv6 &group,
                            const Ipv6 &source)
{
    if(!port || !port->hasIp6)
        return;
    Pim6Message msg;
    msg.type = Pim6Message::kAssert;
    msg.group = group;
    msg.source = source;
    msg.payload = { 0, 0, 0, 0 };
    Ipv6 allPim("ff02::d");
    Ipv6Packet ip(port->ip6, allPim, IpPacket::kPim,
                  msg.ToBytes(&port->ip6, &allPim));
    ip.hopLimit = 1;
    port->Send(std::make_shared<const EthernetFrame>(
        Pim6MulticastMac(allPim), port->mac, EthernetFrame::kIPv6,
        ip.ToBytes()));
}

void Router::SendPim6Bootstrap()
{
    if(!pim6Enabled || !pim6BsrCandidate)
        return;
    Ipv6 bsr;
    for(Port *p : portList)
        if(p->hasIp6) { bsr = p->ip6; break; }
    pim6Bsr = bsr;
    pim6LearnedBsrPriority = pim6BsrPriority;
    pim6RpSet = pim6LocalRp;

    std::vector<uint8_t> payload;
    for(uint8_t b : bsr.bytes)
        payload.push_back(b);
    payload.push_back(pim6BsrPriority);
    payload.push_back(uint8_t(pim6LocalRp.size()));
    for(const Pim6RpAdv &a : pim6LocalRp)
    {
        for(uint8_t b : a.rp.bytes)
            payload.push_back(b);
        payload.push_back(a.priority);
        for(uint8_t b : a.group.bytes)
            payload.push_back(b);
        payload.push_back(a.prefixLen);
    }

    Pim6Message msg;
    msg.type = 4;
    msg.payload = payload;
    Ipv6 allPim("ff02::d");
    ++pim6Bootstraps;
    for(Port *p : portList)
    {
        if(!p->hasIp6)
            continue;
        Ipv6Packet out(p->ip6, allPim, IpPacket::kPim,
                       msg.ToBytes(&p->ip6, &allPim));
        out.hopLimit = 1;
        p->Send(std::make_shared<const EthernetFrame>(
            Pim6MulticastMac(allPim), p->mac, EthernetFrame::kIPv6,
            out.ToBytes()));
    }
}

void Router::SendPim6(const Ipv6 &dst, const Pim6Message &msg,
                      uint8_t hopLimit)
{
    const Ipv6Route *r = FindRoute6(dst);
    if(!r)
        return;
    Ipv6 next = r->direct ? dst : r->nextHop;
    Port *egress = r->port ? r->port : PortForIpv6NextHop(next);
    if(!egress || !egress->hasIp6)
        return;

    Ipv6Packet ip(egress->ip6, dst, IpPacket::kPim,
                   msg.ToBytes(&egress->ip6, &dst));
    ip.hopLimit = hopLimit;
    auto cit = nd6Cache.find(next);
    if(cit != nd6Cache.end())
    {
        egress->Send(std::make_shared<const EthernetFrame>(
            cit->second, egress->mac, EthernetFrame::kIPv6, ip.ToBytes()));
        return;
    }
    std::vector<Pending6> &q = pending6[next];
    if(q.size() < kMaxPendingPerDest)
    {
        Pending6 p;
        p.egress = egress;
        p.pkt = ip;
        p.enqueuedAt = clock ? clock->Now() : 0;
        q.push_back(p);
    }
    SendNs6(egress, next);
}

void Router::SendPim6JoinUpstream(const Ipv6 &group)
{
    if(!pim6Enabled || Pim6IsRpForGroup(group) || Pim6RpForGroup(group).IsAny())
        return;
    const Ipv6Route *r = FindRoute6(Pim6RpForGroup(group));
    if(!r)
        return;
    Ipv6 upstream = r->direct ? Pim6RpForGroup(group) : r->nextHop;
    if(pim6Joined.count({ group, upstream }))
        return;
    pim6Joined.insert({ group, upstream });

    Pim6Message msg;
    msg.type = Pim6Message::kJoinPrune;
    msg.action = 1;
    msg.group = group;
    msg.upstream = upstream;
    SendPim6(upstream, msg, 1);
}

void Router::SendPim6PruneUpstream(const Ipv6 &group)
{
    if(!pim6Enabled || Pim6IsRpForGroup(group) || Pim6RpForGroup(group).IsAny())
        return;
    const Ipv6Route *r = FindRoute6(Pim6RpForGroup(group));
    if(!r)
        return;
    Ipv6 upstream = r->direct ? Pim6RpForGroup(group) : r->nextHop;
    pim6Joined.erase({ group, upstream });

    Pim6Message msg;
    msg.type = Pim6Message::kJoinPrune;
    msg.action = 0;
    msg.group = group;
    msg.upstream = upstream;
    SendPim6(upstream, msg, 1);
}

void Router::SendPim6SourceJoin(const Ipv6 &group, const Ipv6 &source)
{
    if(!pim6Enabled || Pim6RpForGroup(group).IsAny())
        return;
    const Ipv6Route *r = FindRoute6(source);
    if(!r)
        return;
    Ipv6 upstream = r->direct ? source : r->nextHop;
    if(pim6SgJoined.count({ group, source }))
        return;
    pim6SgJoined.insert({ group, source });
    Pim6Message msg;
    msg.type = Pim6Message::kJoinPrune;
    msg.action = 1;
    msg.group = group;
    msg.source = source;
    msg.upstream = upstream;
    SendPim6(upstream, msg, 1);
}

void Router::SendPim6SourcePrune(const Ipv6 &group, const Ipv6 &source)
{
    if(!pim6Enabled || Pim6RpForGroup(group).IsAny())
        return;
    const Ipv6Route *r = FindRoute6(source);
    if(!r)
        return;
    Ipv6 upstream = r->direct ? source : r->nextHop;
    pim6SgJoined.erase({ group, source });
    Pim6Message msg;
    msg.type = Pim6Message::kJoinPrune;
    msg.action = 0;
    msg.group = group;
    msg.source = source;
    msg.upstream = upstream;
    SendPim6(upstream, msg, 1);
}

void Router::SendPim6RegisterStop(const Ipv6 &to, const Ipv6 &group,
                                  const Ipv6 &source)
{
    Pim6Message msg;
    msg.type = Pim6Message::kRegisterStop;
    msg.group = group;
    msg.source = source;
    SendPim6(to, msg, 1);
}

void Router::SendPim6Register(const Ipv6Packet &pkt)
{
    if(!pim6Enabled || Pim6IsRpForGroup(pkt.dstIp) ||
       Pim6RpForGroup(pkt.dstIp).IsAny())
        return;
    if(pim6RegStopped.count({ pkt.srcIp, pkt.dstIp }))
        return;

    Pim6Message msg;
    msg.type = Pim6Message::kRegister;
    msg.group = pkt.dstIp;
    msg.source = pkt.srcIp;
    msg.payload = pkt.ToBytes();
    ++pim6Registers;
    SendPim6(Pim6RpForGroup(pkt.dstIp), msg, 64);
}

void Router::SendPim6NullRegister(const Ipv6 &group, const Ipv6 &source)
{
    if(!pim6Enabled || Pim6RpForGroup(group).IsAny() ||
       IsMyIp6(Pim6RpForGroup(group)))
        return;
    Pim6Message msg;
    msg.type = Pim6Message::kRegister;
    msg.group = group;
    msg.source = source;
    SendPim6(Pim6RpForGroup(group), msg, 64);
}

void Router::SendPim6LocalCrps()
{
    if(!pim6Enabled || pim6LocalRp.empty() || pim6Bsr.IsAny())
        return;
    if(IsMyIp6(pim6Bsr))
        return;
    for(const Pim6RpAdv &adv : pim6LocalRp)
    {
        bool known = false;
        for(const Pim6RpAdv &a : pim6RpSet)
            if(a.rp == adv.rp && a.group == adv.group &&
               a.prefixLen == adv.prefixLen &&
               a.priority == adv.priority)
            {
                known = true;
                break;
            }
        if(known)
            continue;
        Pim6Message msg;
        msg.type = Pim6Message::kCandidateRp;
        msg.upstream = adv.rp;
        msg.action = adv.priority;
        msg.group = adv.group;
        msg.payload = { adv.prefixLen };
        SendPim6(pim6Bsr, msg, 1);
    }
}

void Router::HandlePim6(Port *ingress, const Ipv6Packet &pkt, const Mac &)
{
    if(!pim6Enabled)
        return;
    Pim6Message msg;
    if(!Pim6Message::TryFromBytes(pkt.payload, msg, &pkt.srcIp,
                                           &pkt.dstIp))
        return;

    if(msg.type == Pim6Message::kHello)
    {
        pim6Neighbors.insert(pkt.srcIp);
        return;
    }

    if(msg.type == 4)
    {
        if(msg.payload.size() < 18)
            return;
        Ipv6 bsr;
        for(std::size_t i = 0; i < 16; ++i)
            bsr.bytes[i] = msg.payload[i];
        uint8_t prio = msg.payload[16];
        uint8_t count = msg.payload[17];
        if(msg.payload.size() < 18 + std::size_t(count) * 34)
            return;
        std::vector<Pim6RpAdv> incoming;
        for(uint8_t i = 0; i < count; ++i)
        {
            std::size_t off = 18 + std::size_t(i) * 34;
            Pim6RpAdv adv;
            for(std::size_t j = 0; j < 16; ++j)
                adv.rp.bytes[j] = msg.payload[off + j];
            adv.priority = msg.payload[off + 16];
            for(std::size_t j = 0; j < 16; ++j)
                adv.group.bytes[j] = msg.payload[off + 17 + j];
            adv.prefixLen = msg.payload[off + 33];
            incoming.push_back(adv);
        }
        bool sameSet = incoming.size() == pim6RpSet.size();
        for(std::size_t i = 0; sameSet && i < incoming.size(); ++i)
            sameSet = incoming[i].rp == pim6RpSet[i].rp &&
                      incoming[i].priority == pim6RpSet[i].priority &&
                      incoming[i].group == pim6RpSet[i].group &&
                      incoming[i].prefixLen == pim6RpSet[i].prefixLen;
        bool better = pim6Bsr.IsAny() || prio > pim6LearnedBsrPriority ||
                      (prio == pim6LearnedBsrPriority && pim6Bsr < bsr);
        if(!better && (bsr != pim6Bsr ||
                       prio != pim6LearnedBsrPriority || sameSet))
            return;
        pim6Bsr = bsr;
        pim6LearnedBsrPriority = prio;
        pim6RpSet = incoming;
        SendPim6LocalCrps();
        for(const auto &kv : pim6OutPorts)
            if(!Pim6IsRpForGroup(kv.first))
                SendPim6JoinUpstream(kv.first);
        ++pim6BootstrapRx;
        Ipv6 allPim("ff02::d");
        for(Port *p : portList)
        {
            if(p == ingress || !p->hasIp6)
                continue;
            Ipv6Packet out(p->ip6, allPim, IpPacket::kPim,
                       msg.ToBytes(&p->ip6, &allPim));
            out.hopLimit = 1;
            p->Send(std::make_shared<const EthernetFrame>(
                Pim6MulticastMac(allPim), p->mac, EthernetFrame::kIPv6,
                out.ToBytes()));
        }
        return;
    }

    if(msg.type == Pim6Message::kCandidateRp)
    {
        if(msg.payload.empty() || !pim6BsrCandidate || !IsMyIp6(pim6Bsr))
            return;
        Pim6RpAdv adv;
        adv.rp = msg.upstream;
        adv.priority = msg.action;
        adv.group = msg.group;
        adv.prefixLen = msg.payload[0];
        bool found = false;
        for(Pim6RpAdv &a : pim6LocalRp)
            if(a.rp == adv.rp && a.group == adv.group &&
               a.prefixLen == adv.prefixLen)
            {
                a.priority = adv.priority;
                found = true;
                break;
            }
        if(!found)
            pim6LocalRp.push_back(adv);
        SendPim6Bootstrap();
        return;
    }

    if(msg.type == Pim6Message::kAssert)
    {
        if(msg.payload.size() < 4 || !ingress || !ingress->hasIp6)
            return;
        uint32_t metric = (uint32_t(msg.payload[0]) << 24) |
                          (uint32_t(msg.payload[1]) << 16) |
                          (uint32_t(msg.payload[2]) << 8) |
                          uint32_t(msg.payload[3]);
        const uint32_t myMetric = 0;
        bool lose = metric < myMetric ||
                    (metric == myMetric && ingress->ip6 < pkt.srcIp);
        pim6AssertLoser[{ msg.group, ingress }] = lose;
        return;
    }

    if(msg.type == Pim6Message::kRegister)
    {
        if(!Pim6IsRpForGroup(msg.group))
            return;
        ++pim6RegisterRx;
        Ipv6Packet inner;
        if(!Ipv6Packet::TryFromBytes(msg.payload, inner))
            return;
        if(pim6RegStopped.insert({ inner.srcIp, msg.group }).second)
        {
            SendPim6SourceJoin(msg.group, inner.srcIp);
            SendPim6RegisterStop(pkt.srcIp, msg.group, inner.srcIp);
        }
        if(inner.hopLimit <= 1)
            return;
        --inner.hopLimit;
        Ipv6 group = inner.dstIp;
        auto it = pim6OutPorts.find(group);
        if(it == pim6OutPorts.end())
            return;
        Mac mac = Pim6MulticastMac(group);
        for(Port *out : it->second)
            if(out && out != ingress)
                out->Send(std::make_shared<const EthernetFrame>(
                    mac, out->mac, EthernetFrame::kIPv6, inner.ToBytes()));
        return;
    }

    if(msg.type == Pim6Message::kRegisterStop)
    {
        ++pim6RegStops;
        pim6RegStopped.insert({ msg.source, msg.group });
        return;
    }

    if(msg.type == Pim6Message::kJoinPrune)
    {
        bool sourceSpecific = !msg.source.IsAny();
        auto &ports = sourceSpecific ? pim6SgOutPorts : pim6OutPorts;
        if(msg.action)
        {
            ++pim6Joins;
            ports[msg.group].insert(ingress);
            if(!Pim6IsRpForGroup(msg.group))
            {
                if(sourceSpecific)
                    SendPim6SourceJoin(msg.group, msg.source);
                else
                    SendPim6JoinUpstream(msg.group);
            }
        }
        else
        {
            ++pim6Prunes;
            auto it = ports.find(msg.group);
            if(it != ports.end())
            {
                it->second.erase(ingress);
                if(it->second.empty())
                {
                    ports.erase(it);
                    if(!Pim6IsRpForGroup(msg.group))
                    {
                        if(sourceSpecific)
                        {
                            pim6SgJoined.erase({ msg.group, msg.source });
                            SendPim6SourcePrune(msg.group, msg.source);
                        }
                        else
                            SendPim6PruneUpstream(msg.group);
                    }
                }
            }
        }
    }
}

void Router::HandlePim6Mld(Port *ingress, const Ipv6Packet &,
                           const Icmpv6Message &msg)
{
    if(!pim6Enabled)
        return;

    if(msg.type == 131 && msg.payload.size() >= 16)
    {
        Ipv6 group;
        for(std::size_t i = 0; i < 16; ++i)
            group.bytes[i] = msg.payload[i];
        auto dit = pim6Dr.find(ingress);
        if(dit != pim6Dr.end() && dit->second != ingress->ip6)
            return;
        pim6OutPorts[group].insert(ingress);
        pim6Expiry[{ group, ingress }] =
            (clock ? clock->Now() : 0) + 180;
        if(!Pim6IsRpForGroup(group))
            SendPim6JoinUpstream(group);
        return;
    }
    if(msg.type == 132 && msg.payload.size() >= 16)
    {
        Ipv6 group;
        for(std::size_t i = 0; i < 16; ++i)
            group.bytes[i] = msg.payload[i];
        auto it = pim6OutPorts.find(group);
        if(it != pim6OutPorts.end())
        {
            it->second.erase(ingress);
            if(it->second.empty())
            {
                pim6OutPorts.erase(it);
                if(!Pim6IsRpForGroup(group))
                    SendPim6PruneUpstream(group);
            }
        }
        return;
    }
    if(msg.type != 143)
        return;

    std::size_t off = 0;
    while(off + 20 <= msg.payload.size())
    {
        uint8_t recordType = msg.payload[off];
        uint8_t auxWords = msg.payload[off + 1];
        uint16_t sources = (uint16_t(msg.payload[off + 2]) << 8) |
                           msg.payload[off + 3];
        Ipv6 group;
        for(std::size_t i = 0; i < 16; ++i)
            group.bytes[i] = msg.payload[off + 4 + i];
        std::size_t recordLen = 20 + std::size_t(sources) * 16 +
                                std::size_t(auxWords) * 4;
        if(off + recordLen > msg.payload.size())
            return;
        if(recordType == 1 || recordType == 2 || recordType == 4)
        {
            pim6OutPorts[group].insert(ingress);
            if(!Pim6IsRpForGroup(group))
                SendPim6JoinUpstream(group);
        }
        else if(recordType == 3)
        {
            auto it = pim6OutPorts.find(group);
            if(it != pim6OutPorts.end())
            {
                it->second.erase(ingress);
                if(it->second.empty())
                {
                    pim6OutPorts.erase(it);
                    if(!Pim6IsRpForGroup(group))
                        SendPim6PruneUpstream(group);
                }
            }
        }
        off += recordLen;
    }
}
