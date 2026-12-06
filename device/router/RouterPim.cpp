#include "../Router.hpp"
#include "../Port.hpp"
#include "../../core/PimMessage.hpp"
#include "../../core/IgmpMessage.hpp"
#include "../../core/IpPacket.hpp"
#include "../../core/Ipv4Subnet.hpp"
#include "../../core/EthernetFrame.hpp"
#include "../../link/Link.hpp"
#include "../../engine/Clock.hpp"
#include "../../engine/Scheduler.hpp"
#include "../../engine/Event.hpp"
#include <memory>
#include <algorithm>

namespace
{
    struct PimTickEvent : Event
    {
        Router *router;
        uint64_t gen;
        PimTickEvent(Router *r, uint64_t g) : router(r), gen(g) {}
        void Execute(Engine &) override { router->PimTick(gen); }
        const char *Name() const override { return "pim-tick"; }
    };

    Mac PimMulticastMac(const Ipv4 &ip)
    {
        return Mac(0x01, 0x00, 0x5e,
                   uint8_t((ip.value >> 16) & 0x7F),
                   uint8_t((ip.value >> 8) & 0xFF),
                   uint8_t(ip.value & 0xFF));
    }

    uint32_t PimRpHash(uint32_t group, uint32_t rp)
    {
        uint32_t h = 0;
        for(int i = 0; i < 4; ++i)
        {
            uint8_t g = uint8_t(group >> (8 * i));
            uint8_t r = uint8_t(rp >> (8 * i));
            h = (h * 33u) ^ uint32_t(g ^ r);
        }
        return h;
    }
}

bool Router::PimIsRp() const
{
    if(!pimEnabled)
        return false;
    if(pimRp.value != 0)
        return IsMyIp(pimRp);
    for(const PimRpAdv &a : pimRpSet)
        if(IsMyIp(a.rp))
            return true;
    return false;
}

Ipv4 Router::PimActiveRp() const
{
    if(pimRp.value != 0)
        return pimRp;
    Ipv4 best;
    int bestPri = -1;
    for(const PimRpAdv &a : pimRpSet)
    {
        if(a.priority > bestPri || (a.priority == bestPri && best.value < a.rp.value))
        {
            best = a.rp;
            bestPri = a.priority;
        }
    }
    return best;
}

Ipv4 Router::PimRpForGroup(const Ipv4 &group) const
{
    if(pimRp.value != 0)
        return pimRp;
    const PimRpAdv *best = nullptr;
    for(const PimRpAdv &a : pimRpSet)
    {
        if(!Ipv4Subnet(a.group, a.prefixLen).Contains(group))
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
        uint32_t ha = PimRpHash(group.value, a.rp.value);
        uint32_t hb = PimRpHash(group.value, best->rp.value);
        if(ha < hb || (ha == hb && a.rp.value < best->rp.value))
            best = &a;
    }
    return best ? best->rp : Ipv4();
}

bool Router::PimIsRpForGroup(const Ipv4 &group) const
{
    Ipv4 rp = PimRpForGroup(group);
    return pimEnabled && rp.value != 0 && IsMyIp(rp);
}

void Router::PimAddCrp(const PimRpAdv &adv)
{
    bool found = false;
    for(PimRpAdv &a : pimLocalRp)
        if(a.rp == adv.rp && a.group == adv.group &&
           a.prefixLen == adv.prefixLen)
        {
            a.priority = adv.priority;
            found = true;
            break;
        }
    if(!found)
        pimLocalRp.push_back(adv);
    if(pimBsr.value == 0)
    {
        SendPimBootstrap();
        return;
    }
    if(IsMyIp(pimBsr))
    {
        SendPimBootstrap();
        return;
    }
    PimMessage msg;
    msg.type = PimMessage::kCandidateRp;
    msg.upstream = adv.rp;
    msg.action = adv.priority;
    msg.group = adv.group;
    msg.payload = { adv.prefixLen };
    SendPim(pimBsr, msg, 1);
}

void Router::SetPim(bool on, const Ipv4 &rp)
{
    pimEnabled = on;
    pimRp = rp;
    pimOutPorts.clear();
    pimJoined.clear();
    pimNeighbors.clear();
    if(!on)
        return;

    PimMessage hello;
    hello.type = PimMessage::kHello;
    hello.payload = { pimDrPriority };
    for(Port *p : portList)
    {
        if(!p->hasIp)
            continue;
        IpPacket ip(p->ip, Ipv4(0xE000000Du), IpPacket::kPim,
                    hello.ToBytes());
        ip.ttl = 1;
        p->Send(std::make_shared<const EthernetFrame>(
            PimMulticastMac(Ipv4(0xE000000Du)), p->mac,
            EthernetFrame::kIPv4, ip.ToBytes()));
    }
    if(scheduler)
    {
        uint64_t gen = ++pimGen;
        scheduler->ScheduleAfter(60,
            std::make_unique<PimTickEvent>(this, gen));
    }
}

void Router::PimTick(uint64_t gen)
{
    if(gen != pimGen)
        return;
    uint64_t now = clock ? clock->Now() : 0;
    for(auto it = pimExpiry.begin(); it != pimExpiry.end();)
    {
        if(it->second <= now)
        {
            auto pit = pimOutPorts.find(it->first.first);
            if(pit != pimOutPorts.end())
            {
                pit->second.erase(it->first.second);
                if(pit->second.empty())
                    pimOutPorts.erase(pit);
            }
            it = pimExpiry.erase(it);
        }
        else
            ++it;
    }
    for(auto it = pimSgExpiry.begin(); it != pimSgExpiry.end();)
    {
        if(it->second <= now)
            it = pimSgExpiry.erase(it);
        else
            ++it;
    }
    pimJoined.clear();
    for(const auto &kv : pimOutPorts)
        if(!PimIsRpForGroup(kv.first))
            SendPimJoinUpstream(kv.first);
    for(const auto &sg : pimRegStopped)
        SendPimNullRegister(sg.second, sg.first);
    SendPimLocalCrps();
    if(scheduler)
    {
        uint64_t next = ++pimGen;
        scheduler->ScheduleAfter(60,
            std::make_unique<PimTickEvent>(this, next));
    }
}

void Router::SendPimAssert(Port *port, const Ipv4 &group,
                           const Ipv4 &source)
{
    if(!port || !port->hasIp)
        return;
    PimMessage msg;
    msg.type = PimMessage::kAssert;
    msg.group = group;
    msg.source = source;
    msg.payload = { 0, 0, 0, 0 };
    Ipv4 allPim(0xE000000Du);
    IpPacket ip(port->ip, allPim, IpPacket::kPim, msg.ToBytes());
    ip.ttl = 1;
    port->Send(std::make_shared<const EthernetFrame>(
        PimMulticastMac(allPim), port->mac, EthernetFrame::kIPv4,
        ip.ToBytes()));
}

void Router::SendPim(const Ipv4 &dst, const PimMessage &msg, uint8_t ttl)
{
    const Route *r = FindRoute(dst);
    if(!r)
        return;
    Ipv4 next = r->direct ? dst : r->nextHop;
    Port *egress = PortForNextHop(next);
    if(!egress || !egress->hasIp)
        return;

    IpPacket ip(egress->ip, dst, IpPacket::kPim, msg.ToBytes());
    ip.ttl = ttl;
    Mac mac;
    if(arp.Lookup(next, mac))
    {
        egress->Send(std::make_shared<const EthernetFrame>(
            mac, egress->mac, EthernetFrame::kIPv4, ip.ToBytes()));
        return;
    }
    pending[next].push_back(Pending{
        egress, ip, clock ? clock->Now() : 0 });
    arp.SendArpRequest(next, egress);
}

void Router::SendPimJoinUpstream(const Ipv4 &group)
{
    if(!pimEnabled || PimIsRpForGroup(group) || PimRpForGroup(group).value == 0)
        return;
    const Route *r = FindRoute(PimRpForGroup(group));
    if(!r)
        return;
    Ipv4 upstream = r->direct ? PimRpForGroup(group) : r->nextHop;
    if(pimJoined.count({ group, upstream }))
        return;
    pimJoined.insert({ group, upstream });

    PimMessage msg;
    msg.type = PimMessage::kJoinPrune;
    msg.action = 1;
    msg.group = group;
    msg.upstream = upstream;
    SendPim(upstream, msg, 1);
}

void Router::SendPimPruneUpstream(const Ipv4 &group)
{
    if(!pimEnabled || PimIsRpForGroup(group) || PimRpForGroup(group).value == 0)
        return;
    const Route *r = FindRoute(PimRpForGroup(group));
    if(!r)
        return;
    Ipv4 upstream = r->direct ? PimRpForGroup(group) : r->nextHop;
    pimJoined.erase({ group, upstream });
    PimMessage msg;
    msg.type = PimMessage::kJoinPrune;
    msg.action = 0;
    msg.group = group;
    msg.upstream = upstream;
    SendPim(upstream, msg, 1);
}

void Router::SendPimSourceJoin(const Ipv4 &group, const Ipv4 &source)
{
    if(!pimEnabled || PimRpForGroup(group).value == 0)
        return;
    const Route *r = FindRoute(source);
    if(!r)
        return;
    Ipv4 upstream = r->direct ? source : r->nextHop;
    if(pimSgJoined.count({ group, source }))
        return;
    pimSgJoined.insert({ group, source });
    PimMessage msg;
    msg.type = PimMessage::kJoinPrune;
    msg.action = 1;
    msg.group = group;
    msg.source = source;
    msg.upstream = upstream;
    SendPim(upstream, msg, 1);
}

void Router::SendPimSourcePrune(const Ipv4 &group, const Ipv4 &source)
{
    if(!pimEnabled || PimRpForGroup(group).value == 0)
        return;
    const Route *r = FindRoute(source);
    if(!r)
        return;
    Ipv4 upstream = r->direct ? source : r->nextHop;
    pimSgJoined.erase({ group, source });
    PimMessage msg;
    msg.type = PimMessage::kJoinPrune;
    msg.action = 0;
    msg.group = group;
    msg.source = source;
    msg.upstream = upstream;
    SendPim(upstream, msg, 1);
}

void Router::SendPimRegisterStop(const Ipv4 &to, const Ipv4 &group,
                                 const Ipv4 &source)
{
    PimMessage msg;
    msg.type = PimMessage::kRegisterStop;
    msg.group = group;
    msg.source = source;
    SendPim(to, msg, 1);
}

void Router::SendPimRegister(const IpPacket &pkt)
{
    if(!pimEnabled || PimIsRpForGroup(pkt.dstIp) || PimRpForGroup(pkt.dstIp).value == 0)
        return;
    if(pimRegStopped.count({ pkt.srcIp, pkt.dstIp }))
        return;

    PimMessage msg;
    msg.type = PimMessage::kRegister;
    msg.group = pkt.dstIp;
    msg.source = pkt.srcIp;
    msg.payload = pkt.ToBytes();
    ++pimRegisters;
    SendPim(PimRpForGroup(pkt.dstIp), msg, 64);
}

void Router::SendPimNullRegister(const Ipv4 &group, const Ipv4 &source)
{
    if(!pimEnabled || PimRpForGroup(group).value == 0 ||
       IsMyIp(PimRpForGroup(group)))
        return;
    PimMessage msg;
    msg.type = PimMessage::kRegister;
    msg.group = group;
    msg.source = source;
    SendPim(PimRpForGroup(group), msg, 64);
}

void Router::SendPimBootstrap()
{
    if(!pimEnabled || !pimBsrCandidate)
        return;
    Ipv4 bsr;
    for(Port *p : portList)
        if(p->hasIp) { bsr = p->ip; break; }
    pimBsr = bsr;
    pimLearnedBsrPriority = pimBsrPriority;
    pimRpSet = pimLocalRp;

    std::vector<uint8_t> payload;
    for(int i = 0; i < 4; ++i)
        payload.push_back(uint8_t(bsr.value >> (24 - 8 * i)));
    payload.push_back(pimBsrPriority);
    payload.push_back(uint8_t(pimLocalRp.size()));
    for(const PimRpAdv &a : pimLocalRp)
    {
        for(int i = 0; i < 4; ++i)
            payload.push_back(uint8_t(a.rp.value >> (24 - 8 * i)));
        payload.push_back(a.priority);
        for(int i = 0; i < 4; ++i)
            payload.push_back(uint8_t(a.group.value >> (24 - 8 * i)));
        payload.push_back(a.prefixLen);
    }

    PimMessage msg;
    msg.type = 4;
    msg.payload = payload;
    Ipv4 allPim(0xE000000Du);
    ++pimBootstraps;
    for(Port *p : portList)
    {
        if(!p->hasIp)
            continue;
        IpPacket out(p->ip, allPim, IpPacket::kPim, msg.ToBytes());
        out.ttl = 1;
        p->Send(std::make_shared<const EthernetFrame>(
            PimMulticastMac(allPim), p->mac, EthernetFrame::kIPv4,
            out.ToBytes()));
    }
}

void Router::SendPimLocalCrps()
{
    if(!pimEnabled || pimLocalRp.empty() || pimBsr.value == 0)
        return;
    if(IsMyIp(pimBsr))
        return;
    for(const PimRpAdv &adv : pimLocalRp)
    {
        bool known = false;
        for(const PimRpAdv &a : pimRpSet)
            if(a.rp == adv.rp && a.group == adv.group &&
               a.prefixLen == adv.prefixLen &&
               a.priority == adv.priority)
            {
                known = true;
                break;
            }
        if(known)
            continue;
        PimMessage msg;
        msg.type = PimMessage::kCandidateRp;
        msg.upstream = adv.rp;
        msg.action = adv.priority;
        msg.group = adv.group;
        msg.payload = { adv.prefixLen };
        SendPim(pimBsr, msg, 1);
    }
}

void Router::HandlePim(Port *ingress, const IpPacket &pkt, const Mac &)
{
    if(!pimEnabled)
        return;
    PimMessage msg;
    if(!PimMessage::TryFromBytes(pkt.payload, msg))
        return;

    if(msg.type == PimMessage::kHello)
    {
        pimNeighbors.insert(pkt.srcIp);
        return;
    }

    if(msg.type == 4)
    {
        if(msg.payload.size() < 6)
            return;
        uint32_t bsrValue = (uint32_t(msg.payload[0]) << 24) |
                            (uint32_t(msg.payload[1]) << 16) |
                            (uint32_t(msg.payload[2]) << 8) |
                            uint32_t(msg.payload[3]);
        uint8_t prio = msg.payload[4];
        uint8_t count = msg.payload[5];
        if(msg.payload.size() < 6 + std::size_t(count) * 10)
            return;
        Ipv4 bsr(bsrValue);
        std::vector<PimRpAdv> incoming;
        for(uint8_t i = 0; i < count; ++i)
        {
            std::size_t off = 6 + std::size_t(i) * 10;
            PimRpAdv adv;
            adv.rp = Ipv4((uint32_t(msg.payload[off]) << 24) |
                          (uint32_t(msg.payload[off + 1]) << 16) |
                          (uint32_t(msg.payload[off + 2]) << 8) |
                          uint32_t(msg.payload[off + 3]));
            adv.priority = msg.payload[off + 4];
            adv.group = Ipv4((uint32_t(msg.payload[off + 5]) << 24) |
                             (uint32_t(msg.payload[off + 6]) << 16) |
                             (uint32_t(msg.payload[off + 7]) << 8) |
                             uint32_t(msg.payload[off + 8]));
            adv.prefixLen = msg.payload[off + 9];
            incoming.push_back(adv);
        }
        bool sameSet = incoming.size() == pimRpSet.size();
        for(std::size_t i = 0; sameSet && i < incoming.size(); ++i)
            sameSet = incoming[i].rp == pimRpSet[i].rp &&
                      incoming[i].priority == pimRpSet[i].priority &&
                      incoming[i].group == pimRpSet[i].group &&
                      incoming[i].prefixLen == pimRpSet[i].prefixLen;
        bool better = pimBsr.value == 0 ||
                      prio > pimLearnedBsrPriority ||
                      (prio == pimLearnedBsrPriority &&
                       bsr.value > pimBsr.value);
        if(!better && (bsr.value != pimBsr.value ||
                       prio != pimLearnedBsrPriority || sameSet))
            return;
        pimBsr = bsr;
        pimLearnedBsrPriority = prio;
        pimRpSet = incoming;
        SendPimLocalCrps();
        for(const auto &kv : pimOutPorts)
            if(!PimIsRpForGroup(kv.first))
                SendPimJoinUpstream(kv.first);
        ++pimBootstrapRx;
        Ipv4 allPim(0xE000000Du);
        for(Port *p : portList)
        {
            if(p == ingress || !p->hasIp)
                continue;
            IpPacket out(p->ip, allPim, IpPacket::kPim, msg.ToBytes());
            out.ttl = 1;
            p->Send(std::make_shared<const EthernetFrame>(
                PimMulticastMac(allPim), p->mac, EthernetFrame::kIPv4,
                out.ToBytes()));
        }
        return;
    }

    if(msg.type == PimMessage::kCandidateRp)
    {
        if(msg.payload.empty() || !pimBsrCandidate || !IsMyIp(pimBsr))
            return;
        PimRpAdv adv;
        adv.rp = msg.upstream;
        adv.priority = msg.action;
        adv.group = msg.group;
        adv.prefixLen = msg.payload[0];
        bool found = false;
        for(PimRpAdv &a : pimLocalRp)
            if(a.rp == adv.rp && a.group == adv.group &&
               a.prefixLen == adv.prefixLen)
            {
                a.priority = adv.priority;
                found = true;
                break;
            }
        if(!found)
            pimLocalRp.push_back(adv);
        SendPimBootstrap();
        return;
    }

    if(msg.type == PimMessage::kAssert)
    {
        if(msg.payload.size() < 4 || !ingress || !ingress->hasIp)
            return;
        uint32_t metric = (uint32_t(msg.payload[0]) << 24) |
                          (uint32_t(msg.payload[1]) << 16) |
                          (uint32_t(msg.payload[2]) << 8) |
                          uint32_t(msg.payload[3]);
        const uint32_t myMetric = 0;
        bool lose = metric < myMetric ||
                    (metric == myMetric &&
                     ingress->ip.value < pkt.srcIp.value);
        pimAssertLoser[{ msg.group, ingress }] = lose;
        return;
    }

    if(msg.type == PimMessage::kRegister)
    {
        if(!PimIsRpForGroup(msg.group))
            return;
        ++pimRegisterRx;
        IpPacket inner;
        if(!IpPacket::TryFromBytes(msg.payload, inner))
            return;
        if(pimRegStopped.insert({ inner.srcIp, msg.group }).second)
        {
            SendPimSourceJoin(msg.group, inner.srcIp);
            SendPimRegisterStop(pkt.srcIp, msg.group, inner.srcIp);
        }
        if(inner.ttl <= 1)
            return;
        inner.DecTtl();
        Ipv4 group = inner.dstIp;
        auto it = pimOutPorts.find(group);
        if(it == pimOutPorts.end())
            return;
        Mac mac = PimMulticastMac(group);
        for(Port *out : it->second)
            if(out && out != ingress)
                out->Send(std::make_shared<const EthernetFrame>(
                    mac, out->mac, EthernetFrame::kIPv4, inner.ToBytes()));
        return;
    }

    if(msg.type == PimMessage::kRegisterStop)
    {
        ++pimRegStops;
        pimRegStopped.insert({ msg.source, msg.group });
        return;
    }

    if(msg.type == PimMessage::kJoinPrune)
    {
        bool sourceSpecific = msg.source.value != 0;
        auto &ports = sourceSpecific ? pimSgOutPorts : pimOutPorts;
        if(msg.action)
        {
            ++pimJoins;
            ports[msg.group].insert(ingress);
            if(!PimIsRpForGroup(msg.group))
            {
                if(sourceSpecific)
                    SendPimSourceJoin(msg.group, msg.source);
                else
                    SendPimJoinUpstream(msg.group);
            }
        }
        else
        {
            ++pimPrunes;
            auto it = ports.find(msg.group);
            if(it != ports.end())
            {
                it->second.erase(ingress);
                if(it->second.empty())
                {
                    ports.erase(it);
                    if(!PimIsRpForGroup(msg.group))
                    {
                        if(sourceSpecific)
                        {
                            pimSgJoined.erase({ msg.group, msg.source });
                            SendPimSourcePrune(msg.group, msg.source);
                        }
                        else
                            SendPimPruneUpstream(msg.group);
                    }
                }
            }
        }
    }
}

void Router::HandlePimIgmp(Port *ingress, const IpPacket &pkt)
{
    if(!pimEnabled)
        return;
    IgmpMessage msg;
    if(!IgmpMessage::TryFromBytes(pkt.payload, msg))
        return;
    if(msg.type == IgmpMessage::kReport)
    {
        if((msg.group.value & 0xF0000000u) != 0xE0000000u)
            return;
        auto dit = pimDr.find(ingress);
        if(dit != pimDr.end() && !(dit->second == ingress->ip))
            return;
        pimOutPorts[msg.group].insert(ingress);
        pimExpiry[{ msg.group, ingress }] =
            (clock ? clock->Now() : 0) + 180;
        if(!PimIsRpForGroup(msg.group))
            SendPimJoinUpstream(msg.group);
    }
    else if(msg.type == IgmpMessage::kLeave)
    {
        auto it = pimOutPorts.find(msg.group);
        if(it != pimOutPorts.end())
        {
            it->second.erase(ingress);
            if(it->second.empty())
            {
                pimOutPorts.erase(it);
                if(!PimIsRpForGroup(msg.group))
                    SendPimPruneUpstream(msg.group);
            }
        }
    }
}
