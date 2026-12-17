#include "Switch.hpp"
#include "Port.hpp"
#include "StpBpdu.hpp"
#include "../link/Link.hpp"
#include "../core/ARP.hpp"
#include "../core/IpPacket.hpp"
#include "../core/Ipv6Packet.hpp"
#include "../core/Icmpv6Message.hpp"
#include "../core/Aging.hpp"
#include "../engine/Clock.hpp"
#include "../engine/Scheduler.hpp"
#include "../engine/Event.hpp"
#include <memory>
#include <iostream>
#include <cstddef>
#include <set>

namespace
{
    struct StpTuple
    {
        uint16_t rootPriority;
        Mac rootMac;
        uint32_t cost;
        uint16_t bridgePriority;
        Mac bridgeMac;
        uint16_t portId;
    };

    bool Less(const StpTuple &a, const StpTuple &b)
    {
        if(a.rootPriority != b.rootPriority) return a.rootPriority < b.rootPriority;
        if(a.rootMac != b.rootMac) return a.rootMac < b.rootMac;
        if(a.cost != b.cost) return a.cost < b.cost;
        if(a.bridgePriority != b.bridgePriority) return a.bridgePriority < b.bridgePriority;
        if(a.bridgeMac != b.bridgeMac) return a.bridgeMac < b.bridgeMac;
        return a.portId < b.portId;
    }

    const char *StateName(StpPortState s)
    {
        switch(s)
        {
        case StpPortState::Disabled:   return "disabled";
        case StpPortState::Blocking:   return "blocking";
        case StpPortState::Listening:  return "listening";
        case StpPortState::Learning:   return "learning";
        case StpPortState::Forwarding: return "forwarding";
        }
        return "?";
    }

    struct StpStateEvent : Event
    {
        Switch *sw;
        std::size_t idx;
        int phase;

        StpStateEvent(Switch *s, std::size_t i, int p) : sw(s), idx(i), phase(p) {}

        void Execute(Engine &) override { sw->OnStpTimer(idx, phase); }
        const char *Name() const override { return "stp-state"; }
    };

    struct StpHelloEvent : Event
    {
        Switch *sw;
        explicit StpHelloEvent(Switch *s) : sw(s) {}

        void Execute(Engine &) override { sw->OnStpHello(); }
        const char *Name() const override { return "stp-hello"; }
    };

    struct RstpFallbackEvent : Event
    {
        Switch *sw;
        std::size_t idx;

        RstpFallbackEvent(Switch *s, std::size_t i) : sw(s), idx(i) {}

        void Execute(Engine &) override { sw->OnRstpFallback(idx); }
        const char *Name() const override { return "rstp-fallback"; }
    };

    struct SwitchFabricEvent : Event
    {
        Switch *sw;
        Port *out;
        uint16_t vid;
        FramePtr frame;

        SwitchFabricEvent(Switch *s, Port *o, uint16_t v, const FramePtr &f)
            : sw(s), out(o), vid(v), frame(f) {}

        void Execute(Engine &) override { sw->EmitNow(out, vid, frame); }
        const char *Name() const override { return "switch-fabric"; }
    };
}

void Switch::OnFrame(Port *port, const FramePtr &frame)
{
    if(!port) return;

    if(port->stpErrDisabled)
    {
        port->CountDrop(DropReason::BpduGuard);
        return;
    }

    if(frame->type == EthernetFrame::kLLDP)
    {
        HandleLldp(port, frame);
        return;
    }

    if(HandleSnmp(port, frame))
        return;

    if(frame->type == EthernetFrame::kSlow)
    {
        HandleLacp(port, *frame);
        return;
    }

    if(frame->type == EthernetFrame::kSTP)
    {
        HandleBpdu(port, *frame);
        return;
    }

    if(port->lacpMember)
    {
        if(!port->lacpSynced)
        {
            port->CountDrop(DropReason::Lacp);
            return;
        }
    }
    else if(stpEnabled &&
       port->stpState != StpPortState::Learning &&
       port->stpState != StpPortState::Forwarding)
    {
        port->CountDrop(DropReason::Stp);
        return;
    }

    uint64_t now = clock ? clock->Now() : 0;

    if(!ProcessDhcpSnooping(port, frame))
        return;

    if(arpInspection && frame->type == EthernetFrame::kARP)
    {
        ARP msg;
        if(ARP::TryFromBytes(frame->payload, msg) &&
           !ArpInspectionAllows(port, msg))
        {
            port->CountDrop(DropReason::DhcpSnooping);
            return;
        }
    }

    if(port->securityShutdown)
    {
        port->CountDrop(DropReason::Security);
        return;
    }

    if(port->securityEnabled && !frame->src.IsGroup())
    {
        if(!port->secureMacs.count(frame->src))
        {
            if(port->secureMacs.size() >= port->securityMax)
            {
                ++port->securityViolations;
                if(port->securityShutdownAction)
                    port->securityShutdown = true;
                port->CountDrop(DropReason::Security);
                return;
            }
            port->secureMacs.insert(frame->src);
        }
    }

    auto stormAllows = [&](Port::StormBucket &b) {
        if(b.pps == 0)
            return true;
        if(now > b.last)
        {
            b.tokens += double(now - b.last) * double(b.pps) / double(kSecond);
            b.last = now;
            if(b.tokens > double(b.pps))
                b.tokens = double(b.pps);
        }
        if(b.tokens >= 1.0)
        {
            b.tokens -= 1.0;
            return true;
        }
        ++b.drops;
        return false;
    };

    if(frame->IsBroadcast())
    {
        if(!stormAllows(port->stormBroadcast))
        {
            port->CountDrop(DropReason::Storm);
            return;
        }
    }
    else if(frame->dst.IsGroup())
    {
        if(!stormAllows(port->stormMulticast))
        {
            port->CountDrop(DropReason::Storm);
            return;
        }
    }

    if(spanSource == port && spanDest && spanDest != port)
        Emit(spanDest, frame->HasVlan() ? frame->VlanId() : port->vlan, frame);

    if(now - lastSweep >= kSweepInterval)
    {
        AgeOut(now);
        lastSweep = now;
    }

    uint16_t vid = frame->HasVlan() ? frame->VlanId() : port->vlan;

    if(igmpSnooping && frame->type == EthernetFrame::kIPv4)
    {
        IpPacket ip;
        if(IpPacket::TryFromBytes(frame->payload, ip) &&
           (ip.dstIp.value & 0xF0000000u) == 0xE0000000u)
        {
            if(ip.protocol == IpPacket::kIgmp)
            {
                HandleIgmp(port, vid, ip);
                for(Port *p : portList)
                    if(p != port)
                        Emit(p, vid, frame);
                return;
            }
            auto it = igmpMembers.find({ vid, ip.dstIp });
            if(it != igmpMembers.end() && !it->second.empty())
            {
                for(Port *p : it->second)
                    if(p != port)
                        Emit(p, vid, frame);
                return;
            }
        }
    }

    if(mldSnooping && frame->type == EthernetFrame::kIPv6)
    {
        Ipv6Packet ip;
        if(Ipv6Packet::TryFromBytes(frame->payload, ip) &&
           ip.dstIp.bytes[0] == 0xFF)
        {
            if(ip.nextHeader == Icmpv6Message::kNextHeader)
            {
                Icmpv6Message m;
                if(Icmpv6Message::TryFromBytes(ip.payload, ip.srcIp,
                                               ip.dstIp, m) &&
                   (m.type == 130 || m.type == 131 || m.type == 132 ||
                    m.type == 143))
                {
                    HandleMld(port, ip);
                    for(Port *p : portList)
                        if(p != port)
                            Emit(p, vid, frame);
                    return;
                }
            }
            auto it = mldMembers.find(ip.dstIp);
            if(it != mldMembers.end() && !it->second.empty())
            {
                for(Port *p : it->second)
                    if(p != port)
                        Emit(p, vid, frame);
                return;
            }
        }
    }

    if(!frame->src.IsGroup())
        macTable[{vid, frame->src}] = Entry{ port, now };

    if(frame->dst.IsGroup())
    {
        Flood(port, vid, frame);
        return;
    }

    Port* outPort = nullptr;
    auto it = macTable.find({vid, frame->dst});
    if(it != macTable.end())
        outPort = it->second.port;

    if(outPort == nullptr) Flood(port, vid, frame);
    else if(outPort != port) Emit(outPort, vid, frame);
}

void Switch::Emit(Port *out, uint16_t vid, const FramePtr &frame)
{
    uint64_t wait = 0;
    if(fabricDelay > 0 || fabricSpeedup > 0.0)
    {
        uint64_t now = scheduler ? scheduler->Now() : 0;
        if(fabricSpeedup > 0.0 && out && out->link && out->link->rateBps > 0)
        {
            uint64_t rate = uint64_t(fabricSpeedup * double(out->link->rateBps));
            if(rate == 0)
                rate = 1;
            uint64_t bytes = uint64_t(8) + 14 + frame->payload.size() +
                             (frame->hasVlanTag ? 4 : 0) + 4;
            uint64_t ser = bytes * 8 * kSecond / rate;
            if(ser == 0)
                ser = 1;
            uint64_t start = fabricBusyUntil > now ? fabricBusyUntil : now;
            fabricBusyUntil = start + ser;
            wait = start - now;
        }
        wait += fabricDelay;
    }
    if(wait == 0 || !scheduler)
    {
        EmitNow(out, vid, frame);
        return;
    }
    scheduler->ScheduleAfter(wait, std::make_unique<SwitchFabricEvent>(this, out, vid, frame));
}

void Switch::EmitNow(Port *out, uint16_t vid, const FramePtr &frame)
{
    if(out->lacpMember)
    {
        Port *requested = out;
        out = LacpSelect(out->lacpKey, frame->dst);
        if(!out)
        {
            requested->CountDrop(DropReason::Lacp);
            return;
        }
    }
    else if(stpEnabled && out->stpState != StpPortState::Forwarding)
    {
        out->CountDrop(DropReason::Stp);
        return;
    }

    if(out->tagged)
    {
        if(frame->HasVlan() && frame->VlanId() == vid)
            out->Send(frame);
        else
            out->Send(std::make_shared<const EthernetFrame>(
                frame->WithVlan(vid, frame->vlanPcp, frame->vlanDei)));
        return;
    }

    if(out->vlan != vid)
    {
        out->CountDrop(DropReason::Vlan);
        return;
    }

    if(frame->HasVlan())
        out->Send(std::make_shared<const EthernetFrame>(frame->WithoutVlan()));
    else
        out->Send(frame);
}

void Switch::Flood(Port *except, uint16_t vlan, const FramePtr &frame)
{
    std::set<uint16_t> lagKeys;
    if(except && except->lacpMember)
        lagKeys.insert(except->lacpKey);
    for(Port* p : portList)
    {
        if(p == except)
            continue;
        if(p->lacpMember)
        {
            if(!p->lacpSynced || !p->link)
                continue;
            if(!lagKeys.insert(p->lacpKey).second)
                continue;
            Port *sel = LacpSelect(p->lacpKey, frame->src, except);
            if(sel)
                Emit(sel, vlan, frame);
        }
        else
            Emit(p, vlan, frame);
    }
}

void Switch::AgeOut(uint64_t now)
{
    AgeOutEntries(macTable, now, kAgingTimeout);
}

Mac Switch::ComputeBridgeMac() const
{
    Mac m = Mac::Broadcast();
    bool any = false;
    for(Port* p : portList)
    {
        if(!any || p->mac < m) { m = p->mac; any = true; }
    }
    return any ? m : Mac::Zero();
}

uint16_t Switch::StpPortId(Port *port) const
{
    for(std::size_t i = 0; i < portList.size(); ++i)
        if(portList[i] == port) return uint16_t(i + 1);
    return 0;
}

void Switch::SetStpEnabled(bool on)
{
    if(on == stpEnabled)
    {
        if(on) SendBpdus();
        return;
    }

    stpEnabled = on;

    if(on)
    {
        if(!stpBridgeMacSet)
        {
            stpBridgeMac = ComputeBridgeMac();
            stpBridgeMacSet = true;
        }
        for(Port* p : portList)
        {
            p->stpState = StpPortState::Blocking;
            p->stpRole = StpPortRole::None;
            p->stpProposal = false;
            p->stpAgreement = false;
        }
        stpRootPriority = stpBridgePriority;
        stpRootMac = stpBridgeMac;
        stpRootCost = 0;
        stpRootPort = -1;
        stpTopologyChange = false;
        RecomputeStp();
        SendBpdus();
        ScheduleHello();
    }
    else
    {
        stpTopologyChange = false;
        for(Port* p : portList)
        {
            p->stpState = StpPortState::Forwarding;
            p->stpRole = StpPortRole::None;
            p->stpProposal = false;
            p->stpAgreement = false;
        }
    }
}

void Switch::SetBridgePriority(uint16_t prio)
{
    stpBridgePriority = prio;
    if(stpEnabled)
    {
        RecomputeStp();
        SendBpdus();
    }
}

void Switch::SetStpRapid(bool rapid)
{
    rstp = rapid;
    if(stpEnabled)
    {
        if(!rstp)
        {
            for(Port *p : portList)
            {
                p->stpProposal = false;
                p->stpAgreement = false;
            }
        }
        RecomputeStp();
        SendBpdus();
    }
}

void Switch::ScheduleHello()
{
    if(!scheduler || !stpEnabled) return;
    scheduler->ScheduleAfter(kHello, std::make_unique<StpHelloEvent>(this));
}

void Switch::OnStpHello()
{
    if(!stpEnabled) return;

    uint64_t now = clock ? clock->Now() : 0;
    bool changed = false;

    if(stpTopologyChange && now >= stpTcUntil)
        stpTopologyChange = false;

    for(Port *p : portList)
    {
        if(p->stpHasBest && now - p->stpBestAt > kMaxAge)
        {
            p->stpHasBest = false;
            changed = true;
        }
    }

    if(changed) RecomputeStp();
    SendBpdus();
    ScheduleHello();
}

void Switch::HandleBpdu(Port *port, const EthernetFrame &frame)
{
    if(!port) return;

    StpBpdu b;
    if(!StpBpdu::TryFromBytes(frame.payload, b)) return;
    if(stpBridgeMacSet && b.bridgeMac == stpBridgeMac) return;

    if(port->stpBpduGuard)
    {
        port->stpErrDisabled = true;
        ++port->stpBpduGuardCount;
        port->stpState = StpPortState::Disabled;
        port->stpRole = StpPortRole::None;
        port->CountDrop(DropReason::BpduGuard);
        RecomputeStp();
        return;
    }

    if(port->stpPortFast)
        port->stpPortFast = false;

    uint64_t now = clock ? clock->Now() : 0;
    bool tcNew = false;
    if(rstp && (b.flags & StpBpdu::kFlagTc))
    {
        macTable.clear();
        if(!stpTopologyChange)
        {
            stpTopologyChange = true;
            stpTcUntil = now + kHello * 2;
            tcNew = true;
        }
    }

    bool fwdTransition = false;
    auto setForwarding = [&](Port *p) {
        if(p->stpState == StpPortState::Forwarding)
            return;
        p->stpState = StpPortState::Forwarding;
        if(!p->stpPortFast)
            fwdTransition = true;
    };

    if(rstp && (b.flags & StpBpdu::kFlagAgreement) &&
       port->stpRole == StpPortRole::Designated)
    {
        setForwarding(port);
        port->stpAgreement = false;
        port->stpProposal = false;
    }

    StpTuple nw{ b.rootPriority, b.rootMac, b.rootPathCost + port->stpCost,
                 b.bridgePriority, b.bridgeMac, b.portId };

    bool store = true;
    if(port->stpHasBest)
    {
        StpTuple old{ port->stpBest.rootPriority, port->stpBest.rootMac,
                      port->stpBest.rootPathCost + port->stpCost,
                      port->stpBest.bridgePriority, port->stpBest.bridgeMac,
                      port->stpBest.portId };
        if(!Less(nw, old))
        {
            if(!Less(old, nw))
                port->stpBestAt = now;
            if(fwdTransition) MarkTopologyChange();
            if(fwdTransition || tcNew) SendBpdus();
            return;
        }
        store = Less(nw, old);
    }

    if(!store) return;

    port->stpBest = b;
    port->stpHasBest = true;
    port->stpBestAt = now;

    if(rstp && (b.flags & StpBpdu::kFlagProposal))
    {
        for(Port *other : portList)
        {
            if(other == port || other->stpPortFast || other->stpErrDisabled)
                continue;
            other->stpState = StpPortState::Blocking;
            other->stpProposal = false;
            other->stpAgreement = false;
        }
        port->stpAgreement = true;
        port->stpProposal = false;
    }

    if(stpEnabled) RecomputeStp();
    if(fwdTransition) MarkTopologyChange();
    if(fwdTransition || tcNew) SendBpdus();
}

void Switch::RecomputeStp()
{
    if(!stpEnabled) return;

    StpTuple self{ stpBridgePriority, stpBridgeMac, 0,
                   stpBridgePriority, stpBridgeMac, 0 };
    StpTuple best = self;
    int bestPort = -1;

    for(std::size_t i = 0; i < portList.size(); ++i)
    {
        Port* p = portList[i];
        if(!p->stpHasBest) continue;
        StpTuple t{ p->stpBest.rootPriority, p->stpBest.rootMac,
                    p->stpBest.rootPathCost + p->stpCost,
                    p->stpBest.bridgePriority, p->stpBest.bridgeMac,
                    p->stpBest.portId };
        if(Less(t, best)) { best = t; bestPort = int(i); }
    }

    bool changed = (best.rootPriority != stpRootPriority) ||
                   (best.rootMac != stpRootMac) ||
                   (best.cost != stpRootCost) ||
                   (bestPort != stpRootPort);

    stpRootPriority = best.rootPriority;
    stpRootMac = best.rootMac;
    stpRootCost = best.cost;
    stpRootPort = bestPort;

    bool tcTransition = false;
    for(std::size_t i = 0; i < portList.size(); ++i)
    {
        Port* p = portList[i];

        if(p->stpErrDisabled)
        {
            p->stpRole = StpPortRole::None;
            p->stpState = StpPortState::Disabled;
            continue;
        }

        bool wasFwd = (p->stpState == StpPortState::Forwarding);
        bool isRoot = (int(i) == stpRootPort);
        bool designated = false;

        if(isRoot || stpRootPort < 0)
        {
            designated = true;
        }
        else
        {
            StpTuple mine{ stpRootPriority, stpRootMac, stpRootCost,
                           stpBridgePriority, stpBridgeMac, StpPortId(p) };
            designated = true;
            if(p->stpHasBest)
            {
                StpTuple recv{ p->stpBest.rootPriority, p->stpBest.rootMac,
                               p->stpBest.rootPathCost,
                               p->stpBest.bridgePriority, p->stpBest.bridgeMac,
                               p->stpBest.portId };
                designated = Less(mine, recv);
            }
        }

        if(designated)
        {
            p->stpRole = isRoot ? StpPortRole::Root : StpPortRole::Designated;

            if(rstp)
            {
                if(p->stpPortFast)
                {
                    p->stpState = StpPortState::Forwarding;
                    p->stpProposal = false;
                    p->stpAgreement = false;
                    continue;
                }

                if(isRoot)
                {
                    p->stpState = StpPortState::Forwarding;
                    p->stpProposal = false;
                    if(!wasFwd) tcTransition = true;
                    continue;
                }

                if(p->stpAgreement)
                {
                    p->stpState = StpPortState::Forwarding;
                    p->stpAgreement = false;
                    p->stpProposal = false;
                    if(!wasFwd) tcTransition = true;
                    continue;
                }

                if(p->stpState == StpPortState::Forwarding)
                {
                    p->stpProposal = false;
                    continue;
                }

                p->stpState = StpPortState::Blocking;
                p->stpProposal = true;
                if(scheduler && !p->stpFallbackPending)
                {
                    p->stpFallbackPending = true;
                    ScheduleRstpFallback(i);
                }
                continue;
            }

            if(p->stpPortFast)
            {
                p->stpState = StpPortState::Forwarding;
                continue;
            }

            if(p->stpState == StpPortState::Forwarding ||
               p->stpState == StpPortState::Listening ||
               p->stpState == StpPortState::Learning)
            {
                continue;
            }

            if(!scheduler)
            {
                p->stpState = StpPortState::Forwarding;
                continue;
            }

            p->stpState = StpPortState::Listening;
            ScheduleStp(i, 1);
        }
        else
        {
            p->stpRole = StpPortRole::Alternate;
            p->stpState = StpPortState::Blocking;
            p->stpProposal = false;
            p->stpAgreement = false;
        }
    }

    if(tcTransition) MarkTopologyChange();
    if(changed || tcTransition) SendBpdus();
}

void Switch::ScheduleStp(std::size_t idx, int phase)
{
    if(!scheduler) return;
    scheduler->ScheduleAfter(kForwardDelay, std::make_unique<StpStateEvent>(this, idx, phase));
}

void Switch::OnStpTimer(std::size_t idx, int phase)
{
    if(idx >= portList.size()) return;

    Port* p = portList[idx];
    bool forwardRole = (p->stpRole == StpPortRole::Root ||
                        p->stpRole == StpPortRole::Designated);

    if(!forwardRole)
    {
        p->stpState = StpPortState::Blocking;
        return;
    }

    if(phase == 1 && p->stpState == StpPortState::Listening)
    {
        p->stpState = StpPortState::Learning;
        ScheduleStp(idx, 2);
    }
    else if(phase == 2 && p->stpState == StpPortState::Learning)
    {
        p->stpState = StpPortState::Forwarding;
    }
}

void Switch::MarkTopologyChange()
{
    if(!rstp || !stpEnabled) return;
    uint64_t now = clock ? clock->Now() : 0;
    stpTopologyChange = true;
    stpTcUntil = now + kHello * 2;
}

void Switch::ScheduleRstpFallback(std::size_t idx)
{
    if(!scheduler) return;
    scheduler->ScheduleAfter(kHello * 2,
        std::make_unique<RstpFallbackEvent>(this, idx));
}

void Switch::OnRstpFallback(std::size_t idx)
{
    if(idx >= portList.size()) return;

    Port *p = portList[idx];
    p->stpFallbackPending = false;
    if(!rstp || !stpEnabled || p->stpErrDisabled)
        return;
    if(p->stpRole != StpPortRole::Designated &&
       p->stpRole != StpPortRole::Root)
        return;
    if(p->stpState == StpPortState::Forwarding)
        return;

    p->stpState = StpPortState::Forwarding;
    p->stpProposal = false;
    p->stpAgreement = false;
    MarkTopologyChange();
    SendBpdus();
}

void Switch::SendBpdus()
{
    for(Port* p : portList)
        SendBpdu(p);
}

void Switch::SendBpdu(Port *port)
{
    if(!port || !port->link) return;

    StpBpdu b;
    b.version = rstp ? StpBpdu::kRstpVersion : StpBpdu::kVersion;
    b.rootPriority = stpRootPriority;
    b.rootMac = stpRootMac;
    b.rootPathCost = stpRootCost;
    b.bridgePriority = stpBridgePriority;
    b.bridgeMac = stpBridgeMac;
    b.portId = StpPortId(port);

    if(rstp)
    {
        uint8_t flags = 0;
        if(port->stpRole == StpPortRole::Root)
            flags |= StpBpdu::kRoleRoot << 2;
        else if(port->stpRole == StpPortRole::Designated)
            flags |= StpBpdu::kRoleDesignated << 2;
        else if(port->stpRole == StpPortRole::Alternate)
            flags |= StpBpdu::kRoleAlternate << 2;

        if(port->stpState == StpPortState::Learning)
            flags |= StpBpdu::kFlagLearning;
        if(port->stpState == StpPortState::Forwarding)
            flags |= StpBpdu::kFlagForwarding;
        if(port->stpProposal)
            flags |= StpBpdu::kFlagProposal;
        if(port->stpAgreement)
            flags |= StpBpdu::kFlagAgreement;
        if(stpTopologyChange)
            flags |= StpBpdu::kFlagTc;
        b.flags = flags;

        port->stpProposal = false;
        port->stpAgreement = false;
    }

    port->Send(std::make_shared<const EthernetFrame>(
        StpBpdu::Multicast(), port->mac, EthernetFrame::kSTP, b.ToBytes()));
}

void Switch::PrintStp() const
{
    std::cout << "root=" << stpRootMac.ToString()
              << " cost=" << stpRootCost
              << " bridge=" << stpBridgeMac.ToString()
              << " mode=" << (rstp ? "rstp" : "stp") << "\n";
    for(std::size_t i = 0; i < portList.size(); ++i)
    {
        Port* p = portList[i];
        std::cout << "  p" << i << " " << StateName(p->stpState)
                  << " portfast=" << (p->stpPortFast ? "on" : "off")
                  << " guard=" << (p->stpBpduGuard ? "on" : "off")
                  << " err-disabled=" << (p->stpErrDisabled ? "on" : "off")
                  << "\n";
    }
}

void Switch::OnLinkDown(Port *port)
{
    if(!port) return;
    if(port->lacpMember)
    {
        port->lacpSynced = false;
        port->lacpSeen = false;
        port->lacpPartnerState = 0;
        macTable.clear();
        StartLacp();
    }
    if(!stpEnabled) return;
    macTable.clear();
    if(port->stpErrDisabled)
        return;
    port->stpHasBest = false;
    port->stpState = StpPortState::Blocking;
    port->stpRole = StpPortRole::Alternate;
    port->stpProposal = false;
    port->stpAgreement = false;
    RecomputeStp();
    SendBpdus();
}

void Switch::OnLinkUp(Port *port)
{
    if(!port) return;
    if(port->lacpMember)
    {
        port->lacpSynced = false;
        port->lacpSeen = false;
        port->lacpPartnerState = 0;
        macTable.clear();
        StartLacp();
    }
    if(!stpEnabled) return;
    macTable.clear();
    if(port->stpErrDisabled)
        return;
    port->stpHasBest = false;
    port->stpProposal = rstp;
    port->stpAgreement = false;
    RecomputeStp();
    SendBpdus();
}
