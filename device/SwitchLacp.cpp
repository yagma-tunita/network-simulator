#include "Switch.hpp"
#include "Port.hpp"
#include "../link/Link.hpp"
#include "../core/EthernetFrame.hpp"
#include "../core/LacpPacket.hpp"
#include "../engine/Clock.hpp"
#include "../engine/Event.hpp"
#include "../engine/Scheduler.hpp"
#include <memory>
#include <set>

namespace
{
    struct LacpTickEvent : Event
    {
        Switch *sw;
        uint64_t gen;

        LacpTickEvent(Switch *s, uint64_t g) : sw(s), gen(g) {}

        void Execute(Engine &) override { sw->LacpTick(gen); }
        const char *Name() const override { return "lacp"; }
    };

    Mac LacpMac()
    {
        return Mac(0x01, 0x80, 0xc2, 0x00, 0x00, 0x02);
    }
}

bool Switch::HasLacpMembers() const
{
    for(Port *p : portList)
        if(p->lacpMember)
            return true;
    return false;
}

void Switch::StartLacp()
{
    ++lacpGen;
    if(!HasLacpMembers() || !scheduler)
        return;
    scheduler->ScheduleAfter(Seconds(1),
        std::make_unique<LacpTickEvent>(this, lacpGen));
}

void Switch::LacpTick(uint64_t gen)
{
    if(gen != lacpGen)
        return;

    uint64_t now = clock ? clock->Now() : 0;
    bool changed = false;
    for(Port *p : portList)
    {
        if(!p->lacpMember)
            continue;
        if(!p->link)
        {
            if(p->lacpSynced)
                changed = true;
            p->lacpSynced = false;
            p->lacpSeen = false;
            continue;
        }
        if(p->lacpSeen && now - p->lacpLastRx > Seconds(3))
        {
            p->lacpSeen = false;
            if(p->lacpSynced)
                changed = true;
            p->lacpSynced = false;
            p->lacpPartnerState = 0;
        }
        SendLacp(p);
    }
    if(changed)
        macTable.clear();

    if(HasLacpMembers() && scheduler)
        scheduler->ScheduleAfter(Seconds(1),
            std::make_unique<LacpTickEvent>(this, lacpGen));
}

void Switch::SendLacp(Port *port)
{
    if(!port || !port->lacpMember || !port->link)
        return;
    if(!port->lacpActive && !port->lacpSeen)
        return;

    std::size_t idx = 0;
    std::size_t count = 0;
    for(std::size_t i = 0; i < portList.size(); ++i)
    {
        if(portList[i] == port)
            idx = i;
        if(portList[i]->lacpMember && portList[i]->lacpKey == port->lacpKey)
            ++count;
    }

    LacpPacket pkt;
    pkt.actor.systemPriority = 32768;
    pkt.actor.system = ComputeBridgeMac();
    pkt.actor.key = port->lacpKey;
    pkt.actor.portPriority = 1;
    pkt.actor.port = uint16_t(idx + 1);
    pkt.actor.state = 0x01;
    if(count > 1)
        pkt.actor.state |= 0x04;
    if(port->lacpSeen)
        pkt.actor.state |= 0x08;
    if(port->lacpSynced)
        pkt.actor.state |= 0x10 | 0x20;

    pkt.partner.system = port->lacpPartnerSystem;
    pkt.partner.key = port->lacpPartnerKey;
    pkt.partner.port = port->lacpPartnerPort;
    pkt.partner.state = port->lacpPartnerState;

    port->Send(std::make_shared<const EthernetFrame>(
        LacpMac(), port->mac, EthernetFrame::kSlow, pkt.ToBytes()));
}

void Switch::HandleLacp(Port *port, const EthernetFrame &frame)
{
    if(!port || !port->lacpMember)
        return;

    LacpPacket pkt;
    if(!LacpPacket::TryFromBytes(frame.payload, pkt))
        return;
    if(pkt.actor.key == 0 || pkt.actor.key != port->lacpKey)
        return;

    port->lacpSeen = true;
    port->lacpSynced = true;
    port->lacpLastRx = clock ? clock->Now() : 0;
    port->lacpPartnerKey = pkt.actor.key;
    port->lacpPartnerPort = pkt.actor.port;
    port->lacpPartnerSystem = pkt.actor.system;
    port->lacpPartnerState = pkt.actor.state;
}

Port *Switch::LacpSelect(uint16_t key, const Mac &hash, Port *except)
{
    std::vector<Port*> members;
    for(Port *p : portList)
        if(p != except && p->lacpMember && p->lacpKey == key &&
           p->lacpSynced && p->link)
            members.push_back(p);
    if(members.empty())
        return nullptr;

    uint32_t h = 2166136261u;
    for(uint8_t b : hash.bytes)
        h = (h ^ b) * 16777619u;
    h ^= key;
    h *= 16777619u;
    return members[h % members.size()];
}
