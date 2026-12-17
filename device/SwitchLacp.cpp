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
        if(p->lacp.member)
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
        if(!p->lacp.member)
            continue;
        if(!p->link)
        {
            if(p->lacp.synced)
                changed = true;
            p->lacp.synced = false;
            p->lacp.seen = false;
            continue;
        }
        if(p->lacp.seen && now - p->lacp.lastRx > Seconds(3))
        {
            p->lacp.seen = false;
            if(p->lacp.synced)
                changed = true;
            p->lacp.synced = false;
            p->lacp.partnerState = 0;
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
    if(!port || !port->lacp.member || !port->link)
        return;
    if(!port->lacp.active && !port->lacp.seen)
        return;

    std::size_t idx = 0;
    std::size_t count = 0;
    for(std::size_t i = 0; i < portList.size(); ++i)
    {
        if(portList[i] == port)
            idx = i;
        if(portList[i]->lacp.member && portList[i]->lacp.key == port->lacp.key)
            ++count;
    }

    LacpPacket pkt;
    pkt.actor.systemPriority = 32768;
    pkt.actor.system = ComputeBridgeMac();
    pkt.actor.key = port->lacp.key;
    pkt.actor.portPriority = 1;
    pkt.actor.port = uint16_t(idx + 1);
    pkt.actor.state = 0x01;
    if(count > 1)
        pkt.actor.state |= 0x04;
    if(port->lacp.seen)
        pkt.actor.state |= 0x08;
    if(port->lacp.synced)
        pkt.actor.state |= 0x10 | 0x20;

    pkt.partner.system = port->lacp.partnerSystem;
    pkt.partner.key = port->lacp.partnerKey;
    pkt.partner.port = port->lacp.partnerPort;
    pkt.partner.state = port->lacp.partnerState;

    port->Send(std::make_shared<const EthernetFrame>(
        LacpMac(), port->mac, EthernetFrame::kSlow, pkt.ToBytes()));
}

void Switch::HandleLacp(Port *port, const EthernetFrame &frame)
{
    if(!port || !port->lacp.member)
        return;

    LacpPacket pkt;
    if(!LacpPacket::TryFromBytes(frame.payload, pkt))
        return;
    if(pkt.actor.key == 0 || pkt.actor.key != port->lacp.key)
        return;

    port->lacp.seen = true;
    port->lacp.synced = true;
    port->lacp.lastRx = clock ? clock->Now() : 0;
    port->lacp.partnerKey = pkt.actor.key;
    port->lacp.partnerPort = pkt.actor.port;
    port->lacp.partnerSystem = pkt.actor.system;
    port->lacp.partnerState = pkt.actor.state;
}

Port *Switch::LacpSelect(uint16_t key, const Mac &hash, Port *except)
{
    std::vector<Port*> members;
    for(Port *p : portList)
        if(p != except && p->lacp.member && p->lacp.key == key &&
           p->lacp.synced && p->link)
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
