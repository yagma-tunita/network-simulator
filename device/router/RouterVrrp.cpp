#include "../Router.hpp"
#include "../Port.hpp"
#include "../../core/ARP.hpp"
#include "../../core/EthernetFrame.hpp"
#include "../../core/VrrpPacket.hpp"
#include "../../engine/Clock.hpp"
#include "../../engine/Event.hpp"
#include "../../engine/Scheduler.hpp"
#include <memory>

namespace
{
    constexpr uint64_t kAdvertIntervalSec = 1;
    constexpr uint64_t kMasterDownSec = 3;
    constexpr uint64_t kAdvertInterval = Seconds(kAdvertIntervalSec);
    constexpr uint64_t kMasterDown = Seconds(kMasterDownSec);

    struct VrrpTickEvent : Event
    {
        Router *router;
        uint64_t gen;

        VrrpTickEvent(Router *r, uint64_t g) : router(r), gen(g) {}

        void Execute(Engine &) override { router->VrrpTick(gen); }
        const char *Name() const override { return "vrrp"; }
    };

    Mac AdvertMac()
    {
        return Mac(0x01, 0x00, 0x5e, 0x00, 0x00, 0x12);
    }

    Ipv4 AllVrrp()
    {
        return Ipv4(224, 0, 0, 18);
    }

    uint64_t Skew(uint8_t priority)
    {
        return Seconds(uint64_t(255 - priority) / 64);
    }
}

void Router::StartVrrp()
{
    ++vrrpGen;
    uint64_t now = clock ? clock->Now() : 0;
    for(VrrpGroup &g : vrrpGroups)
    {
        if(g.state != VrrpGroup::Init)
            continue;
        g.state = VrrpGroup::Backup;
        g.masterDownUntil = now + kMasterDown + Skew(g.priority);
    }
    if(vrrpGroups.empty() || !scheduler)
        return;
    scheduler->ScheduleAfter(kAdvertInterval,
        std::make_unique<VrrpTickEvent>(this, vrrpGen));
}

void Router::VrrpTick(uint64_t gen)
{
    if(gen != vrrpGen)
        return;

    uint64_t now = clock ? clock->Now() : 0;
    for(VrrpGroup &g : vrrpGroups)
    {
        if(!g.port || !g.port->link || !g.port->hasIp)
        {
            if(g.state == VrrpGroup::Master)
                g.state = VrrpGroup::Init;
            continue;
        }

        if(g.state == VrrpGroup::Init)
        {
            g.state = VrrpGroup::Backup;
            g.masterDownUntil = now + kMasterDown + Skew(g.priority);
        }
        else if(g.state == VrrpGroup::Master)
        {
            if(now >= g.nextAdvert)
            {
                SendVrrpAdvert(g);
                g.nextAdvert = now + kAdvertInterval;
            }
        }
        else if(g.state == VrrpGroup::Backup &&
                now >= g.masterDownUntil)
        {
            g.state = VrrpGroup::Master;
            g.masterIp = g.port->ip;
            SendVrrpGratuitous(g);
            SendVrrpAdvert(g);
            g.nextAdvert = now + kAdvertInterval;
        }
    }

    if(!vrrpGroups.empty() && scheduler)
        scheduler->ScheduleAfter(kAdvertInterval,
            std::make_unique<VrrpTickEvent>(this, vrrpGen));
}

void Router::SendVrrpAdvert(VrrpGroup &g)
{
    if(!g.port || !g.port->hasIp)
        return;

    VrrpPacket p;
    p.vrid = g.vrid;
    p.priority = g.priority;
    p.advertInterval = uint8_t(kAdvertIntervalSec);
    p.addresses = { g.vip };

    IpPacket ip(g.port->ip, AllVrrp(), IpPacket::kVrrp, p.ToBytes());
    ip.ttl = 255;
    g.port->Send(std::make_shared<const EthernetFrame>(
        AdvertMac(), g.port->mac, EthernetFrame::kIPv4, ip.ToBytes()));
}

void Router::SendVrrpGratuitous(VrrpGroup &g)
{
    if(!g.port)
        return;
    ARP req = ARP::MakeRequest(g.vip, VrrpVirtualMac(g.vrid), g.vip);
    g.port->Send(std::make_shared<const EthernetFrame>(
        Mac::Broadcast(), VrrpVirtualMac(g.vrid), EthernetFrame::kARP,
        req.ToBytes()));
}

Mac Router::VrrpVirtualMac(uint8_t vrid)
{
    return Mac(0x00, 0x00, 0x5e, 0x00, 0x01, vrid);
}

void Router::HandleVrrp(Port *ingress, const IpPacket &pkt, const Mac &srcMac)
{
    (void)srcMac;
    if(!ingress)
        return;

    VrrpPacket p;
    if(!VrrpPacket::TryFromBytes(pkt.payload, p))
        return;
    if(p.addresses.empty())
        return;

    uint64_t now = clock ? clock->Now() : 0;
    for(VrrpGroup &g : vrrpGroups)
    {
        if(g.port != ingress || g.vrid != p.vrid || !(g.vip == p.addresses[0]))
            continue;
        if(pkt.srcIp == ingress->ip)
            return;

        uint64_t down = now + Seconds(kMasterDownSec * uint64_t(p.advertInterval));
        bool senderWins = p.priority > g.priority ||
                          (p.priority == g.priority &&
                           pkt.srcIp.value > ingress->ip.value);
        if(senderWins)
        {
            g.state = VrrpGroup::Backup;
            g.masterIp = pkt.srcIp;
            g.masterDownUntil = down;
        }
        else if(g.state != VrrpGroup::Master)
        {
            g.masterIp = pkt.srcIp;
            g.masterDownUntil = down;
        }
        return;
    }
}

VrrpGroup *Router::VrrpMasterOnPort(Port *port, const Ipv4 &vip)
{
    for(VrrpGroup &g : vrrpGroups)
        if(g.port == port && g.state == VrrpGroup::Master && g.vip == vip)
            return &g;
    return nullptr;
}

void Router::OnLinkDown(Port *port)
{
    for(VrrpGroup &g : vrrpGroups)
        if(g.port == port)
            g.state = VrrpGroup::Init;
    StartVrrp();
    for(Vrrp6Group &g : vrrp6Groups)
        if(g.port == port)
            g.state = Vrrp6Group::Init;
    StartVrrp6();
    Ospf6LinkChange(port, false);
}

void Router::OnLinkUp(Port *port)
{
    for(VrrpGroup &g : vrrpGroups)
        if(g.port == port)
            g.state = VrrpGroup::Init;
    StartVrrp();
    for(Vrrp6Group &g : vrrp6Groups)
        if(g.port == port)
            g.state = Vrrp6Group::Init;
    StartVrrp6();

    auto it = raEnabled.find(port);
    if(it != raEnabled.end() && it->second)
        SendRa(port);

    Ospf6LinkChange(port, true);
}
