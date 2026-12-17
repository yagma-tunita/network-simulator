#include "../Router.hpp"
#include "../Port.hpp"
#include "../../core/Icmpv6Message.hpp"
#include "../../core/Ipv6Packet.hpp"
#include "../../core/Vrrp6Packet.hpp"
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

    struct Vrrp6TickEvent : Event
    {
        Router *router;
        uint64_t gen;

        Vrrp6TickEvent(Router *r, uint64_t g) : router(r), gen(g) {}

        void Execute(Engine &) override { router->Vrrp6Tick(gen); }
        const char *Name() const override { return "vrrp6"; }
    };

    Mac AdvertMac6()
    {
        return Mac(0x33, 0x33, 0x00, 0x00, 0x00, 0x12);
    }

    Mac AllNodesMac6()
    {
        return Mac(0x33, 0x33, 0x00, 0x00, 0x00, 0x01);
    }

    Ipv6 AllVrrp6()
    {
        return Ipv6("ff02::12");
    }

    Ipv6 AllNodes6()
    {
        return Ipv6("ff02::1");
    }

    uint64_t Skew(uint8_t priority)
    {
        return Seconds(uint64_t(255 - priority) / 64);
    }
}

void Router::StartVrrp6()
{
    ++vrrp6Gen;
    uint64_t now = clock ? clock->Now() : 0;
    for(Vrrp6Group &g : vrrp6Groups)
    {
        if(g.state != Vrrp6Group::Init)
            continue;
        g.state = Vrrp6Group::Backup;
        g.masterDownUntil = now + kMasterDown + Skew(g.priority);
    }
    if(vrrp6Groups.empty() || !scheduler)
        return;
    scheduler->ScheduleAfter(kAdvertInterval,
        std::make_unique<Vrrp6TickEvent>(this, vrrp6Gen));
}

void Router::Vrrp6Tick(uint64_t gen)
{
    if(gen != vrrp6Gen)
        return;

    uint64_t now = clock ? clock->Now() : 0;
    for(Vrrp6Group &g : vrrp6Groups)
    {
        if(!g.port || !g.port->link || !g.port->hasIp6)
        {
            if(g.state == Vrrp6Group::Master)
                g.state = Vrrp6Group::Init;
            continue;
        }

        if(g.state == Vrrp6Group::Init)
        {
            g.state = Vrrp6Group::Backup;
            g.masterDownUntil = now + kMasterDown + Skew(g.priority);
        }
        else if(g.state == Vrrp6Group::Master)
        {
            if(now >= g.nextAdvert)
            {
                SendVrrp6Advert(g);
                g.nextAdvert = now + kAdvertInterval;
            }
        }
        else if(g.state == Vrrp6Group::Backup &&
                now >= g.masterDownUntil)
        {
            g.state = Vrrp6Group::Master;
            g.masterIp = g.port->ip6;
            SendVrrp6Gratuitous(g);
            SendVrrp6Advert(g);
            g.nextAdvert = now + kAdvertInterval;
        }
    }

    if(!vrrp6Groups.empty() && scheduler)
        scheduler->ScheduleAfter(kAdvertInterval,
            std::make_unique<Vrrp6TickEvent>(this, vrrp6Gen));
}

void Router::SendVrrp6Advert(Vrrp6Group &g)
{
    if(!g.port || !g.port->hasIp6)
        return;

    Vrrp6Packet p;
    p.vrid = g.vrid;
    p.priority = g.priority;
    p.advertInterval = uint16_t(kAdvertIntervalSec);
    p.addresses = { g.vip };
    std::vector<uint8_t> payload = p.ToBytes(g.port->ip6, AllVrrp6());

    Ipv6Packet ip(g.port->ip6, AllVrrp6(), 112, payload);
    ip.hopLimit = 255;
    g.port->Send(std::make_shared<const EthernetFrame>(
        AdvertMac6(), g.port->mac, EthernetFrame::kIPv6, ip.ToBytes()));
}

void Router::SendVrrp6Gratuitous(Vrrp6Group &g)
{
    if(!g.port)
        return;
    Icmpv6Message na;
    na.type = Icmpv6Message::kNeighborAdvert;
    na.ndFlags = 0x60000000u;
    na.target = g.vip;
    na.options = NdpLinkLayerOption(2, Vrrp6VirtualMac(g.vrid));
    SendIcmp6(g.port, g.vip, AllNodes6(), AllNodesMac6(), na);
}

Mac Router::Vrrp6VirtualMac(uint8_t vrid)
{
    return Mac(0x00, 0x00, 0x5e, 0x00, 0x02, vrid);
}

void Router::HandleVrrp6(Port *ingress, const Ipv6Packet &pkt,
                         const Mac &srcMac)
{
    (void)srcMac;
    if(!ingress)
        return;

    Vrrp6Packet p;
    if(!Vrrp6Packet::TryFromBytes(pkt.payload, p, pkt.srcIp, pkt.dstIp))
        return;
    if(p.addresses.empty())
        return;

    uint64_t now = clock ? clock->Now() : 0;
    for(Vrrp6Group &g : vrrp6Groups)
    {
        if(g.port != ingress || g.vrid != p.vrid || !(g.vip == p.addresses[0]))
            continue;
        if(pkt.srcIp == ingress->ip6)
            return;

        uint64_t down = now + Seconds(kMasterDownSec * uint64_t(p.advertInterval));
        bool senderWins = p.priority > g.priority ||
                          (p.priority == g.priority &&
                           ingress->ip6 < pkt.srcIp);
        if(senderWins)
        {
            g.state = Vrrp6Group::Backup;
            g.masterIp = pkt.srcIp;
            g.masterDownUntil = down;
        }
        else if(g.state != Vrrp6Group::Master)
        {
            g.masterIp = pkt.srcIp;
            g.masterDownUntil = down;
        }
        return;
    }
}

Vrrp6Group *Router::Vrrp6MasterOnPort(Port *port, const Ipv6 &vip)
{
    for(Vrrp6Group &g : vrrp6Groups)
        if(g.port == port && g.state == Vrrp6Group::Master && g.vip == vip)
            return &g;
    return nullptr;
}
