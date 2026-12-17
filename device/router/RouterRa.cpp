#include "../Router.hpp"
#include "../Port.hpp"
#include "../../core/Icmpv6Message.hpp"
#include "../../core/Ipv6Subnet.hpp"
#include "../../core/RouterAdvert.hpp"
#include "../../engine/Clock.hpp"
#include "../../engine/Event.hpp"
#include "../../engine/Scheduler.hpp"
#include <memory>

namespace
{
    constexpr uint64_t kRaInterval = Seconds(30);

    struct RaEvent : Event
    {
        Router *router;
        uint64_t gen;

        RaEvent(Router *r, uint64_t g) : router(r), gen(g) {}

        void Execute(Engine &) override { router->RaTick(gen); }
        const char *Name() const override { return "ra"; }
    };

    Ipv6 AllNodes()
    {
        return Ipv6("ff02::1");
    }

    Mac AllNodesMac()
    {
        return Mac(0x33, 0x33, 0x00, 0x00, 0x00, 0x01);
    }
}

void Router::StartRa()
{
    ++raGen;
    bool any = false;
    for(const auto &kv : raEnabled)
        if(kv.second && kv.first && kv.first->link)
            any = true;
    if(!any || !scheduler)
        return;
    scheduler->ScheduleAfter(kRaInterval,
        std::make_unique<RaEvent>(this, raGen));
}

void Router::RaTick(uint64_t gen)
{
    if(gen != raGen)
        return;
    for(const auto &kv : raEnabled)
        if(kv.second)
            SendRa(kv.first);
    if(scheduler)
        scheduler->ScheduleAfter(kRaInterval,
            std::make_unique<RaEvent>(this, raGen));
}

void Router::SendRa(Port *port)
{
    if(!port || !port->hasIp6 || !port->link)
        return;

    RaPrefixInfo info;
    info.prefix = Ipv6Subnet(port->ip6, port->prefix6).network;
    info.prefixLen = port->prefix6;

    Icmpv6Message ra;
    ra.type = Icmpv6Message::kRouterAdvert;
    ra.payload = BuildRouterAdvert(1800, info);
    SendIcmp6(port, port->ip6, AllNodes(), AllNodesMac(), ra);
}
