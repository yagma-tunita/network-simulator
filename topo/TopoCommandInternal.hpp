#pragma once

#include "Topology.hpp"
#include "../device/Device.hpp"
#include "../device/EndDevice.hpp"
#include "../device/Switch.hpp"
#include "../device/Router.hpp"
#include "../device/Port.hpp"
#include "../link/Link.hpp"
#include "../engine/Engine.hpp"
#include "../engine/Event.hpp"
#include "../engine/Scheduler.hpp"
#include "../engine/Clock.hpp"
#include "../core/Ipv4.hpp"
#include "../core/Ipv4Subnet.hpp"
#include "../core/Ipv6.hpp"
#include "../core/Ipv6Subnet.hpp"
#include "../core/IpPacket.hpp"
#include "../core/Mac.hpp"
#include "../core/TimeUnits.hpp"
#include <functional>
#include <string>
#include <utility>
#include <vector>

using TopoCmdHandler = void (*)(Topology &, const std::vector<std::string> &);

struct TopoCmdEntry
{
    const char *name;
    TopoCmdHandler fn;
};

void RegisterTopoCoreCommands(std::vector<TopoCmdEntry> &out);
void RegisterTopoL2Commands(std::vector<TopoCmdEntry> &out);
void RegisterTopoL3Commands(std::vector<TopoCmdEntry> &out);
void RegisterTopoServicesCommands(std::vector<TopoCmdEntry> &out);
void RegisterTopoHardwareCommands(std::vector<TopoCmdEntry> &out);

struct FaultOnceEvent : Event
{
    std::function<void()> fn;
    std::shared_ptr<FaultCancel> cancel;
    FaultOnceEvent(std::function<void()> f, std::shared_ptr<FaultCancel> c)
        : fn(std::move(f)), cancel(std::move(c)) {}
    void Execute(Engine &) override
    {
        if(!cancel->cancelled && fn)
            fn();
    }
    const char *Name() const override { return "fault-at"; }
};

struct FaultRepeatEvent : Event
{
    std::function<void()> fn;
    std::shared_ptr<FaultCancel> cancel;
    uint64_t period = 0;
    uint64_t remaining = 0;
    FaultRepeatEvent(std::function<void()> f, std::shared_ptr<FaultCancel> c,
                     uint64_t per, uint64_t count)
        : fn(std::move(f)), cancel(std::move(c)), period(per), remaining(count) {}
    void Execute(Engine &e) override
    {
        if(cancel->cancelled)
            return;
        if(fn)
            fn();
        if(remaining == 1)
            return;
        if(remaining > 1)
            --remaining;
        e.ScheduleAfter(period,
            std::make_unique<FaultRepeatEvent>(fn, cancel, period, remaining));
    }
    const char *Name() const override { return "fault-every"; }
};

struct FaultFlapEvent : Event
{
    Port *port = nullptr;
    std::shared_ptr<FaultCancel> cancel;
    uint64_t downTicks = 0;
    uint64_t upTicks = 0;
    bool goingDown = true;
    FaultFlapEvent(Port *p, std::shared_ptr<FaultCancel> c, uint64_t down,
                   uint64_t up, bool nextDown = true)
        : port(p), cancel(std::move(c)), downTicks(down), upTicks(up),
          goingDown(nextDown) {}
    void Execute(Engine &e) override
    {
        if(cancel->cancelled || !port)
            return;
        port->SetPortDown(goingDown);
        if(goingDown)
            ++port->fault.injected;
        else
            ++port->fault.recovered;
        goingDown = !goingDown;
        e.ScheduleAfter(goingDown ? downTicks : upTicks,
            std::make_unique<FaultFlapEvent>(port, cancel, downTicks, upTicks,
                                             goingDown));
    }
    const char *Name() const override { return "fault-flap"; }
};

const char *DeviceKind(const Device *d);
const char *ProtoName(uint8_t proto);
const char *OspfIfName(uint8_t s);
const char *OspfNbrName(uint8_t s);
const char *TcpStateName(int s);
const char *PortState(const Port *p);
uint64_t ParseLinkRate(const std::string &s);
uint32_t ParseBgpCommunity(const std::string &s);
uint64_t ParseBgpRouteTarget(const std::string &s);
Mac MakeMac(std::uint32_t id);
void GenerateTree(Topology &topo, unsigned depth, unsigned fanout);
std::pair<std::string, std::size_t> ParsePortRef(const std::string &s);
void ParseIpPrefix(const std::string &s, Ipv4 &ip, uint8_t &prefix);
