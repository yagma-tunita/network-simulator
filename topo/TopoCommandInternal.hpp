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

struct FaultAtEvent : Event
{
    std::function<void()> fn;
    explicit FaultAtEvent(std::function<void()> f) : fn(std::move(f)) {}
    void Execute(Engine &) override
    {
        if(fn)
            fn();
    }
    const char *Name() const override { return "fault-at"; }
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
