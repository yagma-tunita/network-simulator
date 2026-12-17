#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "../core/TimeUnits.hpp"

struct DeviceSpec
{
    std::string name;
    std::string kind;
};

struct PortSpec
{
    std::string device;
    std::string mac;
    std::string ip;
    int prefix = 0;
    std::string ip6;
    int prefix6 = 64;
    int vlan = 0;
    bool tagged = false;
    uint64_t nicRateBps = 0;
};

struct LinkSpec
{
    std::string aDevice;
    int aPort = 0;
    std::string bDevice;
    int bPort = 0;
    uint64_t delay = Seconds(1);
    uint64_t rateBps = 10000000000ull;
};

struct SwitchSpec
{
    std::string device;
    int priority = 32768;
    std::string mode = "stp";
    bool enabled = true;
    uint64_t fabricDelay = 0;
    double fabricSpeedup = 0.0;
};

struct RouteSpec
{
    std::string router;
    std::string dst;
    std::string next;
};

struct QueueSpec
{
    std::string port;
    uint32_t queue = 0;
    uint32_t packets = 0;
    uint32_t bytes = 0;
    uint32_t ecn = 0;
    std::string mgmt = "tail-drop";
    std::string ecnMode = "threshold";
    uint32_t redMin = 0;
    uint32_t redMax = 0;
    double redMaxP = 0.0;
};

struct ExperimentSpec
{
    std::vector<DeviceSpec> devices;
    std::vector<PortSpec> ports;
    std::vector<LinkSpec> links;
    std::vector<SwitchSpec> switches;
    std::vector<RouteSpec> routes;
    std::vector<RouteSpec> routes6;
    std::vector<QueueSpec> queues;
};

void AppendTopologyCommands(const ExperimentSpec &spec,
                            std::vector<std::string> &cmds);