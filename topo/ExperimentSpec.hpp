#pragma once

#include <cstdint>
#include <string>
#include <vector>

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
};

struct LinkSpec
{
    std::string aDevice;
    int aPort = 0;
    std::string bDevice;
    int bPort = 0;
    uint64_t delay = 1;
};

struct ExperimentSpec
{
    std::vector<DeviceSpec> devices;
    std::vector<PortSpec> ports;
    std::vector<LinkSpec> links;
};

void AppendTopologyCommands(const ExperimentSpec &spec,
                            std::vector<std::string> &cmds);