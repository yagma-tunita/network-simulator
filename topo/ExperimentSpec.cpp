#include "ExperimentSpec.hpp"
#include <map>

void AppendTopologyCommands(const ExperimentSpec &spec,
                            std::vector<std::string> &cmds)
{
    for(const DeviceSpec &d : spec.devices)
        cmds.push_back("add-device " + d.name + " " + d.kind);

    std::map<std::string, int> nextPort;
    for(const PortSpec &p : spec.ports)
    {
        std::string cmd = "add-port " + p.device + " " + p.mac;
        if(!p.ip.empty())
            cmd += " " + p.ip + "/" + std::to_string(p.prefix);
        cmds.push_back(std::move(cmd));

        const std::string ref = p.device + ":" + std::to_string(nextPort[p.device]++);
        if(!p.ip6.empty())
            cmds.push_back("set-ip6 " + ref + " " + p.ip6 + "/" +
                           std::to_string(p.prefix6));
        if(p.tagged)
            cmds.push_back("set-trunk " + ref + " " + std::to_string(p.vlan));
        else if(p.vlan != 0)
            cmds.push_back("set-vlan " + ref + " " + std::to_string(p.vlan));
    }

    for(const LinkSpec &l : spec.links)
        cmds.push_back("connect " + l.aDevice + ":" + std::to_string(l.aPort) + " " +
                       l.bDevice + ":" + std::to_string(l.bPort) + " " +
                       std::to_string(l.delay));
}