#include "ExperimentSpec.hpp"
#include <map>
#include <sstream>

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
        if(p.nicRateBps != 0)
            cmds.push_back("set-nic " + p.device + " rate " +
                           std::to_string(p.nicRateBps));
    }

    for(const LinkSpec &l : spec.links)
    {
        const std::string aRef = l.aDevice + ":" + std::to_string(l.aPort);
        const std::string bRef = l.bDevice + ":" + std::to_string(l.bPort);
        cmds.push_back("connect " + aRef + " " + bRef + " " +
                       std::to_string(l.delay) + "ns");
        if(l.rateBps != 10000000000ull)
            cmds.push_back("set-link " + aRef + " rate " + std::to_string(l.rateBps));
    }

    for(const SwitchSpec &s : spec.switches)
    {
        cmds.push_back("set-bridge " + s.device + " " + std::to_string(s.priority));
        cmds.push_back("set-stp-mode " + s.device + " " + s.mode);
        if(s.enabled)
            cmds.push_back("set-stp " + s.device + " on");
        if(s.fabricDelay != 0)
            cmds.push_back("switch-delay " + s.device + " " +
                           std::to_string(s.fabricDelay) + "ns");
        if(s.fabricSpeedup > 0.0)
        {
            std::ostringstream ss;
            ss << s.fabricSpeedup;
            cmds.push_back("switch-speedup " + s.device + " " + ss.str());
        }
    }

    for(const RouteSpec &r : spec.routes)
        cmds.push_back("add-route " + r.router + " " + r.dst + " " + r.next);

    for(const RouteSpec &r : spec.routes6)
        cmds.push_back("add-route6 " + r.router + " " + r.dst + " " + r.next);

    for(const QueueSpec &q : spec.queues)
    {
        std::string cmd = "port-queue " + q.port;
        if(q.queue != 0)
            cmd += " prio " + std::to_string(q.queue);
        cmd += " on " + std::to_string(q.bytes);
        if(q.packets != 0)
            cmd += " " + std::to_string(q.packets);
        if(q.mgmt != "tail-drop")
            cmd += " mgmt " + q.mgmt;
        if(q.ecn != 0)
            cmd += " ecn " + std::to_string(q.ecn);
        if(q.ecnMode != "threshold")
            cmd += " ecn-mode " + q.ecnMode;
        cmds.push_back(std::move(cmd));
        if(q.redMax != 0)
        {
            std::ostringstream prob;
            prob << q.redMaxP;
            cmds.push_back("port-queue " + q.port + " red " +
                           std::to_string(q.queue) + " " +
                           std::to_string(q.redMin) + " " +
                           std::to_string(q.redMax) + " " + prob.str());
        }
    }
}