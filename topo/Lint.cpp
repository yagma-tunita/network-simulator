#include "Lint.hpp"
#include "Topology.hpp"
#include "../device/Device.hpp"
#include "../device/Port.hpp"
#include "../device/EndDevice.hpp"
#include "../device/Switch.hpp"
#include "../device/Router.hpp"
#include "../link/Link.hpp"
#include "../core/Ipv6Subnet.hpp"

#include <map>
#include <queue>
#include <set>
#include <string>

namespace
{
    std::string DeviceName(Topology &topo, const Device *d)
    {
        for(const auto &kv : topo.devices)
            if(kv.second.get() == d)
                return kv.first;
        return "?";
    }
}

int LintTopology(Topology &topo, bool strict, std::ostream &out)
{
    int errors = 0;
    int warns = 0;
    auto Error = [&](const std::string &s) {
        out << "  error: " << s << "\n";
        ++errors;
    };
    auto Warn = [&](const std::string &s) {
        out << "  warn: " << s << "\n";
        ++warns;
    };

    if(topo.devices.empty())
    {
        Error("topology has no devices");
        out << "lint: 1 errors, 0 warnings\nlint: failed\n";
        return 1;
    }

    std::map<uint32_t, std::string> ip4s;
    std::map<Ipv6, std::string> ip6s;
    std::map<Mac, std::string> macs;
    std::map<Device *, std::set<Device *>> adj;

    for(const auto &kv : topo.devices)
    {
        Device *d = kv.second.get();
        const std::string &name = kv.first;
        if(d->portList.empty())
            Warn(name + " has no ports");
        bool anyIp = false;
        for(std::size_t i = 0; i < d->portList.size(); ++i)
        {
            Port *p = d->portList[i];
            std::string where = name + ":p" + std::to_string(i);
            anyIp = anyIp || p->hasIp || p->hasIp6;
            if(!p->link)
                Warn(where + " is not connected");
            else if(p->link->Other(p) && p->link->Other(p)->owner)
                adj[d].insert(p->link->Other(p)->owner);
            if(p->hasIp)
            {
                auto it = ip4s.find(p->ip.value);
                if(it != ip4s.end())
                    Error("duplicate IPv4 " + p->ip.ToString() + " on " +
                          where + " and " + it->second);
                else
                    ip4s[p->ip.value] = where;
            }
            if(p->hasIp6)
            {
                auto it = ip6s.find(p->ip6);
                if(it != ip6s.end())
                    Error("duplicate IPv6 " + p->ip6.ToString() + " on " +
                          where + " and " + it->second);
                else
                    ip6s[p->ip6] = where;
            }
            auto mit = macs.find(p->mac);
            if(mit != macs.end())
                Error("duplicate MAC " + p->mac.ToString() + " on " +
                      where + " and " + mit->second);
            else
                macs[p->mac] = where;
        }
        if(!anyIp)
        {
            if(dynamic_cast<EndDevice *>(d))
                Warn(name + " has no IPv4/IPv6 address");
            else if(dynamic_cast<Router *>(d))
                Warn(name + " has no IPv4/IPv6 address");
        }

        EndDevice *e = dynamic_cast<EndDevice *>(d);
        if(e && e->hasGateway)
        {
            bool onLink = false;
            for(Port *p : e->portList)
                if(p->hasIp && p->subnet.Contains(e->gateway))
                    onLink = true;
            if(!onLink)
                Warn(name + " gateway " + e->gateway.ToString() +
                     " is not on a connected IPv4 subnet");
        }
        if(e && e->hasGateway6)
        {
            bool onLink = false;
            for(Port *p : e->portList)
                if(p->hasIp6 &&
                   Ipv6Subnet(p->ip6, p->prefix6).Contains(e->gateway6))
                    onLink = true;
            if(!onLink)
                Warn(name + " gateway6 " + e->gateway6.ToString() +
                     " is not on a connected IPv6 subnet");
        }

        Router *r = dynamic_cast<Router *>(d);
        if(!r)
            continue;
        for(const Route &rt : r->routeTable)
            if(!rt.direct && r->PortForNextHop(rt.nextHop) == nullptr)
                Error(name + " static route next-hop " +
                      rt.nextHop.ToString() + " is unreachable");
        for(const Ipv6Route &rt : r->route6)
            if(!rt.direct && r->PortForIpv6NextHop(rt.nextHop) == nullptr)
                Error(name + " IPv6 route next-hop " +
                      rt.nextHop.ToString() + " is unreachable");
        for(const auto &peer : r->bgpNeighbors)
            if(r->FindRoute(peer.first) == nullptr)
                Warn(name + " BGP peer " + peer.first.ToString() +
                     " is not routable");
        if(r->ospfEnabled)
        {
            std::size_t n = 0;
            for(const auto &ifc : r->ospfIfaces)
                n += ifc.neighbors.size();
            if(n == 0)
                Warn(name + " has OSPF enabled but no neighbors");
        }
        if(r->ospf6Enabled)
        {
            std::size_t n = 0;
            for(const auto &ifc : r->ospf6Ifaces)
                n += ifc.neighbors.size();
            if(n == 0)
                Warn(name + " has OSPFv3 enabled but no neighbors");
        }
        if(r->pimEnabled && r->pimOutPorts.empty())
            Warn(name + " has PIM enabled but no groups");
        if(r->pim6Enabled && r->pim6OutPorts.empty())
            Warn(name + " has PIM6 enabled but no groups");
        for(const VrrpGroup &g : r->vrrpGroups)
        {
            bool onLink = false;
            for(Port *p : r->portList)
                if(p->hasIp && p->subnet.Contains(g.vip))
                    onLink = true;
            if(!onLink)
                Warn(name + " VRRP VIP " + g.vip.ToString() +
                     " is not on a connected subnet");
        }
    }

    if(topo.devices.size() > 1)
    {
        std::set<Device *> seen;
        Device *first = topo.devices.begin()->second.get();
        std::queue<Device *> q;
        q.push(first);
        seen.insert(first);
        while(!q.empty())
        {
            Device *d = q.front();
            q.pop();
            for(Device *n : adj[d])
                if(seen.insert(n).second)
                    q.push(n);
        }
        if(seen.size() != topo.devices.size())
            Warn("topology has " + std::to_string(topo.devices.size() - seen.size()) +
                 " device(s) disconnected from " +
                 DeviceName(topo, first));
    }

    out << "lint: " << errors << " errors, " << warns << " warnings\n";
    if(errors > 0 || (strict && warns > 0))
    {
        out << "lint: failed\n";
        return 1;
    }
    out << "lint: ok\n";
    return 0;
}
