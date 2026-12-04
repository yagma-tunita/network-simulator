#include "../Router.hpp"
#include "../Port.hpp"
#include "../../core/Ipv6Subnet.hpp"
#include <algorithm>
#include <map>

namespace
{
    bool Bgp6Better(const Bgp6Path &a, const Bgp6Path &b)
    {
        if(a.localPref != b.localPref)
            return a.localPref > b.localPref;
        if(a.asPath.size() != b.asPath.size())
            return a.asPath.size() < b.asPath.size();
        if(a.origin != b.origin)
            return a.origin < b.origin;
        if(a.med != b.med)
            return a.med < b.med;
        if(a.ebgp != b.ebgp)
            return a.ebgp;
        return a.peer.value > b.peer.value;
    }
}

void Router::BgpAddPath6(const Bgp6Path &path)
{
    bgp6Paths.push_back(path);
    BgpSelect6();
    BgpRefreshAdvertisements();
}

void Router::BgpWithdraw6(const Ipv4 &peer, const Ipv6Subnet &prefix)
{
    bgp6Paths.erase(std::remove_if(bgp6Paths.begin(), bgp6Paths.end(),
                    [&](const Bgp6Path &p) {
                        return p.peer == peer && p.prefix == prefix;
                    }), bgp6Paths.end());
    BgpSelect6();
    BgpRefreshAdvertisements();
}

void Router::BgpWithdrawPeer6(const Ipv4 &peer)
{
    bgp6Paths.erase(std::remove_if(bgp6Paths.begin(), bgp6Paths.end(),
                    [&](const Bgp6Path &p) { return p.peer == peer; }),
                    bgp6Paths.end());
    BgpSelect6();
    BgpRefreshAdvertisements();
}

void Router::BgpSelect6()
{
    bgp6Rib.clear();
    route6.erase(std::remove_if(route6.begin(), route6.end(),
                 [](const Ipv6Route &r) { return r.bgp6; }),
                 route6.end());

    std::map<Ipv6Subnet, const Bgp6Path *> best;
    for(const Bgp6Path &p : bgp6Paths)
    {
        auto it = best.find(p.prefix);
        if(it == best.end() || Bgp6Better(p, *it->second))
            best[p.prefix] = &p;
    }

    for(const auto &kv : best)
    {
        const Bgp6Path &p = *kv.second;
        bgp6Rib.push_back(Bgp6Selected{ p.prefix, p.nextHop, p.peer,
                                        p.asPath, p.ebgp });
        if(!bgpEnabled || p.nextHop.IsAny())
            continue;
        Port *egress = PortForIpv6NextHop(p.nextHop);
        if(!egress)
            continue;
        Ipv6Route r(p.prefix, p.nextHop, false, egress);
        r.bgp6 = true;
        route6.push_back(r);
    }
}
