#pragma once

#include <algorithm>
#include <cstdint>
#include <map>
#include <vector>

struct Port;

namespace PimNbrUtil
{
    template <typename Addr, typename Nbr>
    void Hear(std::map<Port *, std::vector<Nbr>> &nbrs, Port *port,
              const Addr &ip, uint8_t priority, uint64_t now)
    {
        std::vector<Nbr> &list = nbrs[port];
        for(Nbr &n : list)
            if(n.ip == ip)
            {
                n.priority = priority;
                n.expires = now + 105;
                return;
            }
        Nbr n;
        n.ip = ip;
        n.priority = priority;
        n.expires = now + 105;
        list.push_back(n);
    }

    template <typename Nbr>
    void Expire(std::map<Port *, std::vector<Nbr>> &nbrs, uint64_t now)
    {
        for(auto &kv : nbrs)
            kv.second.erase(
                std::remove_if(kv.second.begin(), kv.second.end(),
                    [&](const Nbr &n) { return n.expires <= now; }),
                kv.second.end());
    }

    template <typename Addr, typename Nbr, typename Less>
    Addr Elect(const std::vector<Nbr> &nbrs, const Addr &self,
               uint8_t selfPriority, Less less)
    {
        Addr winner = self;
        uint8_t bestPri = selfPriority;
        for(const Nbr &n : nbrs)
            if(n.priority > bestPri ||
               (n.priority == bestPri && less(winner, n.ip)))
            {
                winner = n.ip;
                bestPri = n.priority;
            }
        return winner;
    }
}
