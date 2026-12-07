#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

#include "../../core/Ipv4.hpp"
#include "../../core/Ipv6.hpp"

namespace PimRp
{
    inline uint32_t Hash(const Ipv4 &group, const Ipv4 &rp)
    {
        uint32_t h = 0;
        for(int i = 0; i < 4; ++i)
        {
            uint8_t g = uint8_t(group.value >> (8 * i));
            uint8_t r = uint8_t(rp.value >> (8 * i));
            h = (h * 33u) ^ uint32_t(g ^ r);
        }
        return h;
    }

    inline uint32_t Hash(const Ipv6 &group, const Ipv6 &rp)
    {
        uint32_t h = 0;
        for(int i = 0; i < 16; ++i)
            h = (h * 33u) ^ uint32_t(group.bytes[i] ^ rp.bytes[i]);
        return h;
    }

    template <typename Addr, typename Adv, typename ContainsFn, typename LessFn>
    const Adv *BestForGroup(const std::vector<Adv> &set, const Addr &group,
                            ContainsFn contains, LessFn less)
    {
        const Adv *best = nullptr;
        for(const Adv &a : set)
        {
            if(!contains(a.group, a.prefixLen, group))
                continue;
            if(!best || a.prefixLen > best->prefixLen)
            {
                best = &a;
                continue;
            }
            if(a.prefixLen < best->prefixLen)
                continue;
            if(a.priority > best->priority)
            {
                best = &a;
                continue;
            }
            if(a.priority < best->priority)
                continue;
            uint32_t ha = Hash(group, a.rp);
            uint32_t hb = Hash(group, best->rp);
            if(ha < hb || (ha == hb && less(a.rp, best->rp)))
                best = &a;
        }
        return best;
    }

    template <typename Adv>
    void Upsert(std::vector<Adv> &set, const Adv &adv)
    {
        for(Adv &a : set)
            if(a.rp == adv.rp && a.group == adv.group &&
               a.prefixLen == adv.prefixLen)
            {
                a.priority = adv.priority;
                return;
            }
        set.push_back(adv);
    }

    template <typename Adv>
    bool SameSet(const std::vector<Adv> &a, const std::vector<Adv> &b)
    {
        if(a.size() != b.size())
            return false;
        for(std::size_t i = 0; i < a.size(); ++i)
            if(!(a[i].rp == b[i].rp && a[i].priority == b[i].priority &&
                 a[i].group == b[i].group && a[i].prefixLen == b[i].prefixLen))
                return false;
        return true;
    }
}
