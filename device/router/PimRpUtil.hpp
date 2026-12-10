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

    template <typename A>
    struct BootstrapAddr;

    template <>
    struct BootstrapAddr<Ipv4>
    {
        static constexpr std::size_t kSize = 4;
        static void Write(std::vector<uint8_t> &out, const Ipv4 &a)
        {
            for(int i = 0; i < 4; ++i)
                out.push_back(uint8_t(a.value >> (24 - 8 * i)));
        }
        static Ipv4 Read(const std::vector<uint8_t> &buf, std::size_t off)
        {
            return Ipv4((uint32_t(buf[off]) << 24) |
                        (uint32_t(buf[off + 1]) << 16) |
                        (uint32_t(buf[off + 2]) << 8) |
                        uint32_t(buf[off + 3]));
        }
    };

    template <>
    struct BootstrapAddr<Ipv6>
    {
        static constexpr std::size_t kSize = 16;
        static void Write(std::vector<uint8_t> &out, const Ipv6 &a)
        {
            out.insert(out.end(), a.bytes.begin(), a.bytes.end());
        }
        static Ipv6 Read(const std::vector<uint8_t> &buf, std::size_t off)
        {
            Ipv6 a;
            for(std::size_t i = 0; i < 16; ++i)
                a.bytes[i] = buf[off + i];
            return a;
        }
    };

    template <typename Addr, typename Adv>
    std::vector<uint8_t> EncodeBootstrap(const Addr &bsr, uint8_t priority,
                                         const std::vector<Adv> &set)
    {
        std::vector<uint8_t> payload;
        BootstrapAddr<Addr>::Write(payload, bsr);
        payload.push_back(priority);
        payload.push_back(uint8_t(set.size()));
        for(const Adv &a : set)
        {
            BootstrapAddr<Addr>::Write(payload, a.rp);
            payload.push_back(a.priority);
            BootstrapAddr<Addr>::Write(payload, a.group);
            payload.push_back(a.prefixLen);
        }
        return payload;
    }

    template <typename Addr, typename Adv>
    bool DecodeBootstrap(const std::vector<uint8_t> &payload, Addr &bsr,
                         uint8_t &priority, std::vector<Adv> &set)
    {
        const std::size_t as = BootstrapAddr<Addr>::kSize;
        if(payload.size() < as + 2)
            return false;
        std::size_t off = 0;
        bsr = BootstrapAddr<Addr>::Read(payload, off);
        off += as;
        priority = payload[off++];
        uint8_t count = payload[off++];
        if(payload.size() < off + std::size_t(count) * (2 * as + 2))
            return false;
        set.clear();
        for(uint8_t i = 0; i < count; ++i)
        {
            Adv a;
            a.rp = BootstrapAddr<Addr>::Read(payload, off);
            off += as;
            a.priority = payload[off++];
            a.group = BootstrapAddr<Addr>::Read(payload, off);
            off += as;
            a.prefixLen = payload[off++];
            set.push_back(a);
        }
        return true;
    }
}
