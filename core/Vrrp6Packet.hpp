#pragma once

#include "Ipv6.hpp"
#include <cstdint>
#include <vector>

struct Vrrp6Packet
{
    static constexpr uint8_t kVersion = 3;
    static constexpr uint8_t kAdvertisement = 1;

    uint8_t version = kVersion;
    uint8_t type = kAdvertisement;
    uint8_t vrid = 0;
    uint8_t priority = 100;
    uint8_t count = 1;
    uint16_t advertInterval = 1;
    uint16_t checksum = 0;
    std::vector<Ipv6> addresses;

    std::vector<uint8_t> ToBytes(const Ipv6 &src, const Ipv6 &dst) const;
    static bool TryFromBytes(const std::vector<uint8_t> &buf, Vrrp6Packet &out,
                             const Ipv6 &src, const Ipv6 &dst);
    bool operator==(const Vrrp6Packet &o) const;
};
