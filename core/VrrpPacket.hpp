#pragma once

#include "Ipv4.hpp"
#include <cstdint>
#include <vector>

struct VrrpPacket
{
    static constexpr uint8_t kVersion = 2;
    static constexpr uint8_t kAdvertisement = 1;

    uint8_t version = kVersion;
    uint8_t type = kAdvertisement;
    uint8_t vrid = 0;
    uint8_t priority = 100;
    uint8_t count = 1;
    uint8_t authType = 0;
    uint8_t advertInterval = 1;
    uint16_t checksum = 0;
    std::vector<Ipv4> addresses;

    std::vector<uint8_t> ToBytes() const;
    static bool TryFromBytes(const std::vector<uint8_t> &buf, VrrpPacket &out);
    bool operator==(const VrrpPacket &o) const;
};
