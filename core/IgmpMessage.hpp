#pragma once

#include "Ipv4.hpp"
#include <cstdint>
#include <vector>

struct IgmpMessage
{
    static constexpr uint8_t kQuery = 0x11;
    static constexpr uint8_t kReport = 0x16;
    static constexpr uint8_t kLeave = 0x17;

    uint8_t type = kReport;
    uint8_t maxResp = 0;
    uint16_t checksum = 0;
    Ipv4 group;

    std::vector<uint8_t> ToBytes() const;
    static bool TryFromBytes(const std::vector<uint8_t> &buf, IgmpMessage &out);
    bool operator==(const IgmpMessage &o) const;
};
