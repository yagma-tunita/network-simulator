#pragma once

#include "Mac.hpp"
#include <cstdint>
#include <vector>

struct LacpInfo
{
    uint16_t systemPriority = 32768;
    Mac system;
    uint16_t key = 0;
    uint16_t portPriority = 1;
    uint16_t port = 1;
    uint8_t state = 0;
};

struct LacpPacket
{
    static constexpr uint8_t kSubtype = 1;
    static constexpr uint8_t kVersion = 1;

    uint8_t subtype = kSubtype;
    uint8_t version = kVersion;
    LacpInfo actor;
    LacpInfo partner;

    std::vector<uint8_t> ToBytes() const;
    static bool TryFromBytes(const std::vector<uint8_t> &buf, LacpPacket &out);
    bool operator==(const LacpPacket &o) const;
};
