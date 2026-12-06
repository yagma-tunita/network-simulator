#pragma once

#include "Ipv4.hpp"
#include <cstdint>
#include <vector>

struct PimMessage
{
    static constexpr uint8_t kHello = 0;
    static constexpr uint8_t kRegister = 1;
    static constexpr uint8_t kRegisterStop = 2;
    static constexpr uint8_t kJoinPrune = 3;
    static constexpr uint8_t kAssert = 5;
    static constexpr uint8_t kCandidateRp = 8;

    uint8_t type = kHello;
    Ipv4 upstream;
    Ipv4 group;
    Ipv4 source;
    uint8_t action = 1;
    std::vector<uint8_t> payload;

    std::vector<uint8_t> ToBytes() const;
    static bool TryFromBytes(const std::vector<uint8_t> &buf, PimMessage &out);
    bool operator==(const PimMessage &o) const;
};
