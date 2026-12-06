#pragma once

#include "Ipv6.hpp"
#include <cstdint>
#include <vector>

struct Pim6Message
{
    static constexpr uint8_t kHello = 0;
    static constexpr uint8_t kRegister = 1;
    static constexpr uint8_t kRegisterStop = 2;
    static constexpr uint8_t kJoinPrune = 3;
    static constexpr uint8_t kAssert = 5;
    static constexpr uint8_t kCandidateRp = 8;

    uint8_t type = kHello;
    Ipv6 upstream;
    Ipv6 group;
    Ipv6 source;
    uint8_t action = 1;
    std::vector<uint8_t> payload;

    std::vector<uint8_t> ToBytes(const Ipv6 *src = nullptr,
                                 const Ipv6 *dst = nullptr) const;
    static bool TryFromBytes(const std::vector<uint8_t> &buf, Pim6Message &out,
                             const Ipv6 *src = nullptr,
                             const Ipv6 *dst = nullptr);
    bool operator==(const Pim6Message &o) const;
};
