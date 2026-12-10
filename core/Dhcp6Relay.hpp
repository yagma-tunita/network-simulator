#pragma once

#include "Ipv6.hpp"
#include "Dhcp6Message.hpp"
#include <cstdint>
#include <vector>

struct Dhcp6RelayMessage
{
    static constexpr uint8_t kRelayForward = 12;
    static constexpr uint8_t kRelayReply = 13;

    uint8_t type = kRelayForward;
    uint8_t hopCount = 0;
    Ipv6 linkAddress;
    Ipv6 peerAddress;
    std::vector<Dhcp6Option> options;

    std::vector<uint8_t> ToBytes() const;
    static bool TryFromBytes(const std::vector<uint8_t> &buf,
                             Dhcp6RelayMessage &out);
    bool operator==(const Dhcp6RelayMessage &o) const;

    const Dhcp6Option *Find(uint16_t code) const;
};
