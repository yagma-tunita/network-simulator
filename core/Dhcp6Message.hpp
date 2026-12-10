#pragma once

#include <cstdint>
#include <vector>

struct Dhcp6Option
{
    uint16_t code = 0;
    std::vector<uint8_t> data;
};

struct Dhcp6Message
{
    enum Type : uint8_t
    {
        Solicit = 1,
        Advertise = 2,
        Request = 3,
        Renew = 5,
        Reply = 7,
        Release = 8,
        InformationRequest = 11,
        RelayForward = 12,
        RelayReply = 13
    };

    uint8_t type = Solicit;
    uint32_t transactionId = 0;
    std::vector<Dhcp6Option> options;

    std::vector<uint8_t> ToBytes() const;
    static bool TryFromBytes(const std::vector<uint8_t> &buf, Dhcp6Message &out);
    bool operator==(const Dhcp6Message &o) const;

    const Dhcp6Option *Find(uint16_t code) const;
};
