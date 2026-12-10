#pragma once

#include "Ipv6Packet.hpp"
#include <cstdint>
#include <vector>

struct Ipv6FragmentInfo
{
    uint8_t nextHeader = 0;
    uint32_t identification = 0;
    uint32_t offset = 0;
    bool more = false;
};

bool Ipv6ParseFragment(const Ipv6Packet &pkt, Ipv6FragmentInfo &out);
std::vector<Ipv6Packet> Ipv6FragmentPacket(const Ipv6Packet &pkt, uint16_t mtu);
