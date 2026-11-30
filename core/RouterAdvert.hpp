#pragma once

#include "Ipv6.hpp"
#include <cstdint>
#include <vector>

struct RaPrefixInfo
{
    Ipv6 prefix;
    uint8_t prefixLen = 64;
    uint32_t validLifetime = 2592000;
    uint32_t preferredLifetime = 604800;
    bool autonomous = true;
    bool onLink = true;
};

std::vector<uint8_t> BuildRouterAdvert(uint16_t routerLifetime,
                                       const RaPrefixInfo &prefix);
bool ParseRouterAdvert(const std::vector<uint8_t> &payload,
                       uint16_t &routerLifetime, RaPrefixInfo &prefix);
