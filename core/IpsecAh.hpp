#pragma once

#include "Ipv6.hpp"
#include <cstdint>
#include <string>
#include <vector>

struct IpsecAh
{
    static constexpr uint8_t kNextHeader = 51;

    uint8_t nextHeader = 89;
    uint32_t spi = 1;
    uint32_t seq = 1;
    std::vector<uint8_t> payload;

    static std::size_t IcvLength(const std::string &alg);

    std::vector<uint8_t> ToBytes(const Ipv6 &src, const Ipv6 &dst,
                                 const std::string &alg,
                                 const std::string &key) const;
    static bool TryFromBytes(const std::vector<uint8_t> &buf,
                             const Ipv6 &src, const Ipv6 &dst,
                             const std::string &alg, const std::string &key,
                             IpsecAh &out);
};
