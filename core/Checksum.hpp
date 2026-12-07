#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

#include "Ipv4.hpp"
#include "Ipv6.hpp"

namespace Checksum
{
    uint32_t Sum(uint32_t sum, const uint8_t *data, std::size_t len);
    uint32_t Sum(uint32_t sum, const uint8_t *data, std::size_t len,
                 std::size_t skipOff, std::size_t skipLen);
    uint32_t Sum(const std::vector<uint8_t> &data, uint32_t sum = 0);

    uint16_t Finish(uint32_t sum);
    uint16_t Compute(const uint8_t *data, std::size_t len);
    uint16_t Compute(const std::vector<uint8_t> &data);
    uint16_t ComputeSkipping(const std::vector<uint8_t> &data,
                             std::size_t skipOff, std::size_t skipLen);

    uint32_t PseudoHeader6(const Ipv6 &src, const Ipv6 &dst,
                           uint32_t length, uint8_t nextHeader);
    uint16_t Compute6(const std::vector<uint8_t> &data, const Ipv6 &src,
                      const Ipv6 &dst, uint8_t nextHeader);
    uint16_t Compute6Skipping(const std::vector<uint8_t> &data,
                              const Ipv6 &src, const Ipv6 &dst,
                              uint8_t nextHeader,
                              std::size_t skipOff, std::size_t skipLen);

    uint32_t PseudoHeader4(const Ipv4 &src, const Ipv4 &dst,
                           uint8_t protocol, uint32_t length);
    uint16_t Compute4(const std::vector<uint8_t> &data, const Ipv4 &src,
                      const Ipv4 &dst, uint8_t protocol);

    uint16_t Fletcher(const std::vector<uint8_t> &data, std::size_t start);
}
