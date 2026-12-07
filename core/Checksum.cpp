#include "Checksum.hpp"

namespace Checksum
{
    uint32_t Sum(uint32_t sum, const uint8_t *data, std::size_t len)
    {
        std::size_t i = 0;
        for(; i + 1 < len; i += 2)
            sum += (uint32_t(data[i]) << 8) | uint32_t(data[i + 1]);
        if(i < len)
            sum += uint32_t(data[i]) << 8;
        return sum;
    }

    uint32_t Sum(uint32_t sum, const uint8_t *data, std::size_t len,
                 std::size_t skipOff, std::size_t skipLen)
    {
        const std::size_t skipEnd = skipOff + skipLen;
        std::size_t i = 0;
        for(; i + 1 < len; i += 2)
        {
            if(i >= skipOff && i < skipEnd)
                continue;
            sum += (uint32_t(data[i]) << 8) | uint32_t(data[i + 1]);
        }
        if(i < len && !(i >= skipOff && i < skipEnd))
            sum += uint32_t(data[i]) << 8;
        return sum;
    }

    uint32_t Sum(const std::vector<uint8_t> &data, uint32_t sum)
    {
        return Sum(sum, data.data(), data.size());
    }

    uint16_t Finish(uint32_t sum)
    {
        while(sum >> 16)
            sum = (sum & 0xFFFFu) + (sum >> 16);
        return uint16_t(~sum & 0xFFFFu);
    }

    uint16_t Compute(const uint8_t *data, std::size_t len)
    {
        return Finish(Sum(0, data, len));
    }

    uint16_t Compute(const std::vector<uint8_t> &data)
    {
        return Finish(Sum(data));
    }

    uint16_t ComputeSkipping(const std::vector<uint8_t> &data,
                             std::size_t skipOff, std::size_t skipLen)
    {
        return Finish(Sum(0, data.data(), data.size(), skipOff, skipLen));
    }

    uint32_t PseudoHeader6(const Ipv6 &src, const Ipv6 &dst,
                           uint32_t length, uint8_t nextHeader)
    {
        uint32_t sum = 0;
        for(std::size_t i = 0; i < 16; i += 2)
            sum += (uint32_t(src.bytes[i]) << 8) | uint32_t(src.bytes[i + 1]);
        for(std::size_t i = 0; i < 16; i += 2)
            sum += (uint32_t(dst.bytes[i]) << 8) | uint32_t(dst.bytes[i + 1]);
        sum += (length >> 16) & 0xFFFFu;
        sum += length & 0xFFFFu;
        sum += nextHeader;
        return sum;
    }

    uint16_t Compute6(const std::vector<uint8_t> &data, const Ipv6 &src,
                      const Ipv6 &dst, uint8_t nextHeader)
    {
        uint32_t sum = PseudoHeader6(src, dst, uint32_t(data.size()),
                                     nextHeader);
        sum = Sum(sum, data.data(), data.size());
        return Finish(sum);
    }

    uint16_t Compute6Skipping(const std::vector<uint8_t> &data,
                              const Ipv6 &src, const Ipv6 &dst,
                              uint8_t nextHeader,
                              std::size_t skipOff, std::size_t skipLen)
    {
        uint32_t sum = PseudoHeader6(src, dst, uint32_t(data.size()),
                                     nextHeader);
        sum = Sum(sum, data.data(), data.size(), skipOff, skipLen);
        return Finish(sum);
    }

    uint32_t PseudoHeader4(const Ipv4 &src, const Ipv4 &dst,
                           uint8_t protocol, uint32_t length)
    {
        uint32_t sum = 0;
        sum += (src.value >> 16) & 0xFFFFu;
        sum += src.value & 0xFFFFu;
        sum += (dst.value >> 16) & 0xFFFFu;
        sum += dst.value & 0xFFFFu;
        sum += protocol;
        sum += length;
        return sum;
    }

    uint16_t Compute4(const std::vector<uint8_t> &data, const Ipv4 &src,
                      const Ipv4 &dst, uint8_t protocol)
    {
        uint32_t sum = PseudoHeader4(src, dst, protocol,
                                     uint32_t(data.size()));
        sum = Sum(sum, data.data(), data.size());
        return Finish(sum);
    }

    uint16_t Fletcher(const std::vector<uint8_t> &data, std::size_t start)
    {
        int c0 = 0;
        int c1 = 0;
        for(std::size_t i = start; i < data.size(); ++i)
        {
            c0 = (c0 + data[i]) % 255;
            c1 = (c1 + c0) % 255;
        }

        int len = int(data.size());
        int x = ((len - 17) * c0 - c1) % 255;
        if(x <= 0)
            x += 255;
        int y = 510 - c0 - x;
        while(y > 255)
            y -= 255;

        return uint16_t((x << 8) | y);
    }
}
