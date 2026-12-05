#include "Vrrp6Packet.hpp"
#include "ByteIO.hpp"
#include <cstddef>

using namespace ByteIO;

namespace
{
    uint16_t Checksum(const std::vector<uint8_t> &buf, const Ipv6 &src,
                      const Ipv6 &dst)
    {
        uint32_t sum = 0;
        auto add16 = [&sum](uint16_t w) { sum += w; };
        for(std::size_t i = 0; i < 16; i += 2)
            add16(uint16_t(uint16_t(src.bytes[i]) << 8 | src.bytes[i + 1]));
        for(std::size_t i = 0; i < 16; i += 2)
            add16(uint16_t(uint16_t(dst.bytes[i]) << 8 | dst.bytes[i + 1]));
        uint32_t len = uint32_t(buf.size());
        add16(uint16_t(len >> 16));
        add16(uint16_t(len));
        add16(0);
        add16(112);
        for(std::size_t i = 0; i < buf.size(); i += 2)
        {
            if(i >= 6 && i < 8)
                continue;
            uint16_t w = uint16_t(buf[i]) << 8;
            if(i + 1 < buf.size())
                w |= buf[i + 1];
            add16(w);
        }
        while(sum >> 16)
            sum = (sum & 0xFFFFu) + (sum >> 16);
        return uint16_t(~sum & 0xFFFFu);
    }
}

std::vector<uint8_t> Vrrp6Packet::ToBytes(const Ipv6 &src,
                                          const Ipv6 &dst) const
{
    std::vector<uint8_t> out;
    out.reserve(8 + addresses.size() * 16);
    out.push_back(uint8_t((version << 4) | (type & 0x0F)));
    out.push_back(vrid);
    out.push_back(priority);
    out.push_back(uint8_t(addresses.size()));
    AppendU16(out, advertInterval);
    AppendU16(out, 0);
    for(const Ipv6 &a : addresses)
        for(uint8_t b : a.bytes)
            AppendU8(out, b);

    uint16_t c = Checksum(out, src, dst);
    out[6] = uint8_t(c >> 8);
    out[7] = uint8_t(c);
    return out;
}

bool Vrrp6Packet::TryFromBytes(const std::vector<uint8_t> &buf,
                               Vrrp6Packet &out,
                               const Ipv6 &src, const Ipv6 &dst)
{
    if(buf.size() < 8)
        return false;
    uint8_t vt = buf[0];
    if((vt >> 4) != kVersion || (vt & 0x0F) != kAdvertisement)
        return false;
    uint8_t n = buf[3];
    if(n == 0 || buf.size() < 8 + std::size_t(n) * 16)
        return false;
    uint16_t stored = ReadU16(buf, 6);
    if(stored != 0 && Checksum(buf, src, dst) != stored)
        return false;

    out = Vrrp6Packet();
    out.version = kVersion;
    out.type = kAdvertisement;
    out.vrid = buf[1];
    out.priority = buf[2];
    out.count = n;
    out.advertInterval = ReadU16(buf, 4);
    out.checksum = stored;
    for(uint8_t i = 0; i < n; ++i)
    {
        Ipv6 a;
        for(std::size_t j = 0; j < 16; ++j)
            a.bytes[j] = buf[8 + std::size_t(i) * 16 + j];
        out.addresses.push_back(a);
    }
    return true;
}

bool Vrrp6Packet::operator==(const Vrrp6Packet &o) const
{
    return version == o.version && type == o.type && vrid == o.vrid
        && priority == o.priority && count == o.count
        && advertInterval == o.advertInterval && addresses == o.addresses;
}
