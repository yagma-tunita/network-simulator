#include "VrrpPacket.hpp"
#include "ByteIO.hpp"
#include <cstddef>

using namespace ByteIO;

namespace
{
    uint16_t Checksum16(const std::vector<uint8_t> &buf)
    {
        uint32_t sum = 0;
        std::size_t i = 0;
        for(; i + 1 < buf.size(); i += 2)
            sum += (uint32_t(buf[i]) << 8) | buf[i + 1];
        if(i < buf.size())
            sum += uint32_t(buf[i]) << 8;
        while(sum >> 16)
            sum = (sum & 0xFFFFu) + (sum >> 16);
        return uint16_t(~sum & 0xFFFFu);
    }
}

std::vector<uint8_t> VrrpPacket::ToBytes() const
{
    std::vector<uint8_t> out;
    out.push_back(uint8_t((version << 4) | (type & 0x0F)));
    out.push_back(vrid);
    out.push_back(priority);
    out.push_back(uint8_t(addresses.size()));
    out.push_back(authType);
    out.push_back(advertInterval);
    AppendU16(out, 0);
    for(const Ipv4 &a : addresses)
        AppendIpv4(out, a);
    uint16_t c = Checksum16(out);
    out[6] = uint8_t(c >> 8);
    out[7] = uint8_t(c);
    return out;
}

bool VrrpPacket::TryFromBytes(const std::vector<uint8_t> &buf, VrrpPacket &out)
{
    if(buf.size() < 8)
        return false;
    uint8_t vt = buf[0];
    if((vt >> 4) != kVersion || (vt & 0x0F) != kAdvertisement)
        return false;
    uint8_t n = buf[3];
    if(n == 0 || buf.size() < 8 + std::size_t(n) * 4)
        return false;
    if(buf[4] != 0)
        return false;

    std::vector<uint8_t> check = buf;
    uint16_t stored = ReadU16(check, 6);
    check[6] = 0;
    check[7] = 0;
    if(Checksum16(check) != stored)
        return false;

    out = VrrpPacket();
    out.version = kVersion;
    out.type = kAdvertisement;
    out.vrid = buf[1];
    out.priority = buf[2];
    out.count = n;
    out.authType = buf[4];
    out.advertInterval = buf[5];
    out.checksum = stored;
    for(uint8_t i = 0; i < n; ++i)
        out.addresses.push_back(ReadIpv4(buf, 8 + std::size_t(i) * 4));
    return true;
}

bool VrrpPacket::operator==(const VrrpPacket &o) const
{
    return version == o.version && type == o.type && vrid == o.vrid
        && priority == o.priority && count == o.count
        && authType == o.authType && advertInterval == o.advertInterval
        && addresses == o.addresses;
}
