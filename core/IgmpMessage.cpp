#include "IgmpMessage.hpp"
#include "ByteIO.hpp"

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

std::vector<uint8_t> IgmpMessage::ToBytes() const
{
    std::vector<uint8_t> out;
    out.push_back(type);
    out.push_back(maxResp);
    AppendU16(out, 0);
    AppendIpv4(out, group);
    uint16_t c = Checksum16(out);
    out[2] = uint8_t(c >> 8);
    out[3] = uint8_t(c);
    return out;
}

bool IgmpMessage::TryFromBytes(const std::vector<uint8_t> &buf, IgmpMessage &out)
{
    if(buf.size() < 8)
        return false;
    std::vector<uint8_t> check = buf;
    uint16_t stored = ReadU16(check, 2);
    check[2] = 0;
    check[3] = 0;
    if(Checksum16(check) != stored)
        return false;

    out = IgmpMessage();
    out.type = buf[0];
    out.maxResp = buf[1];
    out.checksum = stored;
    out.group = ReadIpv4(buf, 4);
    return true;
}

bool IgmpMessage::operator==(const IgmpMessage &o) const
{
    return type == o.type && maxResp == o.maxResp && group == o.group;
}
