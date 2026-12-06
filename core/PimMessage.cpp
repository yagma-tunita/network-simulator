#include "PimMessage.hpp"

namespace
{
    void AppendU32(std::vector<uint8_t> &out, uint32_t v)
    {
        out.push_back(uint8_t(v >> 24));
        out.push_back(uint8_t(v >> 16));
        out.push_back(uint8_t(v >> 8));
        out.push_back(uint8_t(v));
    }

    uint32_t ReadU32(const std::vector<uint8_t> &buf, std::size_t off)
    {
        return (uint32_t(buf[off]) << 24) | (uint32_t(buf[off + 1]) << 16) |
               (uint32_t(buf[off + 2]) << 8) | uint32_t(buf[off + 3]);
    }

    uint16_t Checksum(const std::vector<uint8_t> &buf)
    {
        uint32_t sum = 0;
        for(std::size_t i = 0; i + 1 < buf.size(); i += 2)
            sum += (uint32_t(buf[i]) << 8) | buf[i + 1];
        if(buf.size() & 1)
            sum += uint32_t(buf.back()) << 8;
        while(sum >> 16)
            sum = (sum & 0xFFFF) + (sum >> 16);
        return uint16_t(~sum);
    }
}

std::vector<uint8_t> PimMessage::ToBytes() const
{
    std::vector<uint8_t> out;
    out.push_back(uint8_t((2 << 4) | type));
    out.push_back(0);
    out.push_back(0);
    out.push_back(0);
    if(type == kRegister)
    {
        AppendU32(out, group.value);
        AppendU32(out, source.value);
        out.insert(out.end(), payload.begin(), payload.end());
    }
    else if(type == kRegisterStop)
    {
        AppendU32(out, group.value);
        AppendU32(out, source.value);
    }
    else if(type == kJoinPrune)
    {
        AppendU32(out, upstream.value);
        AppendU32(out, group.value);
        out.push_back(action);
        AppendU32(out, source.value);
    }
    else if(type == kAssert)
    {
        AppendU32(out, group.value);
        AppendU32(out, source.value);
        out.insert(out.end(), payload.begin(), payload.end());
    }
    else if(type == kCandidateRp)
    {
        AppendU32(out, upstream.value);
        out.push_back(action);
        AppendU32(out, group.value);
        out.push_back(payload.empty() ? uint8_t(4) : payload[0]);
    }
    else if(type == kHello || type == 4)
        out.insert(out.end(), payload.begin(), payload.end());
    uint16_t c = Checksum(out);
    out[2] = uint8_t(c >> 8);
    out[3] = uint8_t(c);
    return out;
}

bool PimMessage::TryFromBytes(const std::vector<uint8_t> &buf, PimMessage &out)
{
    if(buf.size() < 4 || (buf[0] >> 4) != 2)
        return false;
    std::vector<uint8_t> check = buf;
    uint16_t stored = (uint16_t(check[2]) << 8) | check[3];
    check[2] = 0;
    check[3] = 0;
    if(Checksum(check) != stored)
        return false;

    PimMessage msg;
    msg.type = buf[0] & 0x0F;
    if(msg.type == kHello)
        msg.payload.assign(buf.begin() + 4, buf.end());
    else if(msg.type == kRegister)
    {
        if(buf.size() < 12)
            return false;
        msg.group = Ipv4(ReadU32(buf, 4));
        msg.source = Ipv4(ReadU32(buf, 8));
        msg.payload.assign(buf.begin() + 12, buf.end());
    }
    else if(msg.type == kRegisterStop)
    {
        if(buf.size() < 12)
            return false;
        msg.group = Ipv4(ReadU32(buf, 4));
        msg.source = Ipv4(ReadU32(buf, 8));
    }
    else if(msg.type == 4)
        msg.payload.assign(buf.begin() + 4, buf.end());
    else if(msg.type == kAssert)
    {
        if(buf.size() < 12)
            return false;
        msg.group = Ipv4(ReadU32(buf, 4));
        msg.source = Ipv4(ReadU32(buf, 8));
        msg.payload.assign(buf.begin() + 12, buf.end());
    }
    else if(msg.type == kJoinPrune)
    {
        if(buf.size() < 17)
            return false;
        msg.upstream = Ipv4(ReadU32(buf, 4));
        msg.group = Ipv4(ReadU32(buf, 8));
        msg.action = buf[12];
        msg.source = Ipv4(ReadU32(buf, 13));
    }
    else if(msg.type == kCandidateRp)
    {
        if(buf.size() < 14)
            return false;
        msg.upstream = Ipv4(ReadU32(buf, 4));
        msg.action = buf[8];
        msg.group = Ipv4(ReadU32(buf, 9));
        msg.payload.assign(1, buf[13]);
    }
    out = msg;
    return true;
}

bool PimMessage::operator==(const PimMessage &o) const
{
    return type == o.type && upstream == o.upstream && group == o.group &&
           source == o.source && action == o.action && payload == o.payload;
}
