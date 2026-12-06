#include "Pim6Message.hpp"

namespace
{
    void AppendAddr(std::vector<uint8_t> &out, const Ipv6 &addr)
    {
        out.insert(out.end(), addr.bytes.begin(), addr.bytes.end());
    }

    Ipv6 ReadAddr(const std::vector<uint8_t> &buf, std::size_t off)
    {
        Ipv6 addr;
        for(std::size_t i = 0; i < 16; ++i)
            addr.bytes[i] = buf[off + i];
        return addr;
    }

    uint16_t Checksum(const std::vector<uint8_t> &buf,
                      const Ipv6 *src = nullptr, const Ipv6 *dst = nullptr)
    {
        uint32_t sum = 0;
        auto add = [&](const std::vector<uint8_t> &b) {
            for(std::size_t i = 0; i + 1 < b.size(); i += 2)
                sum += (uint32_t(b[i]) << 8) | b[i + 1];
            if(b.size() & 1)
                sum += uint32_t(b.back()) << 8;
        };
        if(src && dst)
        {
            add(std::vector<uint8_t>(src->bytes.begin(), src->bytes.end()));
            add(std::vector<uint8_t>(dst->bytes.begin(), dst->bytes.end()));
            uint32_t len = uint32_t(buf.size());
            sum += (len >> 16) & 0xFFFF;
            sum += len & 0xFFFF;
            sum += 103;
        }
        add(buf);
        while(sum >> 16)
            sum = (sum & 0xFFFF) + (sum >> 16);
        return uint16_t(~sum);
    }
}

std::vector<uint8_t> Pim6Message::ToBytes(const Ipv6 *src,
                                          const Ipv6 *dst) const
{
    std::vector<uint8_t> out;
    out.push_back(uint8_t((2 << 4) | type));
    out.push_back(0);
    out.push_back(0);
    out.push_back(0);
    if(type == kRegister)
    {
        AppendAddr(out, group);
        AppendAddr(out, source);
        out.insert(out.end(), payload.begin(), payload.end());
    }
    else if(type == kRegisterStop)
    {
        AppendAddr(out, group);
        AppendAddr(out, source);
    }
    else if(type == kJoinPrune)
    {
        AppendAddr(out, upstream);
        AppendAddr(out, group);
        out.push_back(action);
        AppendAddr(out, source);
    }
    else if(type == kAssert)
    {
        AppendAddr(out, group);
        AppendAddr(out, source);
        out.insert(out.end(), payload.begin(), payload.end());
    }
    else if(type == kCandidateRp)
    {
        AppendAddr(out, upstream);
        out.push_back(action);
        AppendAddr(out, group);
        out.push_back(payload.empty() ? uint8_t(8) : payload[0]);
    }
    else if(type == kHello || type == 4)
        out.insert(out.end(), payload.begin(), payload.end());
    uint16_t c = Checksum(out, src, dst);
    out[2] = uint8_t(c >> 8);
    out[3] = uint8_t(c);
    return out;
}

bool Pim6Message::TryFromBytes(const std::vector<uint8_t> &buf,
                               Pim6Message &out, const Ipv6 *src,
                               const Ipv6 *dst)
{
    if(buf.size() < 4 || (buf[0] >> 4) != 2)
        return false;
    std::vector<uint8_t> check = buf;
    uint16_t stored = (uint16_t(check[2]) << 8) | check[3];
    check[2] = 0;
    check[3] = 0;
    if(Checksum(check, src, dst) != stored)
        return false;

    Pim6Message msg;
    msg.type = buf[0] & 0x0F;
    if(msg.type == kHello)
        msg.payload.assign(buf.begin() + 4, buf.end());
    else if(msg.type == kRegister)
    {
        if(buf.size() < 36)
            return false;
        msg.group = ReadAddr(buf, 4);
        msg.source = ReadAddr(buf, 20);
        msg.payload.assign(buf.begin() + 36, buf.end());
    }
    else if(msg.type == kRegisterStop)
    {
        if(buf.size() < 36)
            return false;
        msg.group = ReadAddr(buf, 4);
        msg.source = ReadAddr(buf, 20);
    }
    else if(msg.type == 4)
        msg.payload.assign(buf.begin() + 4, buf.end());
    else if(msg.type == kAssert)
    {
        if(buf.size() < 36)
            return false;
        msg.group = ReadAddr(buf, 4);
        msg.source = ReadAddr(buf, 20);
        msg.payload.assign(buf.begin() + 36, buf.end());
    }
    else if(msg.type == kJoinPrune)
    {
        if(buf.size() < 53)
            return false;
        msg.upstream = ReadAddr(buf, 4);
        msg.group = ReadAddr(buf, 20);
        msg.action = buf[36];
        msg.source = ReadAddr(buf, 37);
    }
    else if(msg.type == kCandidateRp)
    {
        if(buf.size() < 38)
            return false;
        msg.upstream = ReadAddr(buf, 4);
        msg.action = buf[20];
        msg.group = ReadAddr(buf, 21);
        msg.payload.assign(1, buf[37]);
    }
    out = msg;
    return true;
}

bool Pim6Message::operator==(const Pim6Message &o) const
{
    return type == o.type && upstream == o.upstream && group == o.group &&
           source == o.source && action == o.action && payload == o.payload;
}
