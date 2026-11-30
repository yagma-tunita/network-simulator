#include "RouterAdvert.hpp"
#include "ByteIO.hpp"

using namespace ByteIO;

std::vector<uint8_t> BuildRouterAdvert(uint16_t routerLifetime,
                                       const RaPrefixInfo &prefix)
{
    std::vector<uint8_t> out;
    out.push_back(64);
    out.push_back(0);
    AppendU16(out, routerLifetime);
    AppendU32(out, 0);
    AppendU32(out, 0);

    out.push_back(3);
    out.push_back(4);
    out.push_back(prefix.prefixLen);
    uint8_t flags = 0;
    if(prefix.onLink)
        flags |= 0x80;
    if(prefix.autonomous)
        flags |= 0x40;
    out.push_back(flags);
    AppendU32(out, prefix.validLifetime);
    AppendU32(out, prefix.preferredLifetime);
    AppendU32(out, 0);
    for(uint8_t b : prefix.prefix.bytes)
        out.push_back(b);
    return out;
}

bool ParseRouterAdvert(const std::vector<uint8_t> &payload,
                       uint16_t &routerLifetime, RaPrefixInfo &prefix)
{
    if(payload.size() < 12)
        return false;
    routerLifetime = ReadU16(payload, 2);

    std::size_t off = 12;
    while(off + 2 <= payload.size())
    {
        uint8_t type = payload[off];
        uint8_t len = payload[off + 1];
        if(len == 0)
            break;
        std::size_t bytes = std::size_t(len) * 8;
        if(bytes < 8 || off + bytes > payload.size())
            return false;
        if(type == 3 && bytes >= 32)
        {
            prefix.prefixLen = payload[off + 2];
            uint8_t flags = payload[off + 3];
            prefix.onLink = (flags & 0x80) != 0;
            prefix.autonomous = (flags & 0x40) != 0;
            prefix.validLifetime = ReadU32(payload, off + 4);
            prefix.preferredLifetime = ReadU32(payload, off + 8);
            for(std::size_t i = 0; i < 16; ++i)
                prefix.prefix.bytes[i] = payload[off + 16 + i];
        }
        off += bytes;
    }
    return true;
}
