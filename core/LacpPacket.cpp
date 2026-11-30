#include "LacpPacket.hpp"
#include "ByteIO.hpp"
#include <cstddef>

using namespace ByteIO;

namespace
{
    void AppendInfo(std::vector<uint8_t> &out, uint8_t type, const LacpInfo &i)
    {
        out.push_back(type);
        out.push_back(20);
        AppendU16(out, i.systemPriority);
        AppendMac(out, i.system);
        AppendU16(out, i.key);
        AppendU16(out, i.portPriority);
        AppendU16(out, i.port);
        out.push_back(i.state);
        out.push_back(0);
        out.push_back(0);
        out.push_back(0);
    }

    bool ReadInfo(const std::vector<uint8_t> &buf, std::size_t off,
                  std::size_t len, LacpInfo &out)
    {
        if(len < 18)
            return false;
        out.systemPriority = ReadU16(buf, off);
        out.system = ReadMac(buf, off + 2);
        out.key = ReadU16(buf, off + 8);
        out.portPriority = ReadU16(buf, off + 10);
        out.port = ReadU16(buf, off + 12);
        out.state = buf[off + 14];
        return true;
    }
}

std::vector<uint8_t> LacpPacket::ToBytes() const
{
    std::vector<uint8_t> out;
    out.push_back(subtype);
    out.push_back(version);
    AppendInfo(out, 1, actor);
    AppendInfo(out, 2, partner);
    out.push_back(3);
    out.push_back(16);
    for(int i = 0; i < 14; ++i)
        out.push_back(0);
    out.push_back(0);
    out.push_back(0);
    return out;
}

bool LacpPacket::TryFromBytes(const std::vector<uint8_t> &buf, LacpPacket &out)
{
    if(buf.size() < 2 || buf[0] != kSubtype || buf[1] != kVersion)
        return false;

    LacpPacket pkt;
    bool haveActor = false;
    bool havePartner = false;
    std::size_t off = 2;
    while(off + 2 <= buf.size())
    {
        uint8_t type = buf[off];
        uint8_t len = buf[off + 1];
        off += 2;
        if(len == 0)
            break;
        if(len < 2)
            return false;
        std::size_t vlen = std::size_t(len) - 2;
        if(off + vlen > buf.size())
            return false;
        if(type == 1)
        {
            if(!ReadInfo(buf, off, vlen, pkt.actor))
                return false;
            haveActor = true;
        }
        else if(type == 2)
        {
            if(!ReadInfo(buf, off, vlen, pkt.partner))
                return false;
            havePartner = true;
        }
        off += vlen;
    }
    if(!haveActor || !havePartner)
        return false;
    out = pkt;
    return true;
}

bool LacpPacket::operator==(const LacpPacket &o) const
{
    auto same = [](const LacpInfo &a, const LacpInfo &b) {
        return a.systemPriority == b.systemPriority && a.system == b.system
            && a.key == b.key && a.portPriority == b.portPriority
            && a.port == b.port && a.state == b.state;
    };
    return subtype == o.subtype && version == o.version
        && same(actor, o.actor) && same(partner, o.partner);
}
