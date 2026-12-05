#include "Switch.hpp"
#include "Port.hpp"
#include "../core/Ipv6Packet.hpp"
#include "../core/Icmpv6Message.hpp"

void Switch::HandleMld(Port *port, const Ipv6Packet &pkt)
{
    Icmpv6Message msg;
    if(!Icmpv6Message::TryFromBytes(pkt.payload, pkt.srcIp, pkt.dstIp, msg))
        return;

    if(msg.type == 131 && msg.payload.size() >= 16)
    {
        Ipv6 group;
        for(std::size_t i = 0; i < 16; ++i)
            group.bytes[i] = msg.payload[i];
        mldMembers[group].insert(port);
        return;
    }

    if(msg.type == 132 && msg.payload.size() >= 16)
    {
        Ipv6 group;
        for(std::size_t i = 0; i < 16; ++i)
            group.bytes[i] = msg.payload[i];
        auto it = mldMembers.find(group);
        if(it != mldMembers.end())
        {
            it->second.erase(port);
            if(it->second.empty())
                mldMembers.erase(it);
        }
        return;
    }

    if(msg.type != 143)
        return;

    std::size_t off = 0;
    while(off + 20 <= msg.payload.size())
    {
        uint8_t recordType = msg.payload[off];
        uint8_t auxWords = msg.payload[off + 1];
        uint16_t sources = (uint16_t(msg.payload[off + 2]) << 8) |
                           msg.payload[off + 3];
        Ipv6 group;
        for(std::size_t i = 0; i < 16; ++i)
            group.bytes[i] = msg.payload[off + 4 + i];
        std::size_t recordLen = 20 + std::size_t(sources) * 16 +
                                std::size_t(auxWords) * 4;
        if(off + recordLen > msg.payload.size())
            return;

        if(recordType == 1 || recordType == 2 || recordType == 4)
            mldMembers[group].insert(port);
        else if(recordType == 3)
        {
            auto it = mldMembers.find(group);
            if(it != mldMembers.end())
            {
                it->second.erase(port);
                if(it->second.empty())
                    mldMembers.erase(it);
            }
        }
        off += recordLen;
    }
}
