#include "Switch.hpp"
#include "Port.hpp"
#include "../core/IgmpMessage.hpp"
#include "../core/IpPacket.hpp"

void Switch::HandleIgmp(Port *port, uint16_t vlan, const IpPacket &pkt)
{
    IgmpMessage msg;
    if(!IgmpMessage::TryFromBytes(pkt.payload, msg))
        return;

    std::pair<uint16_t, Ipv4> key{ vlan, msg.group };
    if(msg.type == IgmpMessage::kReport)
    {
        igmpMembers[key].insert(port);
    }
    else if(msg.type == IgmpMessage::kLeave)
    {
        auto it = igmpMembers.find(key);
        if(it != igmpMembers.end())
        {
            it->second.erase(port);
            if(it->second.empty())
                igmpMembers.erase(it);
        }
    }
}
