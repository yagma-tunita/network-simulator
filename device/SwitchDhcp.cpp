#include "Switch.hpp"
#include "Port.hpp"
#include "../core/ARP.hpp"
#include "../core/DhcpMessage.hpp"
#include "../core/EthernetFrame.hpp"
#include "../core/IpPacket.hpp"
#include "../core/UdpDatagram.hpp"
#include "../engine/Clock.hpp"

void Switch::AgeDhcpBindings(uint64_t now)
{
    for(auto it = dhcpBindings.begin(); it != dhcpBindings.end();)
    {
        if(it->second.expires != 0 && now > it->second.expires)
            it = dhcpBindings.erase(it);
        else
            ++it;
    }
}

bool Switch::ProcessDhcpSnooping(Port *port, const FramePtr &frame)
{
    if(!dhcpSnooping || !port || frame->type != EthernetFrame::kIPv4)
        return true;

    IpPacket ip;
    if(!IpPacket::TryFromBytes(frame->payload, ip) ||
       ip.protocol != IpPacket::kUdp)
        return true;

    UdpDatagram udp;
    if(!UdpDatagram::TryFromBytes(ip.payload, udp))
        return true;
    if(!(udp.srcPort == 67 || udp.srcPort == 68 ||
         udp.dstPort == 67 || udp.dstPort == 68))
        return true;

    DhcpMessage msg;
    if(!DhcpMessage::TryFromBytes(udp.payload, msg))
        return true;

    uint64_t now = clock ? clock->Now() : 0;
    AgeDhcpBindings(now);
    bool trusted = dhcpTrusted[port];

    if(msg.op == DhcpMessage::BootReply)
    {
        if(!trusted)
        {
            port->CountDrop(DropReason::DhcpSnooping);
            return false;
        }
        if(msg.type == DhcpMessage::Offer || msg.type == DhcpMessage::Ack)
        {
            Port *client = port;
            auto pit = dhcpClientPorts.find(msg.chaddr);
            if(pit != dhcpClientPorts.end())
                client = pit->second;
            DhcpBinding b;
            b.mac = msg.chaddr;
            b.ip = msg.yiaddr;
            b.port = client;
            b.expires = (msg.hasLease && msg.leaseTime > 0)
                ? now + Seconds(msg.leaseTime) : now + Seconds(300);
            dhcpBindings[msg.yiaddr] = b;
        }
    }
    else if(msg.op == DhcpMessage::BootRequest && !trusted)
    {
        dhcpClientPorts[msg.chaddr] = port;
        if(msg.type == DhcpMessage::Release ||
           msg.type == DhcpMessage::Decline)
        {
            for(auto it = dhcpBindings.begin(); it != dhcpBindings.end();)
            {
                if(it->second.mac == msg.chaddr)
                    it = dhcpBindings.erase(it);
                else
                    ++it;
            }
        }
    }
    return true;
}

bool Switch::ArpInspectionAllows(Port *port, const ARP &msg)
{
    if(!arpInspection || !port)
        return true;
    auto tit = dhcpTrusted.find(port);
    if(tit != dhcpTrusted.end() && tit->second)
        return true;
    if(msg.senderIp.value == 0)
        return true;

    uint64_t now = clock ? clock->Now() : 0;
    AgeDhcpBindings(now);
    auto it = dhcpBindings.find(msg.senderIp);
    if(it == dhcpBindings.end())
        return false;
    return it->second.mac == msg.senderMac && it->second.port == port;
}
