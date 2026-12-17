#include "../Router.hpp"
#include "../Port.hpp"
#include "../../core/DhcpMessage.hpp"
#include "../../core/Dhcp6Message.hpp"
#include "../../core/Dhcp6Relay.hpp"
#include "../../core/Ipv6Packet.hpp"
#include "../../core/UdpDatagram.hpp"
#include "../../engine/Clock.hpp"
#include <memory>

void Router::SetDhcpRelay(Port *port, bool on, const Ipv4 &server)
{
    if(!port)
        return;
    if(on)
        dhcpRelayServers[port] = server;
    else
        dhcpRelayServers.erase(port);
}

void Router::HandleDhcpRelay(Port *ingress, const IpPacket &pkt,
                             const UdpDatagram &dgram)
{
    DhcpMessage m;
    if(!DhcpMessage::TryFromBytes(dgram.payload, m))
        return;

    if(dgram.dstPort == 67 && m.op == DhcpMessage::BootRequest)
    {
        auto it = dhcpRelayServers.find(ingress);
        if(it == dhcpRelayServers.end())
            return;

        m.giaddr = ingress->ip;
        if(m.hops < 255)
            ++m.hops;

        UdpDatagram out;
        out.srcPort = 67;
        out.dstPort = 67;
        out.payload = m.ToBytes();

        Ipv4 server = it->second;
        const Route *r = FindRoute(server);
        if(!r)
            return;
        Ipv4 next = r->direct ? server : r->nextHop;
        Port *egress = PortForNextHop(next);
        if(!egress)
            return;

        IpPacket relayPacket(egress->ip, server, IpPacket::kUdp, out.ToBytes());
        Mac mac;
        if(arp.Lookup(next, mac))
        {
            egress->Send(std::make_shared<const EthernetFrame>(
                mac, egress->mac, EthernetFrame::kIPv4,
                relayPacket.ToBytes()));
        }
        else
        {
            pending[next].push_back(Pending{
                egress, relayPacket, clock ? clock->Now() : 0 });
            arp.SendArpRequest(next, egress);
        }
        return;
    }

    if(dgram.dstPort == 67 && m.op == DhcpMessage::BootReply)
    {
        Port *clientPort = nullptr;
        for(Port *p : portList)
            if(p->hasIp && p->ip == m.giaddr)
            {
                clientPort = p;
                break;
            }
        if(!clientPort)
            return;

        UdpDatagram out;
        out.srcPort = 67;
        out.dstPort = 68;
        out.payload = m.ToBytes();

        IpPacket reply(pkt.dstIp, Ipv4::Broadcast(), IpPacket::kUdp,
                       out.ToBytes());
        clientPort->Send(std::make_shared<const EthernetFrame>(
            Mac::Broadcast(), clientPort->mac, EthernetFrame::kIPv4,
            reply.ToBytes()));
    }
}

void Router::SetDhcp6Relay(Port *port, bool on, const Ipv6 &server)
{
    if(!port)
        return;
    if(on)
        dhcp6RelayServers[port] = server;
    else
        dhcp6RelayServers.erase(port);
}

void Router::SendDhcp6RelayPacket(const Ipv6 &dst,
                                 const std::vector<uint8_t> &payload)
{
    const Ipv6Route *r = FindRoute6(dst);
    if(!r)
        return;
    Ipv6 nextHop = r->direct ? dst : r->nextHop;
    Port *egress = r->port ? r->port : PortForIpv6NextHop(nextHop);
    if(!egress || !egress->hasIp6)
        return;

    UdpDatagram udp;
    udp.srcPort = 547;
    udp.dstPort = 547;
    udp.payload = payload;
    Ipv6Packet pkt(egress->ip6, dst, IpPacket::kUdp, udp.ToBytes());
    pkt.hopLimit = 64;

    auto cit = nd6Cache.find(nextHop);
    if(cit != nd6Cache.end())
    {
        egress->Send(std::make_shared<const EthernetFrame>(
            cit->second, egress->mac, EthernetFrame::kIPv6, pkt.ToBytes()));
        return;
    }

    pending6[nextHop].push_back(Pending6{
        egress, pkt, clock ? clock->Now() : 0 });
    SendNs6(egress, nextHop);
}

void Router::HandleDhcp6Relay(Port *ingress, const Ipv6Packet &pkt,
                              const UdpDatagram &dgram, const Mac &srcMac)
{
    Dhcp6RelayMessage relay;
    if(Dhcp6RelayMessage::TryFromBytes(dgram.payload, relay))
    {
        if(relay.type != Dhcp6RelayMessage::kRelayReply)
            return;
        const Dhcp6Option *innerOpt = relay.Find(9);
        if(!innerOpt)
            return;
        Dhcp6Message reply;
        if(!Dhcp6Message::TryFromBytes(innerOpt->data, reply))
            return;
        uint64_t now = clock ? clock->Now() : 0;
        for(auto pit = dhcp6RelayPending.begin();
            pit != dhcp6RelayPending.end();)
        {
            if(now > pit->second.expires)
                pit = dhcp6RelayPending.erase(pit);
            else
                ++pit;
        }
        auto it = dhcp6RelayPending.find(reply.transactionId);
        if(it == dhcp6RelayPending.end())
            return;

        UdpDatagram udp;
        udp.srcPort = 547;
        udp.dstPort = 546;
        udp.payload = innerOpt->data;
        Ipv6 src = it->second.ingress->hasIp6 ? it->second.ingress->ip6
                                              : relay.linkAddress;
        Ipv6Packet out(src, it->second.client, IpPacket::kUdp, udp.ToBytes());
        out.hopLimit = 64;
        it->second.ingress->Send(std::make_shared<const EthernetFrame>(
            it->second.clientMac, it->second.ingress->mac,
            EthernetFrame::kIPv6, out.ToBytes()));
        dhcp6RelayPending.erase(it);
        return;
    }

    Dhcp6Message msg;
    if(!Dhcp6Message::TryFromBytes(dgram.payload, msg))
        return;
    if(msg.type != Dhcp6Message::Solicit && msg.type != Dhcp6Message::Request)
        return;

    auto sit = dhcp6RelayServers.find(ingress);
    if(sit == dhcp6RelayServers.end())
        return;

    Dhcp6RelayMessage forward;
    forward.type = Dhcp6RelayMessage::kRelayForward;
    if(relay.hopCount < 255)
        forward.hopCount = uint8_t(relay.hopCount + 1);
    forward.linkAddress = ingress->hasIp6 ? ingress->ip6 : Ipv6();
    forward.peerAddress = pkt.srcIp;
    forward.options.push_back(Dhcp6Option{ 9, msg.ToBytes() });

    uint8_t interfaceId[2] = { 0, 0 };
    for(std::size_t i = 0; i < portList.size(); ++i)
        if(portList[i] == ingress)
        {
            interfaceId[0] = uint8_t(i >> 8);
            interfaceId[1] = uint8_t(i);
            break;
        }
    forward.options.push_back(Dhcp6Option{
        18, std::vector<uint8_t>(interfaceId, interfaceId + 2) });

    std::vector<uint8_t> clientLl;
    clientLl.push_back(0);
    clientLl.push_back(1);
    for(uint8_t b : srcMac.bytes)
        clientLl.push_back(b);
    forward.options.push_back(Dhcp6Option{ 79, clientLl });

    if(dhcp6RelayPending.size() >= 64 &&
       dhcp6RelayPending.find(msg.transactionId) == dhcp6RelayPending.end())
        dhcp6RelayPending.erase(dhcp6RelayPending.begin());
    uint64_t expires = (clock ? clock->Now() : 0) + Seconds(60);
    dhcp6RelayPending[msg.transactionId] = Dhcp6RelayPending{
        ingress, pkt.srcIp, srcMac, expires };
    SendDhcp6RelayPacket(sit->second, forward.ToBytes());
}
