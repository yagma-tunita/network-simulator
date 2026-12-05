#include "../Router.hpp"
#include "../Port.hpp"
#include "../../core/PimMessage.hpp"
#include "../../core/IgmpMessage.hpp"
#include "../../core/IpPacket.hpp"
#include "../../core/EthernetFrame.hpp"
#include "../../link/Link.hpp"
#include "../../engine/Clock.hpp"
#include <memory>

namespace
{
    Mac PimMulticastMac(const Ipv4 &ip)
    {
        return Mac(0x01, 0x00, 0x5e,
                   uint8_t((ip.value >> 16) & 0x7F),
                   uint8_t((ip.value >> 8) & 0xFF),
                   uint8_t(ip.value & 0xFF));
    }
}

bool Router::PimIsRp() const
{
    return pimEnabled && pimRp.value != 0 && IsMyIp(pimRp);
}

void Router::SetPim(bool on, const Ipv4 &rp)
{
    pimEnabled = on;
    pimRp = rp;
    pimOutPorts.clear();
    pimJoined.clear();
    pimNeighbors.clear();
    if(!on)
        return;

    PimMessage hello;
    hello.type = PimMessage::kHello;
    for(Port *p : portList)
    {
        if(!p->hasIp)
            continue;
        IpPacket ip(p->ip, Ipv4(0xE000000Du), IpPacket::kPim,
                    hello.ToBytes());
        ip.ttl = 1;
        p->Send(std::make_shared<const EthernetFrame>(
            PimMulticastMac(Ipv4(0xE000000Du)), p->mac,
            EthernetFrame::kIPv4, ip.ToBytes()));
    }
}

void Router::SendPim(const Ipv4 &dst, const PimMessage &msg, uint8_t ttl)
{
    const Route *r = FindRoute(dst);
    if(!r)
        return;
    Ipv4 next = r->direct ? dst : r->nextHop;
    Port *egress = PortForNextHop(next);
    if(!egress || !egress->hasIp)
        return;

    IpPacket ip(egress->ip, dst, IpPacket::kPim, msg.ToBytes());
    ip.ttl = ttl;
    Mac mac;
    if(arp.Lookup(next, mac))
    {
        egress->Send(std::make_shared<const EthernetFrame>(
            mac, egress->mac, EthernetFrame::kIPv4, ip.ToBytes()));
        return;
    }
    pending[next].push_back(Pending{
        egress, ip, clock ? clock->Now() : 0 });
    arp.SendArpRequest(next, egress);
}

void Router::SendPimJoinUpstream(const Ipv4 &group)
{
    if(!pimEnabled || PimIsRp() || pimRp.value == 0)
        return;
    const Route *r = FindRoute(pimRp);
    if(!r)
        return;
    Ipv4 upstream = r->direct ? pimRp : r->nextHop;
    if(pimJoined.count({ group, upstream }))
        return;
    pimJoined.insert({ group, upstream });

    PimMessage msg;
    msg.type = PimMessage::kJoinPrune;
    msg.action = 1;
    msg.group = group;
    msg.upstream = upstream;
    SendPim(upstream, msg, 1);
}

void Router::SendPimPruneUpstream(const Ipv4 &group)
{
    if(!pimEnabled || PimIsRp() || pimRp.value == 0)
        return;
    const Route *r = FindRoute(pimRp);
    if(!r)
        return;
    Ipv4 upstream = r->direct ? pimRp : r->nextHop;
    pimJoined.erase({ group, upstream });
    PimMessage msg;
    msg.type = PimMessage::kJoinPrune;
    msg.action = 0;
    msg.group = group;
    msg.upstream = upstream;
    SendPim(upstream, msg, 1);
}

void Router::SendPimRegister(const IpPacket &pkt)
{
    if(!pimEnabled || PimIsRp() || pimRp.value == 0)
        return;

    PimMessage msg;
    msg.type = PimMessage::kRegister;
    msg.group = pkt.dstIp;
    msg.source = pkt.srcIp;
    msg.payload = pkt.ToBytes();
    ++pimRegisters;
    SendPim(pimRp, msg, 64);
}

void Router::HandlePim(Port *ingress, const IpPacket &pkt, const Mac &)
{
    if(!pimEnabled)
        return;
    PimMessage msg;
    if(!PimMessage::TryFromBytes(pkt.payload, msg))
        return;

    if(msg.type == PimMessage::kHello)
    {
        pimNeighbors.insert(pkt.srcIp);
        return;
    }

    if(msg.type == PimMessage::kRegister)
    {
        if(!PimIsRp())
            return;
        ++pimRegisterRx;
        IpPacket inner;
        if(!IpPacket::TryFromBytes(msg.payload, inner))
            return;
        if(inner.ttl <= 1)
            return;
        inner.DecTtl();
        Ipv4 group = inner.dstIp;
        auto it = pimOutPorts.find(group);
        if(it == pimOutPorts.end())
            return;
        Mac mac = PimMulticastMac(group);
        for(Port *out : it->second)
            if(out && out != ingress)
                out->Send(std::make_shared<const EthernetFrame>(
                    mac, out->mac, EthernetFrame::kIPv4, inner.ToBytes()));
        return;
    }

    if(msg.type == PimMessage::kJoinPrune)
    {
        if(msg.action)
        {
            ++pimJoins;
            pimOutPorts[msg.group].insert(ingress);
            if(!PimIsRp())
                SendPimJoinUpstream(msg.group);
        }
        else
        {
            ++pimPrunes;
            auto it = pimOutPorts.find(msg.group);
            if(it != pimOutPorts.end())
            {
                it->second.erase(ingress);
                if(it->second.empty())
                {
                    pimOutPorts.erase(it);
                    if(!PimIsRp())
                        SendPimPruneUpstream(msg.group);
                }
            }
        }
    }
}

void Router::HandlePimIgmp(Port *ingress, const IpPacket &pkt)
{
    if(!pimEnabled)
        return;
    IgmpMessage msg;
    if(!IgmpMessage::TryFromBytes(pkt.payload, msg))
        return;
    if(msg.type == IgmpMessage::kReport)
    {
        if((msg.group.value & 0xF0000000u) != 0xE0000000u)
            return;
        pimOutPorts[msg.group].insert(ingress);
        if(!PimIsRp())
            SendPimJoinUpstream(msg.group);
    }
    else if(msg.type == IgmpMessage::kLeave)
    {
        auto it = pimOutPorts.find(msg.group);
        if(it != pimOutPorts.end())
        {
            it->second.erase(ingress);
            if(it->second.empty())
            {
                pimOutPorts.erase(it);
                if(!PimIsRp())
                    SendPimPruneUpstream(msg.group);
            }
        }
    }
}
