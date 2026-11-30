#include "Device.hpp"
#include "Port.hpp"
#include "../link/Link.hpp"
#include "../core/Lldp.hpp"
#include "../core/SnmpMessage.hpp"
#include "../core/IpPacket.hpp"
#include "../core/UdpDatagram.hpp"
#include "../engine/Clock.hpp"
#include "../engine/Scheduler.hpp"
#include "../engine/Event.hpp"
#include <memory>
#include <algorithm>

namespace
{
    struct LldpEvent : Event
    {
        Device *dev;
        uint64_t gen;

        LldpEvent(Device *d, uint64_t g) : dev(d), gen(g) {}

        void Execute(Engine &) override { dev->LldpTick(gen); }
        const char *Name() const override { return "lldp"; }
    };
}

void Device::AddPort(Port *p)
{
    portList.push_back(p);
}

void Device::SetClock(Clock *c)
{
    clock = c;
}

void Device::SetScheduler(Scheduler *s)
{
    scheduler = s;
}

void Device::SetLldp(bool on)
{
    lldpEnabled = on;
    ++lldpGen;
    if(on)
        LldpTick(lldpGen);
}

void Device::LldpTick(uint64_t gen)
{
    if(!lldpEnabled || gen != lldpGen)
        return;

    for(Port *p : portList)
        SendLldp(p);

    if(scheduler)
        scheduler->ScheduleAfter(30,
            std::make_unique<LldpEvent>(this, gen));
}

void Device::SendLldp(Port *port)
{
    if(!port || !port->link)
        return;

    LldpFrame frame;
    frame.chassis = port->mac;
    frame.portId = "p";
    for(std::size_t i = 0; i < portList.size(); ++i)
        if(portList[i] == port)
        {
            frame.portId += std::to_string(i);
            break;
        }
    frame.ttl = 120;

    port->Send(std::make_shared<const EthernetFrame>(
        LldpFrame::Multicast(), port->mac, EthernetFrame::kLLDP,
        frame.ToBytes()));
}

bool Device::HandleLldp(Port *port, FramePtr frame)
{
    LldpFrame lldp;
    if(!LldpFrame::TryFromBytes(frame->payload, lldp))
        return true;

    uint64_t now = clock ? clock->Now() : 0;
    for(LldpNeighbor &n : lldpNeighbors)
        if(n.port == port && n.chassis == lldp.chassis)
        {
            n.portId = lldp.portId;
            n.expires = now + lldp.ttl;
            return true;
        }

    LldpNeighbor n;
    n.port = port;
    n.chassis = lldp.chassis;
    n.portId = lldp.portId;
    n.expires = now + lldp.ttl;
    lldpNeighbors.push_back(n);
    return true;
}

bool Device::HandleSnmp(Port *port, FramePtr frame)
{
    if(!snmpEnabled || !port || !port->hasIp ||
       frame->type != EthernetFrame::kIPv4 || frame->dst != port->mac)
        return false;

    IpPacket ip;
    if(!IpPacket::TryFromBytes(frame->payload, ip) ||
       ip.protocol != IpPacket::kUdp || !(ip.dstIp == port->ip))
        return false;
    UdpDatagram udp;
    if(!UdpDatagram::TryFromBytes(ip.payload, udp) || udp.dstPort != 161)
        return false;

    SnmpMessage req;
    if(!SnmpMessage::TryFromBytes(udp.payload, req))
        return true;
    if(req.pduType != SnmpMessage::kGetRequest ||
       req.community != snmpCommunity)
        return true;

    SnmpMessage resp;
    resp.version = 1;
    resp.community = snmpCommunity;
    resp.pduType = SnmpMessage::kGetResponse;
    resp.requestId = req.requestId;
    resp.oid = req.oid;
    resp.valueType = SnmpMessage::kNull;

    std::vector<uint32_t> oid = req.oid;
    auto equals = [&](std::initializer_list<uint32_t> list) {
        if(oid.size() != list.size())
            return false;
        return std::equal(list.begin(), list.end(), oid.begin());
    };
    auto prefix = [&](std::initializer_list<uint32_t> list, uint32_t &last) {
        if(oid.size() <= list.size())
            return false;
        if(!std::equal(list.begin(), list.end(), oid.begin()))
            return false;
        last = oid.back();
        return true;
    };

    if(equals({ 1, 3, 6, 1, 2, 1, 1, 1, 0 }))
    {
        resp.valueType = SnmpMessage::kOctetString;
        resp.stringValue = snmpName.empty() ? "yanas net device" : snmpName;
    }
    else if(equals({ 1, 3, 6, 1, 2, 1, 1, 5, 0 }))
    {
        resp.valueType = SnmpMessage::kOctetString;
        resp.stringValue = snmpName;
    }
    else if(equals({ 1, 3, 6, 1, 2, 1, 1, 3, 0 }))
    {
        resp.valueType = SnmpMessage::kInteger;
        resp.intValue = int32_t(clock ? clock->Now() : 0);
    }
    else if(equals({ 1, 3, 6, 1, 2, 1, 2, 1, 0 }))
    {
        resp.valueType = SnmpMessage::kInteger;
        resp.intValue = int32_t(portList.size());
    }
    else
    {
        uint32_t idx = 0;
        if(prefix({ 1, 3, 6, 1, 2, 1, 2, 2, 1, 2 }, idx) &&
           idx >= 1 && idx <= portList.size())
        {
            resp.valueType = SnmpMessage::kOctetString;
            resp.stringValue = "port " + std::to_string(idx);
        }
        else if(prefix({ 1, 3, 6, 1, 2, 1, 2, 2, 1, 8 }, idx) &&
                idx >= 1 && idx <= portList.size())
        {
            Port *p = portList[idx - 1];
            resp.valueType = SnmpMessage::kInteger;
            resp.intValue = (p->link && p->link->enabled) ? 1 : 2;
        }
        else if(prefix({ 1, 3, 6, 1, 2, 1, 2, 2, 1, 10 }, idx) &&
                idx >= 1 && idx <= portList.size())
        {
            resp.valueType = SnmpMessage::kInteger;
            resp.intValue = int32_t(portList[idx - 1]->rx);
        }
        else if(prefix({ 1, 3, 6, 1, 2, 1, 2, 2, 1, 16 }, idx) &&
                idx >= 1 && idx <= portList.size())
        {
            resp.valueType = SnmpMessage::kInteger;
            resp.intValue = int32_t(portList[idx - 1]->tx);
        }
    }

    UdpDatagram out;
    out.srcPort = 161;
    out.dstPort = udp.srcPort;
    out.payload = resp.ToBytes();
    IpPacket reply(port->ip, ip.srcIp, IpPacket::kUdp, out.ToBytes());
    port->Send(std::make_shared<const EthernetFrame>(
        frame->src, port->mac, EthernetFrame::kIPv4, reply.ToBytes()));
    return true;
}
