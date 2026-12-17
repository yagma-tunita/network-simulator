#include "Device.hpp"
#include "Port.hpp"
#include "../link/Link.hpp"
#include "../core/Lldp.hpp"
#include "../core/SnmpMessage.hpp"
#include "../core/SnmpV3Message.hpp"
#include "../core/IpPacket.hpp"
#include "../core/UdpDatagram.hpp"
#include "../core/TimeUnits.hpp"
#include "../engine/Clock.hpp"
#include "../engine/Scheduler.hpp"
#include "../engine/Event.hpp"
#include <memory>
#include <algorithm>

namespace
{
    std::vector<uint8_t> SaltBytes(uint64_t v)
    {
        std::vector<uint8_t> out(8);
        for(int i = 0; i < 8; ++i)
            out[i] = uint8_t(v >> (56 - 8 * i));
        return out;
    }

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
        scheduler->ScheduleAfter(Seconds(30),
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

bool Device::HandleLldp(Port *port, const FramePtr &frame)
{
    LldpFrame lldp;
    if(!LldpFrame::TryFromBytes(frame->payload, lldp))
        return true;

    uint64_t now = clock ? clock->Now() : 0;
    for(LldpNeighbor &n : lldpNeighbors)
        if(n.port == port && n.chassis == lldp.chassis)
        {
            n.portId = lldp.portId;
            n.expires = now + Seconds(lldp.ttl);
            return true;
        }

    LldpNeighbor n;
    n.port = port;
    n.chassis = lldp.chassis;
    n.portId = lldp.portId;
    n.expires = now + Seconds(lldp.ttl);
    lldpNeighbors.push_back(n);
    return true;
}

bool Device::HandleSnmp(Port *port, const FramePtr &frame)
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

    if(snmpV3Enabled)
    {
        if(SnmpV3Message::LooksLike(udp.payload))
            return HandleSnmpV3(port, frame, ip, udp);
    }

    SnmpMessage req;
    if(!SnmpMessage::TryFromBytes(udp.payload, req))
        return true;
    if(req.pduType != SnmpMessage::kGetRequest &&
       req.pduType != SnmpMessage::kSetRequest)
        return true;
    if(req.community != snmpCommunity)
        return true;
    bool isSet = req.pduType == SnmpMessage::kSetRequest;

    SnmpMessage resp;
    resp.version = req.version;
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

    if(isSet)
    {
        if(equals({ 1, 3, 6, 1, 2, 1, 1, 5, 0 }) &&
           req.valueType == SnmpMessage::kOctetString)
        {
            snmpName = req.stringValue;
            resp.valueType = SnmpMessage::kOctetString;
            resp.stringValue = snmpName;
        }
        else if(equals({ 1, 3, 6, 1, 2, 1, 1, 4, 0 }) &&
                req.valueType == SnmpMessage::kOctetString)
        {
            snmpContact = req.stringValue;
            resp.valueType = SnmpMessage::kOctetString;
            resp.stringValue = snmpContact;
        }
        else if(equals({ 1, 3, 6, 1, 2, 1, 1, 6, 0 }) &&
                req.valueType == SnmpMessage::kOctetString)
        {
            snmpLocation = req.stringValue;
            resp.valueType = SnmpMessage::kOctetString;
            resp.stringValue = snmpLocation;
        }
        else
        {
            resp.errorStatus = 2;
            resp.errorIndex = 1;
        }
    }
    else if(equals({ 1, 3, 6, 1, 2, 1, 1, 1, 0 }))
    {
        resp.valueType = SnmpMessage::kOctetString;
        resp.stringValue = snmpName.empty() ? "yanas net device" : snmpName;
    }
    else if(equals({ 1, 3, 6, 1, 2, 1, 1, 5, 0 }))
    {
        resp.valueType = SnmpMessage::kOctetString;
        resp.stringValue = snmpName;
    }
    else if(equals({ 1, 3, 6, 1, 2, 1, 1, 4, 0 }))
    {
        resp.valueType = SnmpMessage::kOctetString;
        resp.stringValue = snmpContact;
    }
    else if(equals({ 1, 3, 6, 1, 2, 1, 1, 6, 0 }))
    {
        resp.valueType = SnmpMessage::kOctetString;
        resp.stringValue = snmpLocation;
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
            resp.intValue = int32_t(portList[idx - 1]->counters.rx);
        }
        else if(prefix({ 1, 3, 6, 1, 2, 1, 2, 2, 1, 16 }, idx) &&
                idx >= 1 && idx <= portList.size())
        {
            resp.valueType = SnmpMessage::kInteger;
            resp.intValue = int32_t(portList[idx - 1]->counters.tx);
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

void Device::SnmpProcessPdu(const SnmpMessage &req, SnmpMessage &resp)
{
    resp.oid = req.oid;
    resp.valueType = SnmpMessage::kNull;
    resp.errorStatus = 0;
    resp.errorIndex = 0;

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

    bool isSet = req.pduType == SnmpMessage::kSetRequest;
    if(isSet)
    {
        if(equals({ 1, 3, 6, 1, 2, 1, 1, 5, 0 }) &&
           req.valueType == SnmpMessage::kOctetString)
        {
            snmpName = req.stringValue;
            resp.valueType = SnmpMessage::kOctetString;
            resp.stringValue = snmpName;
        }
        else if(equals({ 1, 3, 6, 1, 2, 1, 1, 4, 0 }) &&
                req.valueType == SnmpMessage::kOctetString)
        {
            snmpContact = req.stringValue;
            resp.valueType = SnmpMessage::kOctetString;
            resp.stringValue = snmpContact;
        }
        else if(equals({ 1, 3, 6, 1, 2, 1, 1, 6, 0 }) &&
                req.valueType == SnmpMessage::kOctetString)
        {
            snmpLocation = req.stringValue;
            resp.valueType = SnmpMessage::kOctetString;
            resp.stringValue = snmpLocation;
        }
        else
        {
            resp.errorStatus = 2;
            resp.errorIndex = 1;
        }
    }
    else if(equals({ 1, 3, 6, 1, 2, 1, 1, 1, 0 }))
    {
        resp.valueType = SnmpMessage::kOctetString;
        resp.stringValue = snmpName.empty() ? "yanas net device" : snmpName;
    }
    else if(equals({ 1, 3, 6, 1, 2, 1, 1, 5, 0 }))
    {
        resp.valueType = SnmpMessage::kOctetString;
        resp.stringValue = snmpName;
    }
    else if(equals({ 1, 3, 6, 1, 2, 1, 1, 4, 0 }))
    {
        resp.valueType = SnmpMessage::kOctetString;
        resp.stringValue = snmpContact;
    }
    else if(equals({ 1, 3, 6, 1, 2, 1, 1, 6, 0 }))
    {
        resp.valueType = SnmpMessage::kOctetString;
        resp.stringValue = snmpLocation;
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
            resp.intValue = int32_t(portList[idx - 1]->counters.rx);
        }
        else if(prefix({ 1, 3, 6, 1, 2, 1, 2, 2, 1, 16 }, idx) &&
                idx >= 1 && idx <= portList.size())
        {
            resp.valueType = SnmpMessage::kInteger;
            resp.intValue = int32_t(portList[idx - 1]->counters.tx);
        }
    }
}

bool Device::HandleSnmpV3(Port *port, const FramePtr &frame, const IpPacket &ip,
                          const UdpDatagram &udp)
{
    SnmpV3Message req;
    if(!SnmpV3Message::TryFromBytes(udp.payload, req))
        return true;

    uint64_t now = clock ? clock->Now() : 0;
    int32_t engineTime = now > snmpV3Start
        ? int32_t(std::min<uint64_t>((now - snmpV3Start) / kSecond, 0x7FFFFFFFull))
        : 0;

    auto sendReply = [&](const SnmpV3Message &msg) {
        UdpDatagram out;
        out.srcPort = 161;
        out.dstPort = udp.srcPort;
        out.payload = msg.ToBytes();
        IpPacket reply(port->ip, ip.srcIp, IpPacket::kUdp, out.ToBytes());
        port->Send(std::make_shared<const EthernetFrame>(
            frame->src, port->mac, EthernetFrame::kIPv4, reply.ToBytes()));
    };

    if(snmpV3EngineId.empty())
        snmpV3EngineId = { 0x80, 0x00, 0x00, 0x04, 0x79, 0x61, 0x6E, 0x61 };

    if(req.security.engineId.empty() ||
       req.security.engineId != snmpV3EngineId)
    {
        SnmpV3Message rep;
        rep.msgId = req.msgId;
        rep.flags = 0;
        rep.security.engineId = snmpV3EngineId;
        rep.security.boots = snmpV3Boots;
        rep.security.time = engineTime;
        rep.security.user = req.security.user;
        rep.contextEngineId = snmpV3EngineId;
        rep.contextName = req.contextName;
        rep.pdu.pduType = SnmpV3Message::kReport;
        rep.pdu.requestId = req.pdu.requestId;
        SnmpVarbind vb;
        vb.oid = { 1, 3, 6, 1, 6, 3, 15, 1, 1, 4, 0 };
        vb.valueType = SnmpMessage::kCounter32;
        rep.pdu.varbinds = { vb };
        sendReply(rep);
        return true;
    }

    bool auth = (req.flags & SnmpV3Message::kAuthFlag) != 0;
    bool priv = (req.flags & SnmpV3Message::kPrivFlag) != 0;
    bool md5 = snmpV3Auth == "md5";
    std::vector<uint8_t> key;
    std::vector<uint8_t> privKey;
    if(priv && !auth)
        return true;
    if(auth)
    {
        if(snmpV3Auth == "none" || snmpV3Auth.empty() ||
           req.security.user != snmpV3User)
            return true;
        key = SnmpV3Message::LocalizeKey(snmpV3Pass, snmpV3EngineId, md5);
        if(priv)
        {
            if(!snmpV3Priv)
                return true;
            privKey = SnmpV3Message::LocalizePrivacyKey(
                snmpV3Pass, snmpV3EngineId, md5);
        }
        SnmpV3Message verified;
        if(!SnmpV3Message::TryFromBytes(udp.payload, verified, key, md5,
                                        privKey))
            return true;
        req = verified;
    }

    if(req.pdu.pduType != SnmpMessage::kGetRequest &&
       req.pdu.pduType != SnmpMessage::kSetRequest)
        return true;

    SnmpMessage resp;
    resp.pduType = SnmpMessage::kGetResponse;
    resp.requestId = req.pdu.requestId;
    SnmpProcessPdu(req.pdu, resp);

    SnmpV3Message reply;
    reply.msgId = req.msgId;
    reply.maxSize = req.maxSize;
    reply.flags = (auth ? SnmpV3Message::kAuthFlag : 0) |
                  (priv ? SnmpV3Message::kPrivFlag : 0);
    reply.security = req.security;
    reply.security.boots = snmpV3Boots;
    reply.security.time = engineTime;
    reply.security.authParams.assign(auth ? 12 : 0, 0);
    reply.security.privParams = priv ? SaltBytes(snmpV3Salt++)
                                      : std::vector<uint8_t>{};
    reply.contextEngineId = req.contextEngineId.empty()
        ? snmpV3EngineId : req.contextEngineId;
    reply.contextName = req.contextName;
    reply.pdu = resp;
    UdpDatagram out;
    out.srcPort = 161;
    out.dstPort = udp.srcPort;
    std::vector<uint8_t> bytes = reply.ToBytes(
        auth ? key : std::vector<uint8_t>{}, md5, privKey);
    out.payload = bytes;
    IpPacket replyIp(port->ip, ip.srcIp, IpPacket::kUdp, out.ToBytes());
    port->Send(std::make_shared<const EthernetFrame>(
        frame->src, port->mac, EthernetFrame::kIPv4, replyIp.ToBytes()));
    return true;
}
