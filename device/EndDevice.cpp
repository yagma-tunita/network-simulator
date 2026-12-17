#include "EndDevice.hpp"
#include "Port.hpp"
#include "../link/Link.hpp"
#include "../core/IpPacket.hpp"
#include "../core/Ipv6Packet.hpp"
#include "../core/Ipv6Subnet.hpp"
#include "../core/IcmpMessage.hpp"
#include "../core/Icmpv6Message.hpp"
#include "../core/RouterAdvert.hpp"
#include "../core/UdpDatagram.hpp"
#include "../core/IgmpMessage.hpp"
#include "../core/SnmpMessage.hpp"
#include "../core/SnmpV3Message.hpp"
#include "../core/Dhcp6Message.hpp"
#include "../core/Dhcp6Relay.hpp"
#include "../core/TcpSegment.hpp"
#include "../engine/Clock.hpp"
#include "../engine/Scheduler.hpp"
#include "../engine/Event.hpp"
#include <memory>
#include <iostream>
#include <string>
#include <cstddef>
#include <cctype>
#include <algorithm>
#include <iterator>

namespace
{
    Mac MulticastMac(const Ipv4 &group)
    {
        return Mac(0x01, 0x00, 0x5e,
                   uint8_t((group.value >> 16) & 0x7F),
                   uint8_t((group.value >> 8) & 0xFF),
                   uint8_t(group.value & 0xFF));
    }

    std::vector<uint8_t> SaltBytes(uint64_t v)
    {
        std::vector<uint8_t> out(8);
        for(int i = 0; i < 8; ++i)
            out[i] = uint8_t(v >> (56 - 8 * i));
        return out;
    }

    Mac Ipv6MulticastMac(const Ipv6 &group)
    {
        return Mac(0x33, 0x33, group.bytes[12], group.bytes[13],
                   group.bytes[14], group.bytes[15]);
    }

    Ipv6 Ipv6Next(Ipv6 addr)
    {
        for(int i = 15; i >= 0; --i)
        {
            if(++addr.bytes[i] != 0)
                break;
        }
        return addr;
    }

    std::vector<uint8_t> BuildDuid(const Mac &mac)
    {
        std::vector<uint8_t> out{ 0, 3, 0, 1 };
        for(uint8_t b : mac.bytes)
            out.push_back(b);
        return out;
    }

    std::string BytesKey(const std::vector<uint8_t> &bytes)
    {
        return std::string(bytes.begin(), bytes.end());
    }

    void AppendU16Bytes(std::vector<uint8_t> &out, uint16_t v)
    {
        out.push_back(uint8_t(v >> 8));
        out.push_back(uint8_t(v));
    }

    void AppendU32Bytes(std::vector<uint8_t> &out, uint32_t v)
    {
        out.push_back(uint8_t(v >> 24));
        out.push_back(uint8_t(v >> 16));
        out.push_back(uint8_t(v >> 8));
        out.push_back(uint8_t(v));
    }

    std::vector<uint8_t> BuildIaNa(const Ipv6 *addr, uint32_t preferred,
                                    uint32_t valid)
    {
        std::vector<uint8_t> out;
        AppendU32Bytes(out, 1);
        AppendU32Bytes(out, 0);
        AppendU32Bytes(out, 0);
        if(addr)
        {
            AppendU16Bytes(out, 5);
            AppendU16Bytes(out, 24);
            for(uint8_t b : addr->bytes)
                out.push_back(b);
            AppendU32Bytes(out, preferred);
            AppendU32Bytes(out, valid);
        }
        return out;
    }

    bool ParseIaNa(const std::vector<uint8_t> &data, Ipv6 &addr)
    {
        if(data.size() < 12)
            return false;
        std::size_t off = 12;
        while(off + 4 <= data.size())
        {
            uint16_t code = (uint16_t(data[off]) << 8) | data[off + 1];
            uint16_t len = (uint16_t(data[off + 2]) << 8) | data[off + 3];
            off += 4;
            if(off + len > data.size())
                return false;
            if(code == 5 && len >= 24)
            {
                for(std::size_t i = 0; i < 16; ++i)
                    addr.bytes[i] = data[off + i];
                return true;
            }
            off += len;
        }
        return false;
    }

    std::vector<uint8_t> BuildIaPd(const Ipv6 *prefix, uint8_t plen,
                                    uint32_t preferred, uint32_t valid)
    {
        std::vector<uint8_t> out;
        AppendU32Bytes(out, 1);
        AppendU32Bytes(out, 0);
        AppendU32Bytes(out, 0);
        if(prefix)
        {
            AppendU16Bytes(out, 26);
            AppendU16Bytes(out, 25);
            AppendU32Bytes(out, preferred);
            AppendU32Bytes(out, valid);
            out.push_back(plen);
            for(uint8_t b : prefix->bytes)
                out.push_back(b);
        }
        return out;
    }

    bool ParseIaPd(const std::vector<uint8_t> &data,
                   Ipv6 &prefix, uint8_t &plen)
    {
        if(data.size() < 12)
            return false;
        std::size_t off = 12;
        while(off + 4 <= data.size())
        {
            uint16_t code = (uint16_t(data[off]) << 8) | data[off + 1];
            uint16_t len = (uint16_t(data[off + 2]) << 8) | data[off + 3];
            off += 4;
            if(off + len > data.size())
                return false;
            if(code == 26 && len >= 25)
            {
                plen = data[off + 8];
                for(std::size_t i = 0; i < 16; ++i)
                    prefix.bytes[i] = data[off + 9 + i];
                return true;
            }
            off += len;
        }
        return false;
    }

    Ipv6 PrefixAt(const Ipv6 &base, uint16_t index, uint8_t len)
    {
        Ipv6 out = base;
        int bytes = (len + 7) / 8;
        if(bytes >= 1 && bytes <= 16)
            out.bytes[bytes - 1] =
                uint8_t(out.bytes[bytes - 1] + index);
        return out;
    }

    struct PingTimeoutEvent : Event
    {
        EndDevice *dev;
        uint16_t seq;

        PingTimeoutEvent(EndDevice *d, uint16_t s) : dev(d), seq(s) {}

        void Execute(Engine &) override { dev->OnPingTimeout(seq); }
        const char *Name() const override { return "ping-timeout"; }
    };

    struct Ping6TimeoutEvent : Event
    {
        EndDevice *dev;
        uint16_t seq;

        Ping6TimeoutEvent(EndDevice *d, uint16_t s) : dev(d), seq(s) {}

        void Execute(Engine &) override { dev->OnPing6Timeout(seq); }
        const char *Name() const override { return "ping6-timeout"; }
    };

    struct TraceNextEvent : Event
    {
        EndDevice *dev;
        explicit TraceNextEvent(EndDevice *d) : dev(d) {}

        void Execute(Engine &) override { dev->AdvanceTrace(); }
        const char *Name() const override { return "trace-next"; }
    };

    struct Trace6NextEvent : Event
    {
        EndDevice *dev;
        explicit Trace6NextEvent(EndDevice *d) : dev(d) {}

        void Execute(Engine &) override { dev->AdvanceTrace6(); }
        const char *Name() const override { return "trace6-next"; }
    };

    struct DhcpTimerEvent : Event
    {
        EndDevice *dev;
        uint64_t gen;

        DhcpTimerEvent(EndDevice *d, uint64_t g) : dev(d), gen(g) {}

        void Execute(Engine &) override { dev->OnDhcpTimer(gen); }
        const char *Name() const override { return "dhcp-timer"; }
    };

    struct UdpFlowEvent : Event
    {
        EndDevice *dev;
        uint64_t gen;

        UdpFlowEvent(EndDevice *d, uint64_t g) : dev(d), gen(g) {}

        void Execute(Engine &) override { dev->OnUdpFlowTick(gen); }
        const char *Name() const override { return "udp-flow"; }
    };

}

void EndDevice::OnFrame(Port *port, const FramePtr &frame)
{
    if (!port)
        return;

    if (frame->type == EthernetFrame::kLLDP)
    {
        HandleLldp(port, frame);
        return;
    }

    if (HandleSnmp(port, frame))
        return;

    if ((port->mac != frame->dst) && !frame->IsBroadcast() &&
        !frame->dst.IsGroup())
        return;

    if (frame->type == EthernetFrame::kARP)
    {
        arp.HandleArp(port, *frame);
        FlushPending();
    }
    else if (frame->type == EthernetFrame::kIPv4)
    {
        HandleIp(port, frame);
    }
    else if (frame->type == EthernetFrame::kIPv6)
    {
        HandleIpv6(port, frame);
    }
}

void EndDevice::SetIpv6(Port *port, const Ipv6 &addr)
{
    if(!port)
        return;
    port->hasIp6 = true;
    port->ip6 = addr;
}

void EndDevice::SendIpv6(Port *egress, const Ipv6 &dstIp, const Mac &dstMac,
                         const Icmpv6Message &msg, uint8_t hopLimit)
{
    if(!egress || !egress->hasIp6)
        return;

    Ipv6Packet pkt(egress->ip6, dstIp, Icmpv6Message::kNextHeader,
                   msg.ToBytes(egress->ip6, dstIp));
    pkt.hopLimit = hopLimit;
    if(msg.type == Icmpv6Message::kNeighborSolicit ||
       msg.type == Icmpv6Message::kNeighborAdvert ||
       msg.type == Icmpv6Message::kRouterSolicit ||
       msg.type == Icmpv6Message::kRouterAdvert)
        pkt.hopLimit = 255;

    egress->Send(std::make_shared<const EthernetFrame>(
        dstMac, egress->mac, EthernetFrame::kIPv6, pkt.ToBytes()));
}

bool EndDevice::ResolveNextHop6(const Ipv6 &target, Port *&egress,
                                Ipv6 &nextHop)
{
    for(Port *p : portList)
        if(p->hasIp6 && Ipv6Subnet(p->ip6, p->prefix6).Contains(target))
        {
            egress = p;
            nextHop = target;
            return true;
        }

    if(hasGateway6)
        for(Port *p : portList)
            if(p->hasIp6 &&
               Ipv6Subnet(p->ip6, p->prefix6).Contains(gateway6))
            {
                egress = p;
                nextHop = gateway6;
                return true;
            }

    for(Port *p : portList)
        if(p->hasIp6)
        {
            egress = p;
            nextHop = target;
            return true;
        }
    return false;
}

void EndDevice::SendEcho6(Port *egress, const Ipv6 &targetIp,
                          const Ipv6 &nextHop, uint16_t seq, uint8_t hopLimit)
{
    auto it = ndCache.find(nextHop);
    if(it == ndCache.end() || !egress)
        return;

    auto oit = outstanding6.find(seq);
    if(oit != outstanding6.end())
    {
        oit->second.sentAt = clock ? clock->Now() : 0;
        oit->second.sent = true;
    }

    Icmpv6Message req;
    req.type = Icmpv6Message::kEchoRequest;
    req.id = 0x1234;
    req.seq = seq;
    req.payload.assign(ping6PayloadSize, uint8_t(seq));
    SendIpv6(egress, targetIp, it->second, req, hopLimit);
}

void EndDevice::Ping6(const Ipv6 &targetIp, std::size_t payload)
{
    Port *egress = nullptr;
    Ipv6 nextHop;
    if(!ResolveNextHop6(targetIp, egress, nextHop))
    {
        std::cout << "ping6: no IPv6 address\n";
        return;
    }

    uint16_t seq = ++nextPingSeq;
    ping6PayloadSize = payload;
    outstanding6[seq] = Ping6Outstanding{ targetIp, 0, false };
    if(scheduler)
        scheduler->ScheduleAfter(kPingTimeout,
            std::make_unique<Ping6TimeoutEvent>(this, seq));

    auto it = ndCache.find(nextHop);
    if(it != ndCache.end())
    {
        SendEcho6(egress, targetIp, nextHop, seq);
        return;
    }

    pendingPing6[nextHop].push_back(
        PendingPing6{ targetIp, nextHop, egress, seq, 64 });
    Icmpv6Message ns;
    ns.type = Icmpv6Message::kNeighborSolicit;
    ns.target = nextHop;
    ns.options = NdpLinkLayerOption(1, egress->mac);
    SendIpv6(egress, NdpSolicitedNode(nextHop), NdpSolicitedMac(nextHop), ns);
}

void EndDevice::Traceroute6(const Ipv6 &targetIp, uint8_t maxHops)
{
    traceHops6.clear();
    traceTarget6 = targetIp;
    traceMaxHops6 = maxHops;
    traceTtl6 = 1;
    traceActive6 = true;

    std::cout << "traceroute6 to " << targetIp.ToString()
              << " (" << int(maxHops) << " hops max)\n";
    SendTrace6Probe();
}

void EndDevice::SendTrace6Probe()
{
    if(!traceActive6)
        return;
    if(traceTtl6 > traceMaxHops6)
    {
        traceActive6 = false;
        return;
    }

    Port *egress = nullptr;
    Ipv6 nextHop;
    if(!ResolveNextHop6(traceTarget6, egress, nextHop))
    {
        std::cout << "traceroute6: no IPv6 address\n";
        traceActive6 = false;
        return;
    }

    uint16_t seq = ++nextPingSeq;
    traceHops6[seq] = traceTtl6;
    outstanding6[seq] = Ping6Outstanding{ traceTarget6, 0, false };
    if(scheduler)
        scheduler->ScheduleAfter(kPingTimeout,
            std::make_unique<Ping6TimeoutEvent>(this, seq));

    auto it = ndCache.find(nextHop);
    if(it != ndCache.end())
    {
        SendEcho6(egress, traceTarget6, nextHop, seq, traceTtl6);
        return;
    }

    pendingPing6[nextHop].push_back(
        PendingPing6{ traceTarget6, nextHop, egress, seq, traceTtl6 });
    Icmpv6Message ns;
    ns.type = Icmpv6Message::kNeighborSolicit;
    ns.target = nextHop;
    ns.options = NdpLinkLayerOption(1, egress->mac);
    SendIpv6(egress, NdpSolicitedNode(nextHop), NdpSolicitedMac(nextHop), ns);
}

void EndDevice::ScheduleNextTrace6()
{
    if(!traceActive6)
        return;
    if(traceTtl6 >= traceMaxHops6)
    {
        traceActive6 = false;
        return;
    }

    if(scheduler)
        scheduler->ScheduleAfter(1, std::make_unique<Trace6NextEvent>(this));
    else
        AdvanceTrace6();
}

void EndDevice::AdvanceTrace6()
{
    if(!traceActive6)
        return;
    ++traceTtl6;
    SendTrace6Probe();
}

void EndDevice::StartSlaac(Port *port)
{
    if(!port)
        return;
    port->slaac = true;
    SendRs(port);
}

void EndDevice::SendRs(Port *port)
{
    if(!port || !port->link)
        return;

    Ipv6 src;
    Ipv6 dst("ff02::2");
    Icmpv6Message rs;
    rs.type = Icmpv6Message::kRouterSolicit;
    Ipv6Packet pkt(src, dst, Icmpv6Message::kNextHeader,
                   rs.ToBytes(src, dst));
    pkt.hopLimit = 255;
    port->Send(std::make_shared<const EthernetFrame>(
        Mac(0x33, 0x33, 0x00, 0x00, 0x00, 0x02), port->mac,
        EthernetFrame::kIPv6, pkt.ToBytes()));
}

void EndDevice::HandleIpv6(Port *port, const FramePtr &frame)
{
    if(!port)
        return;

    Ipv6Packet pkt;
    if(!Ipv6Packet::TryFromBytes(frame->payload, pkt))
        return;
    if(!(pkt.dstIp == port->ip6) && pkt.dstIp.bytes[0] != 0xFF)
        return;
    if(pkt.dstIp.bytes[0] == 0xFF && pkt.nextHeader == IpPacket::kUdp &&
       mld6Groups.count(pkt.dstIp))
    {
        ++multicast6Received;
        return;
    }
    if(pkt.nextHeader == IpPacket::kUdp)
    {
        UdpDatagram udp;
        if(UdpDatagram::TryFromBytes(pkt.payload, udp) &&
           (udp.dstPort == 546 || udp.dstPort == 547))
            HandleDhcp6(port, pkt, udp, frame->src);
        return;
    }
    if(pkt.nextHeader != Icmpv6Message::kNextHeader)
        return;

    Icmpv6Message msg;
    if(!Icmpv6Message::TryFromBytes(pkt.payload, pkt.srcIp, pkt.dstIp, msg))
        return;

    if(msg.type == Icmpv6Message::kPacketTooBig)
    {
        if(msg.payload.size() >= Ipv6Packet::kHeaderSize && msg.mtu >= 1280)
        {
            Ipv6 dst;
            for(std::size_t i = 0; i < 16; ++i)
                dst.bytes[i] = msg.payload[24 + i];
            pathMtu6[dst] = uint16_t(msg.mtu);
        }
        return;
    }

    if(msg.type == Icmpv6Message::kRouterAdvert)
    {
        if(!port->slaac)
            return;
        uint16_t lifetime = 0;
        RaPrefixInfo info;
        if(!ParseRouterAdvert(msg.payload, lifetime, info) ||
           !info.autonomous || info.prefixLen > 64)
            return;
        Ipv6 addr = info.prefix;
        addr.bytes[8] = uint8_t(port->mac.bytes[0] ^ 0x02);
        addr.bytes[9] = port->mac.bytes[1];
        addr.bytes[10] = port->mac.bytes[2];
        addr.bytes[11] = 0xFF;
        addr.bytes[12] = 0xFE;
        addr.bytes[13] = port->mac.bytes[3];
        addr.bytes[14] = port->mac.bytes[4];
        addr.bytes[15] = port->mac.bytes[5];
        port->ip6 = addr;
        port->prefix6 = info.prefixLen;
        port->hasIp6 = true;
        ndCache[pkt.srcIp] = frame->src;
        if(lifetime > 0)
            SetGateway6(pkt.srcIp);
        return;
    }

    if(!port->hasIp6)
        return;

    if(msg.type == 130)
    {
        Ipv6 query;
        bool general = true;
        for(std::size_t i = 0; i < 16 && i < msg.payload.size(); ++i)
        {
            query.bytes[i] = msg.payload[i];
            if(query.bytes[i])
                general = false;
        }
        for(const Ipv6 &g : mld6Groups)
            if(general || g == query)
                SendMld(131, g, port);
        return;
    }

    if(msg.type == Icmpv6Message::kNeighborSolicit)
    {
        if(!(msg.target == port->ip6))
            return;
        Icmpv6Message na;
        na.type = Icmpv6Message::kNeighborAdvert;
        na.ndFlags = 0x60000000u;
        na.target = port->ip6;
        na.options = NdpLinkLayerOption(2, port->mac);
        SendIpv6(port, pkt.srcIp, frame->src, na);
        return;
    }

    if(msg.type == Icmpv6Message::kNeighborAdvert)
    {
        ndCache[msg.target] = frame->src;
        auto it = pendingPing6.find(msg.target);
        if(it != pendingPing6.end())
        {
            std::vector<PendingPing6> pending = std::move(it->second);
            pendingPing6.erase(it);
            for(const PendingPing6 &p : pending)
                SendEcho6(p.egress, p.target, p.nextHop, p.seq, p.hopLimit);
        }
        return;
    }

    if(msg.type == Icmpv6Message::kEchoRequest)
    {
        Icmpv6Message rep = msg;
        rep.type = Icmpv6Message::kEchoReply;
        SendIpv6(port, pkt.srcIp, frame->src, rep);
        return;
    }

    if(msg.type == Icmpv6Message::kEchoReply)
    {
        auto th = traceHops6.find(msg.seq);
        if(th != traceHops6.end())
        {
            std::cout << "hop " << int(th->second) << ": "
                      << pkt.srcIp.ToString() << " (target)\n";
            traceHops6.erase(th);
            outstanding6.erase(msg.seq);
            traceActive6 = false;
            return;
        }

        auto oit = outstanding6.find(msg.seq);
        if(oit != outstanding6.end())
        {
            std::cout << "ping6 reply from " << pkt.srcIp.ToString()
                      << " seq=" << msg.seq << "\n";
            outstanding6.erase(oit);
        }
        return;
    }

    if(msg.type == Icmpv6Message::kDestUnreachable ||
       msg.type == Icmpv6Message::kTimeExceeded)
    {
        Ipv6Packet orig;
        Icmpv6Message oc;
        uint16_t oseq = 0;
        bool haveSeq = false;
        if(Ipv6Packet::TryFromBytes(msg.payload, orig) &&
           orig.nextHeader == Icmpv6Message::kNextHeader &&
           Icmpv6Message::TryFromBytes(orig.payload, orig.srcIp, orig.dstIp, oc) &&
           oc.type == Icmpv6Message::kEchoRequest)
        {
            oseq = oc.seq;
            haveSeq = true;
            outstanding6.erase(oseq);
            for(auto pit = pendingPing6.begin(); pit != pendingPing6.end();)
            {
                std::vector<PendingPing6> &v = pit->second;
                v.erase(std::remove_if(v.begin(), v.end(),
                        [&](const PendingPing6 &p) { return p.seq == oseq; }),
                        v.end());
                if(v.empty()) pit = pendingPing6.erase(pit);
                else ++pit;
            }
        }

        auto th = haveSeq ? traceHops6.find(oseq) : traceHops6.end();
        if(th != traceHops6.end())
        {
            uint8_t ttl = th->second;
            traceHops6.erase(th);
            if(msg.type == Icmpv6Message::kTimeExceeded)
            {
                std::cout << "hop " << int(ttl) << ": "
                          << pkt.srcIp.ToString() << "\n";
                ScheduleNextTrace6();
            }
            else
            {
                std::cout << "hop " << int(ttl) << ": unreachable ("
                          << pkt.srcIp.ToString() << ")\n";
                traceActive6 = false;
            }
            return;
        }

        std::cout << (msg.type == Icmpv6Message::kTimeExceeded
                          ? "icmp6 time exceeded from "
                          : "icmp6 unreachable from ")
                  << pkt.srcIp.ToString() << "\n";
    }
}

void EndDevice::HandleIp(Port *port, const FramePtr &frame)
{
    IpPacket pkt;
    if (!IpPacket::TryFromBytes(frame->payload, pkt))
        return;

    if (pkt.protocol == IpPacket::kUdp)
    {
        UdpDatagram d;
        if (!UdpDatagram::TryFromBytes(pkt.payload, d))
            return;
        if (d.dstPort == 67 || d.dstPort == 68)
        {
            HandleDhcp(port, pkt, d);
            return;
        }
    }

    if (!port->hasIp)
        return;
    bool multicast = (pkt.dstIp.value & 0xF0000000u) == 0xE0000000u;
    if (!(pkt.dstIp == port->ip) &&
        !(multicast && multicastGroups.count(pkt.dstIp)))
        return;

    if (pkt.protocol == IpPacket::kUdp)
    {
        UdpDatagram d;
        if (!UdpDatagram::TryFromBytes(pkt.payload, d))
            return;

        if (udpSinkEnabled && d.dstPort == udpSinkPort)
        {
            ++udpSinkPackets;
            udpSinkBytes += d.payload.size();
            return;
        }

        if (udpEchoEnabled && d.dstPort == udpEchoPort)
        {
            UdpDatagram rep;
            rep.srcPort = d.dstPort;
            rep.dstPort = d.srcPort;
            rep.payload = d.payload;
            IpPacket out(port->ip, pkt.srcIp, IpPacket::kUdp, rep.ToBytes());
            port->Send(std::make_shared<const EthernetFrame>(
                frame->src, port->mac, EthernetFrame::kIPv4, out.ToBytes()));
            return;
        }

        if ((d.dstPort == 53 && dnsServerEnabled) ||
            (dnsClientPort != 0 && d.dstPort == dnsClientPort) ||
            (dnsUpdateActive && d.dstPort == dnsUpdatePort))
        {
            HandleDns(port, pkt, d);
            return;
        }

        if (snmpPending && d.dstPort == 40001)
        {
            SnmpMessage resp;
            if(SnmpMessage::TryFromBytes(d.payload, resp) &&
               resp.pduType == SnmpMessage::kGetResponse)
            {
                std::string value = "null";
                if(resp.valueType == SnmpMessage::kInteger)
                    value = std::to_string(resp.intValue);
                else if(resp.valueType == SnmpMessage::kOctetString)
                    value = resp.stringValue;
                std::cout << "snmp " << SnmpMessage::OidString(resp.oid)
                          << " = " << value << "\n";
            }
            snmpPending = false;
            return;
        }

        if (snmpV3Pending && d.dstPort == 40003)
        {
            HandleSnmpV3Reply(d.payload);
            return;
        }

        std::string text(d.payload.begin(), d.payload.end());
        std::cout << "udp from " << pkt.srcIp.ToString() << ":" << d.srcPort
                  << " \"" << text << "\"";
        if(pkt.dscp)
            std::cout << " dscp=" << int(pkt.dscp);
        std::cout << "\n";
        return;
    }

    if (pkt.protocol == IpPacket::kTcp)
    {
        if(!HandleTcpStack(port, pkt, frame->src))
            HandleTcp(port, pkt, clock ? clock->Now() : 0);
        return;
    }

    if (pkt.protocol != IpPacket::kIcmp)
        return;

    IcmpMessage icmp;
    if (!IcmpMessage::TryFromBytes(pkt.payload, icmp))
        return;

    uint64_t now = clock ? clock->Now() : 0;

    if (icmp.type == IcmpMessage::kEchoRequest)
    {
        IcmpMessage reply = icmp;
        reply.type = IcmpMessage::kEchoReply;
        IpPacket out(port->ip, pkt.srcIp, IpPacket::kIcmp, reply.ToBytes());
        port->Send(std::make_shared<const EthernetFrame>(
            frame->src, port->mac, EthernetFrame::kIPv4, out.ToBytes()));
        return;
    }

    if (icmp.type == IcmpMessage::kEchoReply)
    {
        auto th = traceHops.find(icmp.seq);
        if (th != traceHops.end())
        {
            std::cout << "hop " << int(th->second) << ": "
                      << pkt.srcIp.ToString() << " (target)\n";
            traceHops.erase(th);
            outstanding.erase(icmp.seq);
            traceActive = false;
            return;
        }

        auto it = outstanding.find(icmp.seq);
        if (it != outstanding.end() && it->second.sent)
        {
            uint64_t rtt = now - it->second.sentAt;
            std::cout << "ping reply from " << pkt.srcIp.ToString()
                      << " seq=" << icmp.seq << " time=" << rtt << "\n";
            outstanding.erase(it);
        }
        else
        {
            std::cout << "ping reply from " << pkt.srcIp.ToString()
                      << " seq=" << icmp.seq << "\n";
            if (it != outstanding.end())
                outstanding.erase(it);
        }
        return;
    }

    if (icmp.type == IcmpMessage::kTimeExceeded ||
        icmp.type == IcmpMessage::kDestUnreachable)
    {
        IpPacket orig;
        IcmpMessage oc;
        uint16_t oseq = 0;
        bool haveSeq = false;
        if (IpPacket::TryFromBytes(icmp.payload, orig) &&
            orig.protocol == IpPacket::kIcmp &&
            IcmpMessage::TryFromBytes(orig.payload, oc))
        {
            oseq = oc.seq;
            haveSeq = true;
        }

        auto th = haveSeq ? traceHops.find(oseq) : traceHops.end();
        if (th != traceHops.end())
        {
            uint8_t ttl = th->second;
            traceHops.erase(th);
            if (haveSeq) outstanding.erase(oseq);

            if (icmp.type == IcmpMessage::kTimeExceeded)
            {
                std::cout << "hop " << int(ttl) << ": " << pkt.srcIp.ToString() << "\n";
                ScheduleNextTrace();
            }
            else
            {
                std::cout << "hop " << int(ttl) << ": unreachable ("
                          << pkt.srcIp.ToString() << ")\n";
                traceActive = false;
            }
            return;
        }

        if (icmp.type == IcmpMessage::kDestUnreachable &&
            icmp.code == IcmpMessage::kFragNeeded)
        {
            if(icmp.payload.size() >= 24 && icmp.payload[9] == IpPacket::kTcp)
            {
                uint16_t localPort =
                    uint16_t((icmp.payload[20] << 8) | icmp.payload[21]);
                uint16_t remotePort =
                    uint16_t((icmp.payload[22] << 8) | icmp.payload[23]);
                Ipv4 remote(
                    (uint32_t(icmp.payload[16]) << 24) |
                    (uint32_t(icmp.payload[17]) << 16) |
                    (uint32_t(icmp.payload[18]) << 8) |
                    uint32_t(icmp.payload[19]));
                TcpConnection *conn =
                    FindTcpConn(localPort, remote, remotePort);
                if(conn)
                    conn->OnPathMtu(icmp.nextHopMtu);
            }
            std::cout << "icmp frag needed from " << pkt.srcIp.ToString()
                      << " mtu=" << icmp.nextHopMtu << "\n";
            if (haveSeq)
                outstanding.erase(oseq);
            return;
        }

        std::cout << (icmp.type == IcmpMessage::kTimeExceeded
                          ? "icmp time exceeded from "
                          : "icmp unreachable from ")
                  << pkt.srcIp.ToString() << "\n";
        if (haveSeq)
            outstanding.erase(oseq);
    }
}

void EndDevice::SendArpRequest(Ipv4 targetIp)
{
    Port *chosen = nullptr;
    for (Port *p : portList)
    {
        if (p->hasIp && p->subnet.Contains(targetIp))
        {
            chosen = p;
            break;
        }
    }

    arp.SendArpRequest(targetIp, chosen);
}

bool EndDevice::Lookup(Ipv4 ip, Mac &outMac)
{
    return arp.Lookup(ip, outMac);
}

void EndDevice::SetClock(Clock *c)
{
    Device::SetClock(c);
    arp.SetClock(c);
}

void EndDevice::SendPing(Ipv4 targetIp, uint16_t seq, uint8_t ttl)
{
    SendEcho(targetIp, seq, ttl);
}

void EndDevice::SendEcho(Ipv4 targetIp, uint16_t seq, uint8_t ttl)
{
    Port *egress = nullptr;
    Ipv4 nextHop;

    for (Port *p : portList)
    {
        if (p->hasIp && p->subnet.Contains(targetIp))
        {
            egress = p;
            nextHop = targetIp;
            break;
        }
    }

    if (!egress)
    {
        if (!hasGateway)
            return;
        nextHop = gateway;
        for (Port *p : portList)
        {
            if (p->hasIp && p->subnet.Contains(gateway))
            {
                egress = p;
                break;
            }
        }
    }

    if (!egress)
        return;

    if (seq == 0)
        seq = ++nextPingSeq;

    IcmpMessage req;
    req.type = IcmpMessage::kEchoRequest;
    req.id = 0x1234;
    req.seq = seq;

    IpPacket pkt(egress->ip, targetIp, IpPacket::kIcmp, req.ToBytes());
    pkt.ttl = ttl;

    outstanding[seq] = PingOutstanding{ targetIp, 0, false };

    if (scheduler)
        scheduler->ScheduleAfter(kPingTimeout, std::make_unique<PingTimeoutEvent>(this, seq));

    Mac dstMac;
    if (arp.Lookup(nextHop, dstMac))
    {
        uint64_t now = clock ? clock->Now() : 0;
        outstanding[seq].sentAt = now;
        outstanding[seq].sent = true;
        egress->Send(std::make_shared<const EthernetFrame>(
            dstMac, egress->mac, EthernetFrame::kIPv4, pkt.ToBytes()));
    }
    else
    {
        bool alreadyPending =
            pendingArpCounts.find(nextHop.value) != pendingArpCounts.end();
        if (pendingPings.size() < kMaxPending)
        {
            pendingPings.push_back(PendingPing{ egress, nextHop, pkt, seq });
            NotePendingArp(nextHop);
        }
        else
            ++droppedPending;

        if (!alreadyPending)
            arp.SendArpRequest(nextHop, egress);
    }
}

void EndDevice::SetUdpEcho(bool on, uint16_t port)
{
    udpEchoEnabled = on;
    udpEchoPort = port;
}

void EndDevice::SetUdpSink(bool on, uint16_t port)
{
    udpSinkEnabled = on;
    udpSinkPort = port;
}

void EndDevice::StartUdpFlow(Ipv4 dst, uint16_t port, uint32_t count,
                             uint32_t size, uint64_t interval)
{
    ++udpFlowGen;
    udpFlowDst = dst;
    udpFlowPort = port;
    udpFlowCount = count;
    udpFlowSent = 0;
    udpFlowSize = size;
    udpFlowInterval = interval;
    udpFlowActive = count > 0 && scheduler != nullptr;
    if(udpFlowActive)
        scheduler->ScheduleAfter(0,
            std::make_unique<UdpFlowEvent>(this, udpFlowGen));
}

void EndDevice::StopUdpFlow()
{
    udpFlowActive = false;
    ++udpFlowGen;
}

void EndDevice::OnUdpFlowTick(uint64_t gen)
{
    if(!udpFlowActive || gen != udpFlowGen)
        return;
    if(udpFlowSent >= udpFlowCount)
    {
        udpFlowActive = false;
        return;
    }
    std::string payload(udpFlowSize, char('a' + (udpFlowSent % 26)));
    SendUdp(udpFlowDst, udpFlowPort, payload, 40000);
    ++udpFlowSent;
    if(udpFlowSent >= udpFlowCount)
    {
        udpFlowActive = false;
        return;
    }
    scheduler->ScheduleAfter(udpFlowInterval,
        std::make_unique<UdpFlowEvent>(this, udpFlowGen));
}

void EndDevice::SetTcpEcho(bool on, uint16_t port)
{
    tcpEchoEnabled = on;
    tcpEchoPort = port;
}

void EndDevice::SetTcpListen(bool on, uint16_t port)
{
    tcpListenEnabled = on;
    tcpListenPort = port;
}

void EndDevice::SetTcpKeepalive(bool on, uint64_t idle, uint64_t interval,
                                uint8_t count)
{
    tcpKeepalive = on;
    tcpKeepIdle = Seconds(idle);
    tcpKeepInterval = Seconds(interval);
    tcpKeepCount = count;
    for(TcpConnection &c : tcpConns)
        c.SetKeepalive(on, tcpKeepIdle, tcpKeepInterval, count);
}

TcpConnection &EndDevice::NewTcpConnection()
{
    tcpConns.emplace_back();
    TcpConnection &c = tcpConns.back();
    TcpConnection *cp = &c;
    c.SetScheduler(scheduler);
    c.congestion = tcpCongestion;
    c.tlpEnabled = tcpTlp;
    c.prrEnabled = tcpPrr;
    c.rackEnabled = tcpRack;
    c.pacingEnabled = tcpPacing;
    c.plpmtudEnabled = tcpPlpmtud;
    c.out = [this, cp](const TcpSegment &s) { SendTcpSegment(*cp, s); };
    c.queryPathMtu = [this, cp]() -> uint16_t {
        Port *egress = nullptr;
        Ipv4 nextHop;
        if(!ResolveNextHop(cp->remoteIp, egress, nextHop) ||
           !egress || !egress->link)
            return 0;
        return egress->link->mtu;
    };
    c.onKeepaliveTimeout = []() { std::cout << "tcp: keepalive timeout\n"; };
    c.SetKeepalive(tcpKeepalive, tcpKeepIdle, tcpKeepInterval, tcpKeepCount);
    return c;
}

uint16_t EndDevice::AllocateTcpLocalPort()
{
    if(tcpPortMin == 0 || tcpPortMax < tcpPortMin)
        return 0;
    uint32_t span = uint32_t(tcpPortMax - tcpPortMin) + 1;
    uint32_t start = uint32_t(tcpPortCursor - tcpPortMin);
    if(start >= span)
        start = 0;

    for(uint32_t i = 0; i < span; ++i)
    {
        uint32_t offset = (start + i) % span;
        uint16_t port = uint16_t(tcpPortMin + offset);
        bool used = false;
        for(const TcpConnection &c : tcpConns)
            if(c.localPort == port)
            {
                used = true;
                break;
            }
        if(!used)
        {
            tcpPortCursor = uint16_t(tcpPortMin +
                ((offset + 1) % span));
            return port;
        }
    }
    return 0;
}

uint16_t EndDevice::TcpMssLimit(Port *port) const
{
    uint32_t limit = 1460;
    if(port && port->link && port->link->mtu > 40)
    {
        limit = uint32_t(port->link->mtu) - 40;
        if(limit < 536)
            limit = 536;
        if(limit > 8960)
            limit = 8960;
    }
    return uint16_t(limit);
}

void EndDevice::IndexTcpConn(TcpConnection &c)
{
    tcpConnIndex[std::make_tuple(c.localPort, c.remoteIp.value,
                                 c.remotePort)] = &c;
}

TcpConnection *EndDevice::FindTcpConn(uint16_t localPort, Ipv4 remote, uint16_t remotePort)
{
    if(tcpLastConn && tcpLastConn->state != TcpConnection::Closed &&
       tcpLastConn->localPort == localPort &&
       tcpLastConn->remoteIp == remote &&
       tcpLastConn->remotePort == remotePort)
        return tcpLastConn;

    TcpConnKey key = std::make_tuple(localPort, remote.value, remotePort);
    auto indexed = tcpConnIndex.find(key);
    if(indexed != tcpConnIndex.end())
    {
        TcpConnection *c = indexed->second;
        if(c && c->state != TcpConnection::Closed)
        {
            tcpLastConn = c;
            return c;
        }
        tcpConnIndex.erase(indexed);
    }

    for(TcpConnection &c : tcpConns)
    {
        if(c.state != TcpConnection::Closed &&
           c.localPort == localPort && c.remoteIp == remote && c.remotePort == remotePort)
        {
            tcpConnIndex[key] = &c;
            tcpLastConn = &c;
            return &c;
        }
    }
    return nullptr;
}

void EndDevice::CleanupTcpConns()
{
    for(auto it = tcpConns.begin(); it != tcpConns.end(); )
    {
        if(it->state == TcpConnection::Closed)
        {
            TcpConnKey key = std::make_tuple(it->localPort, it->remoteIp.value,
                                             it->remotePort);
            auto indexed = tcpConnIndex.find(key);
            if(indexed != tcpConnIndex.end() && indexed->second == &*it)
                tcpConnIndex.erase(indexed);
            tcpLastConn = nullptr;
            it = tcpConns.erase(it);
        }
        else
            ++it;
    }
}

void EndDevice::SendTcpReset(Port *ingress, const IpPacket &pkt,
                             const TcpSegment &seg, const Mac &srcMac)
{
    if(!ingress || (seg.flags & TcpSegment::kRst))
        return;

    TcpSegment rst;
    rst.srcPort = seg.dstPort;
    rst.dstPort = seg.srcPort;

    uint32_t ack = seg.seq + uint32_t(seg.payload.size());
    if(seg.flags & TcpSegment::kSyn) ++ack;
    if(seg.flags & TcpSegment::kFin) ++ack;

    if(seg.flags & TcpSegment::kAck)
    {
        rst.flags = TcpSegment::kRst;
        rst.seq = seg.ack;
    }
    else
    {
        rst.flags = TcpSegment::kRst | TcpSegment::kAck;
        rst.ack = ack;
    }

    IpPacket out(ingress->ip, pkt.srcIp, IpPacket::kTcp,
                 rst.ToBytes(ingress->ip, pkt.srcIp));

    ++tcpResetsSent;
    ingress->Send(std::make_shared<const EthernetFrame>(
        srcMac, ingress->mac, EthernetFrame::kIPv4, out.ToBytes()));
}

uint32_t EndDevice::TcpCookieSecret(Port *port) const
{
    uint32_t h = 0x9e3779b9u;
    if(port)
    {
        for(std::size_t i = 0; i < 6; ++i)
            h = (h ^ port->mac.bytes[i]) * 16777619u;
        h = (h ^ port->ip.value) * 16777619u;
    }
    return h;
}

uint32_t EndDevice::TcpCookie(Port *port, Ipv4 remote, uint16_t rport,
                              uint32_t clientIsn, uint64_t bucket) const
{
    uint32_t h = TcpCookieSecret(port);
    h = (h ^ remote.value) * 16777619u;
    h = (h ^ uint32_t(rport)) * 16777619u;
    h = (h ^ uint32_t(tcpListenPort)) * 16777619u;
    h = (h ^ clientIsn) * 16777619u;
    h = (h ^ uint32_t(bucket)) * 16777619u;
    h ^= h >> 16;
    return h ? h : 1;
}

void EndDevice::SendTcpCookieSynAck(Port *ingress, const IpPacket &pkt,
                                    const TcpSegment &seg, const Mac &srcMac,
                                    uint32_t clientIsn)
{
    if(!ingress)
        return;

    uint64_t bucket = (clock ? clock->Now() : 0) / Seconds(30);
    uint32_t iss = TcpCookie(ingress, pkt.srcIp, seg.srcPort, clientIsn, bucket);

    TcpSegment syn;
    syn.srcPort = tcpListenPort;
    syn.dstPort = seg.srcPort;
    syn.seq = iss;
    syn.ack = clientIsn + 1;
    syn.flags = TcpSegment::kSyn | TcpSegment::kAck;
    syn.window = 65535;
    syn.options = { 2, 4, 0x03, 0xE8 };

    IpPacket out(ingress->ip, pkt.srcIp, IpPacket::kTcp,
                 syn.ToBytes(ingress->ip, pkt.srcIp));

    ++tcpCookiesSent;
    ingress->Send(std::make_shared<const EthernetFrame>(
        srcMac, ingress->mac, EthernetFrame::kIPv4, out.ToBytes()));
}

bool EndDevice::AcceptTcpCookie(Port *ingress, const IpPacket &pkt,
                                const TcpSegment &seg, const Mac &)
{
    if(!ingress || !tcpListenEnabled)
        return false;
    if(!(seg.flags & TcpSegment::kAck) || (seg.flags & TcpSegment::kSyn))
        return false;
    if(seg.ack == 0 || seg.seq == 0)
        return false;

    uint32_t iss = seg.ack - 1;
    uint32_t clientIsn = seg.seq - 1;
    uint64_t bucket = (clock ? clock->Now() : 0) / Seconds(30);
    uint32_t expected = TcpCookie(ingress, pkt.srcIp, seg.srcPort, clientIsn, bucket);
    if(iss != expected)
    {
        expected = TcpCookie(ingress, pkt.srcIp, seg.srcPort, clientIsn,
                             bucket > 0 ? bucket - 1 : 0);
        if(iss != expected)
            return false;
    }

    if(tcpConns.size() >= kMaxTcpConns)
        return false;

    TcpConnection &c = NewTcpConnection();
    TcpConnection *cp = &c;
    c.mssLimit = TcpMssLimit(ingress);
    c.mss = c.mssLimit;
    c.onData = [cp](const std::vector<uint8_t> &data) { cp->SendData(data); };
    c.OpenPassiveCookie(ingress->ip, tcpListenPort, pkt.srcIp,
                        seg.srcPort, clientIsn, iss);
    c.OnSegment(seg, pkt.srcIp, pkt.ecn);
    IndexTcpConn(c);

    ++tcpAccepted;
    ++tcpCookiesAccepted;
    return true;
}

void EndDevice::SendTcpSegment(TcpConnection &conn, const TcpSegment &seg)
{
    Port *egress = nullptr;
    Ipv4 nextHop;
    if(!ResolveNextHop(conn.remoteIp, egress, nextHop))
        return;

    std::vector<uint8_t> bytes = seg.ToBytes(conn.localIp, conn.remoteIp);
    IpPacket pkt(conn.localIp, conn.remoteIp, IpPacket::kTcp, bytes);
    pkt.ecn = seg.ecn;
    pkt.dontFragment = true;

    Mac dstMac;
    if(arp.Lookup(nextHop, dstMac))
    {
        egress->Send(std::make_shared<const EthernetFrame>(
            dstMac, egress->mac, EthernetFrame::kIPv4, pkt.ToBytes()));
        return;
    }

    bool alreadyPending =
        pendingArpCounts.find(nextHop.value) != pendingArpCounts.end();
    if(pendingPings.size() < kMaxPending)
    {
        pendingPings.push_back(PendingPing{ egress, nextHop, pkt, 0 });
        NotePendingArp(nextHop);
    }
    else
        ++droppedPending;

    if(!alreadyPending)
        arp.SendArpRequest(nextHop, egress);
}

bool EndDevice::HandleTcpStack(Port *port, const IpPacket &pkt, const Mac &srcMac)
{
    if(!port) return false;

    TcpSegment raw;
    if(!TcpSegment::TryFromBytes(pkt.payload, raw))
        return false;

    TcpConnection *conn = FindTcpConn(raw.dstPort, pkt.srcIp, raw.srcPort);
    bool tcpEchoListen = tcpListenEnabled && raw.dstPort == tcpListenPort;
    bool dnsListen = dnsServerEnabled && raw.dstPort == 53;
    bool synOnly = (raw.flags & TcpSegment::kSyn) && !(raw.flags & TcpSegment::kAck);
    bool listening = !conn && (tcpEchoListen || dnsListen) && synOnly;

    bool cookieAck = !conn && tcpEchoListen &&
                     (raw.flags & TcpSegment::kAck) && !(raw.flags & TcpSegment::kSyn);
    if(cookieAck)
    {
        CleanupTcpConns();
        if(AcceptTcpCookie(port, pkt, raw, srcMac))
            return true;
    }

    if(!conn && (tcpEchoListen || dnsListen) && synOnly)
    {
        CleanupTcpConns();
        if(tcpConns.size() >= kMaxTcpConns)
        {
            ++tcpDropped;
            SendTcpReset(port, pkt, raw, srcMac);
            return true;
        }

        std::size_t halfOpen = 0;
        for(const TcpConnection &c : tcpConns)
            if(c.state == TcpConnection::SynRcvd)
                ++halfOpen;

        if(halfOpen >= tcpBacklog)
        {
            if(dnsListen)
                SendTcpReset(port, pkt, raw, srcMac);
            else
                SendTcpCookieSynAck(port, pkt, raw, srcMac, raw.seq);
            return true;
        }
    }

    if(!conn && !listening)
    {
        if(tcpEchoEnabled && raw.dstPort == tcpEchoPort)
            return false;
        if(tcpClient.active && raw.dstPort == tcpClient.sport)
            return false;
        SendTcpReset(port, pkt, raw, srcMac);
        return true;
    }
    TcpSegment seg;
    if(!TcpSegment::TryFromBytes(pkt.payload, seg, pkt.srcIp, pkt.dstIp))
        return true;

    if(conn)
    {
        conn->OnSegment(seg, pkt.srcIp, pkt.ecn);
        return true;
    }

    if(tcpConns.size() >= kMaxTcpConns)
    {
        ++tcpDropped;
        SendTcpReset(port, pkt, raw, srcMac);
        return true;
    }

    TcpConnection &c = NewTcpConnection();
    TcpConnection *cp = &c;
    c.mssLimit = TcpMssLimit(port);
    c.mss = c.mssLimit;
    if(dnsListen)
    {
        c.onData = [this, cp](const std::vector<uint8_t> &data) {
            OnDnsTcpData(*cp, data);
        };
    }
    else
    {
        c.onData = [cp](const std::vector<uint8_t> &data) { cp->SendData(data); };
    }
    c.Listen(port->ip, dnsListen ? 53 : tcpListenPort);
    c.OnSegment(seg, pkt.srcIp, pkt.ecn);
    IndexTcpConn(c);
    ++tcpAccepted;
    return true;
}

void EndDevice::TcpConnect(Ipv4 targetIp, uint16_t dstPort, const std::string &text)
{
    Port *egress = nullptr;
    Ipv4 nextHop;
    if(!ResolveNextHop(targetIp, egress, nextHop))
    {
        std::cout << "tcp: no route to " << targetIp.ToString() << "\n";
        return;
    }

    CleanupTcpConns();
    if(tcpConns.size() >= kMaxTcpConns)
    {
        ++tcpDropped;
        std::cout << "tcp: connection limit\n";
        return;
    }

    uint16_t localPort = AllocateTcpLocalPort();
    if(localPort == 0)
    {
        ++tcpDropped;
        std::cout << "tcp: no local port\n";
        return;
    }

    TcpConnection &c = NewTcpConnection();
    TcpConnection *cp = &c;
    c.mssLimit = TcpMssLimit(egress);
    c.mss = c.mssLimit;
    c.onReset = []() { std::cout << "tcp: connection reset\n"; };
    c.onData = [targetIp, dstPort](const std::vector<uint8_t> &data) {
        std::string txt(data.begin(), data.end());
        std::cout << "tcp reply from " << targetIp.ToString() << ":" << dstPort
                  << " \"" << txt << "\"\n";
    };
    c.onConnected = [cp, text]() {
        std::vector<uint8_t> d(text.begin(), text.end());
        cp->SendData(d);
    };

    c.OpenActive(egress->ip, localPort, targetIp, dstPort, 0);
    IndexTcpConn(c);
    ++tcpAccepted;
    std::cout << "tcp: connecting to " << targetIp.ToString()
              << ":" << dstPort << "\n";
}

void EndDevice::TcpSend(const std::string &text)
{
    for(TcpConnection &c : tcpConns)
    {
        if(c.state == TcpConnection::Established)
        {
            c.SendData(std::vector<uint8_t>(text.begin(), text.end()));
            std::cout << "tcp: sent " << text.size() << " bytes\n";
            return;
        }
    }
    std::cout << "tcp: no established connection\n";
}

void EndDevice::SetDhcpServer(bool on, const Ipv4 &start, const Ipv4 &end,
                              uint8_t prefix, const Ipv4 &gw, const Ipv4 &dns)
{
    dhcpServerEnabled = on;
    if(!on)
        return;

    dhcpPoolStart = start;
    dhcpPoolEnd = end;
    dhcpPrefix = prefix;
    dhcpSubnetMask = Ipv4Subnet(start, prefix).Mask();
    dhcpRouter = gw;
    dhcpDns = dns;
    dhcpLeases.clear();
}

void EndDevice::PurgeDhcpLeases(uint64_t now)
{
    for(auto it = dhcpLeases.begin(); it != dhcpLeases.end();)
    {
        if(it->second.expires <= now)
            it = dhcpLeases.erase(it);
        else
            ++it;
    }
}

void EndDevice::SendDhcpPacket(Port *egress, const DhcpMessage &msg)
{
    if(!egress)
        return;

    UdpDatagram d;
    if(msg.op == DhcpMessage::BootRequest)
    {
        d.srcPort = 68;
        d.dstPort = 67;
    }
    else
    {
        d.srcPort = 67;
        d.dstPort = 68;
    }
    d.payload = msg.ToBytes();

    if(msg.op == DhcpMessage::BootReply && !(msg.giaddr == Ipv4::Any()))
    {
        std::string payload(d.payload.begin(), d.payload.end());
        SendUdp(msg.giaddr, 67, payload, 67);
        return;
    }

    if(msg.op == DhcpMessage::BootReply && !(msg.ciaddr == Ipv4::Any()))
    {
        std::string payload(d.payload.begin(), d.payload.end());
        SendUdp(msg.ciaddr, 68, payload, 67);
        return;
    }

    Ipv4 src = Ipv4::Any();
    if(msg.op == DhcpMessage::BootReply)
        src = egress->ip;
    else if(!(msg.ciaddr == Ipv4::Any()))
        src = msg.ciaddr;

    IpPacket pkt(src, Ipv4::Broadcast(), IpPacket::kUdp, d.ToBytes());
    egress->Send(std::make_shared<const EthernetFrame>(
        Mac::Broadcast(), egress->mac, EthernetFrame::kIPv4, pkt.ToBytes()));
}

void EndDevice::StartDhcpClient(Port *p)
{
    if(!p)
        return;

    ++dhcpTimerGen;
    dhcpClientActive = true;
    dhcpState = 1;
    dhcpClientPort = p;
    dhcpXid = nextDhcpXid++;
    dhcpLeaseSec = 0;
    dhcpLeaseEnd = 0;
    dhcpRenewAt = 0;
    dhcpRebindAt = 0;
    dhcpServerAddr = Ipv4::Any();

    DhcpMessage m;
    m.op = DhcpMessage::BootRequest;
    m.xid = dhcpXid;
    m.flags = 0x8000;
    m.chaddr = p->mac;
    m.type = DhcpMessage::Discover;
    SendDhcpPacket(p, m);
}

void EndDevice::ScheduleDhcpTimer(uint64_t at)
{
    if(!scheduler)
        return;
    uint64_t now = clock ? clock->Now() : 0;
    if(at <= now)
        at = now + 1;
    uint64_t gen = ++dhcpTimerGen;
    scheduler->ScheduleAfter(at - now,
        std::make_unique<DhcpTimerEvent>(this, gen));
}

void EndDevice::OnDhcpTimer(uint64_t gen)
{
    if(gen != dhcpTimerGen || !dhcpClientActive)
        return;

    uint64_t now = clock ? clock->Now() : 0;
    if(dhcpLeaseEnd != 0 && now >= dhcpLeaseEnd)
    {
        if(dhcpClientPort)
            dhcpClientPort->hasIp = false;
        dhcpClientActive = false;
        dhcpState = 0;
        std::cout << "dhcp: lease expired\n";
        return;
    }

    if(dhcpState == 3 && now >= dhcpRenewAt)
    {
        dhcpState = 4;
        SendDhcpRenew(false);
        ScheduleDhcpTimer(dhcpRebindAt);
        return;
    }

    if(dhcpState == 4 && now >= dhcpRebindAt)
    {
        dhcpState = 5;
        SendDhcpRenew(true);
        ScheduleDhcpTimer(dhcpLeaseEnd);
        return;
    }

    ScheduleDhcpTimer(dhcpRenewAt);
}

void EndDevice::SendDhcpRenew(bool rebind)
{
    if(!dhcpClientPort || !dhcpClientActive ||
       dhcpServerAddr == Ipv4::Any())
        return;

    dhcpXid = nextDhcpXid++;
    DhcpMessage m;
    m.op = DhcpMessage::BootRequest;
    m.xid = dhcpXid;
    m.flags = rebind ? 0x8000 : 0;
    m.chaddr = dhcpClientPort->mac;
    m.ciaddr = dhcpClientPort->ip;
    m.type = DhcpMessage::Request;
    m.hasServerId = true;
    m.serverId = dhcpServerAddr;

    if(rebind)
    {
        SendDhcpPacket(dhcpClientPort, m);
    }
    else
    {
        UdpDatagram d;
        d.srcPort = 68;
        d.dstPort = 67;
        d.payload = m.ToBytes();
        SendUdp(dhcpServerAddr, 67,
                std::string(d.payload.begin(), d.payload.end()), 68);
    }
}

void EndDevice::SendDhcpRelease()
{
    if(!dhcpClientActive || !dhcpClientPort || !dhcpClientPort->hasIp)
    {
        std::cout << "dhcp: no active lease\n";
        return;
    }

    Ipv4 server = dhcpServerAddr;
    if(server == Ipv4::Any())
        server = dhcpServerId;
    if(!(server == Ipv4::Any()))
    {
        DhcpMessage m;
        m.op = DhcpMessage::BootRequest;
        m.xid = nextDhcpXid++;
        m.chaddr = dhcpClientPort->mac;
        m.ciaddr = dhcpClientPort->ip;
        m.type = DhcpMessage::Release;
        m.hasServerId = true;
        m.serverId = server;
        SendDhcpPacket(dhcpClientPort, m);
    }

    Ipv4 released = dhcpClientPort->ip;
    ++dhcpTimerGen;
    dhcpClientPort->hasIp = false;
    dhcpState = 0;
    dhcpClientActive = false;
    dhcpLeaseEnd = 0;
    std::cout << "dhcp: released " << released.ToString() << "\n";
}

void EndDevice::HandleDhcp(Port *port, const IpPacket &, const UdpDatagram &dgram)
{
    DhcpMessage m;
    if(!DhcpMessage::TryFromBytes(dgram.payload, m))
        return;

    if(dgram.dstPort == 67 && dhcpServerEnabled && m.op == DhcpMessage::BootRequest)
    {
        if(!port || !port->hasIp)
            return;

        Mac client = m.chaddr;
        uint64_t now = clock ? clock->Now() : 0;
        PurgeDhcpLeases(now);
        if(m.type == DhcpMessage::Discover)
        {
            Ipv4 ip;
            auto it = dhcpLeases.find(client);
            if(it != dhcpLeases.end())
            {
                ip = it->second.ip;
                it->second.expires = std::max(it->second.expires, now + Seconds(60));
            }
            else
            {
                bool found = false;
                uint64_t first = dhcpPoolStart.value;
                uint64_t last = dhcpPoolEnd.value;
                for(uint64_t v = first; v <= last; ++v)
                {
                    Ipv4 cand{ uint32_t(v) };
                    bool used = false;
                    for(const auto &kv : dhcpLeases)
                        if(kv.second.ip == cand) { used = true; break; }
                    if(!used)
                        for(Port *p : portList)
                            if(p->hasIp && p->ip == cand) { used = true; break; }
                    if(used)
                        continue;
                    dhcpLeases[client] = DhcpLease{ cand, now + Seconds(60) };
                    ip = cand;
                    found = true;
                    break;
                }
                if(!found)
                    return;
            }

            DhcpMessage r;
            r.op = DhcpMessage::BootReply;
            r.xid = m.xid;
            r.flags = m.flags;
            r.chaddr = client;
            r.giaddr = m.giaddr;
            r.hops = m.hops;
            r.ciaddr = m.ciaddr;
            r.yiaddr = ip;
            r.siaddr = port->ip;
            r.type = DhcpMessage::Offer;
            r.hasServerId = true;
            r.serverId = port->ip;
            r.hasSubnetMask = true;
            r.subnetMask = dhcpSubnetMask;
            r.hasRouter = true;
            r.router = dhcpRouter;
            if(!(dhcpDns == Ipv4::Any()))
            {
                r.hasDns = true;
                r.dns = dhcpDns;
            }
            r.hasLease = true;
            r.leaseTime = dhcpLeaseTime;
            SendDhcpPacket(port, r);
        }
        else if(m.type == DhcpMessage::Release)
        {
            dhcpLeases.erase(client);
        }
        else if(m.type == DhcpMessage::Request)
        {
            auto it = dhcpLeases.find(client);
            bool ok = it != dhcpLeases.end() &&
                      (!m.hasRequested || m.requestedIp == it->second.ip);

            DhcpMessage r;
            r.op = DhcpMessage::BootReply;
            r.xid = m.xid;
            r.flags = m.flags;
            r.chaddr = client;
            r.giaddr = m.giaddr;
            r.hops = m.hops;
            r.ciaddr = m.ciaddr;
            r.type = ok ? DhcpMessage::Ack : DhcpMessage::Nak;
            r.hasServerId = true;
            r.serverId = port->ip;
            if(ok)
            {
                it->second.expires = now + Seconds(dhcpLeaseTime);
                r.yiaddr = it->second.ip;
                r.hasSubnetMask = true;
                r.subnetMask = dhcpSubnetMask;
                r.hasRouter = true;
                r.router = dhcpRouter;
                if(!(dhcpDns == Ipv4::Any()))
                {
                    r.hasDns = true;
                    r.dns = dhcpDns;
                }
                r.hasLease = true;
                r.leaseTime = dhcpLeaseTime;
            }
            SendDhcpPacket(port, r);
        }
        return;
    }

    if(dgram.dstPort == 68 && dhcpClientActive && m.op == DhcpMessage::BootReply)
    {
        if(m.xid != dhcpXid)
            return;

        if(m.type == DhcpMessage::Offer && dhcpState == 1)
        {
            dhcpOfferedIp = m.yiaddr;
            dhcpServerId = m.hasServerId ? m.serverId : Ipv4::Any();
            dhcpState = 2;

            DhcpMessage r;
            r.op = DhcpMessage::BootRequest;
            r.xid = dhcpXid;
            r.flags = 0x8000;
            r.chaddr = dhcpClientPort ? dhcpClientPort->mac : m.chaddr;
            r.type = DhcpMessage::Request;
            r.hasRequested = true;
            r.requestedIp = dhcpOfferedIp;
            if(m.hasServerId)
            {
                r.hasServerId = true;
                r.serverId = dhcpServerId;
            }
            SendDhcpPacket(dhcpClientPort, r);
            return;
        }

        if(m.type == DhcpMessage::Ack &&
           (dhcpState == 2 || dhcpState == 4 || dhcpState == 5))
        {
            bool renewal = (dhcpState == 4 || dhcpState == 5);
            uint8_t prefix = dhcpPrefix;
            if(m.hasSubnetMask)
            {
                uint32_t v = m.subnetMask.value;
                uint8_t n = 0;
                while(n < 32 && (v & 0x80000000u))
                {
                    ++n;
                    v <<= 1;
                }
                prefix = n;
            }

            if(dhcpClientPort)
                dhcpClientPort->SetIp(m.yiaddr, prefix);
            if(m.hasRouter)
                SetGateway(m.router);
            if(m.hasDns)
                dnsServers.assign(1, m.dns);
            if(m.hasServerId)
                dhcpServerAddr = m.serverId;
            else if(!(dhcpServerId == Ipv4::Any()))
                dhcpServerAddr = dhcpServerId;

            dhcpLeaseSec = (m.hasLease && m.leaseTime > 0)
                               ? m.leaseTime : 3600;
            uint64_t now = clock ? clock->Now() : 0;
            dhcpLeaseEnd = now + Seconds(dhcpLeaseSec);
            dhcpRenewAt = now + Seconds(dhcpLeaseSec / 2);
            dhcpRebindAt = now + Seconds(dhcpLeaseSec * 7 / 8);

            dhcpState = 3;
            ScheduleDhcpTimer(dhcpRenewAt);

            std::cout << (renewal ? "dhcp: renewed " : "dhcp: leased ")
                      << m.yiaddr.ToString() << "/" << int(prefix);
            if(m.hasRouter)
                std::cout << " gw " << m.router.ToString();
            if(m.hasDns)
                std::cout << " dns " << m.dns.ToString();
            std::cout << "\n";
            return;
        }

        if(m.type == DhcpMessage::Nak)
        {
            ++dhcpTimerGen;
            if(dhcpClientPort)
                dhcpClientPort->hasIp = false;
            dhcpState = 0;
            dhcpClientActive = false;
            dhcpLeaseEnd = 0;
            std::cout << "dhcp: request denied\n";
        }
    }
}


bool EndDevice::ResolveNextHop(Ipv4 target, Port *&egress, Ipv4 &nextHop)
{
    egress = nullptr;

    for (Port *p : portList)
    {
        if (p->hasIp && p->subnet.Contains(target))
        {
            egress = p;
            nextHop = target;
            return true;
        }
    }

    if (!hasGateway)
        return false;

    nextHop = gateway;
    for (Port *p : portList)
    {
        if (p->hasIp && p->subnet.Contains(gateway))
        {
            egress = p;
            return true;
        }
    }
    return false;
}

void EndDevice::SendTcpTo(Ipv4 peer, uint16_t sport, uint16_t dport,
                          uint32_t seq, uint32_t ack, uint8_t flags,
                          const std::vector<uint8_t> &payload)
{
    Port *egress = nullptr;
    Ipv4 nextHop;
    if (!ResolveNextHop(peer, egress, nextHop))
        return;

    TcpSegment seg;
    seg.srcPort = sport;
    seg.dstPort = dport;
    seg.seq = seq;
    seg.ack = ack;
    seg.flags = flags;
    seg.payload = payload;

    IpPacket pkt(egress->ip, peer, IpPacket::kTcp, seg.ToBytes());

    Mac dstMac;
    if (arp.Lookup(nextHop, dstMac))
    {
        egress->Send(std::make_shared<const EthernetFrame>(
            dstMac, egress->mac, EthernetFrame::kIPv4, pkt.ToBytes()));
        return;
    }

    bool alreadyPending =
        pendingArpCounts.find(nextHop.value) != pendingArpCounts.end();
    if (pendingPings.size() < kMaxPending)
    {
        pendingPings.push_back(PendingPing{ egress, nextHop, pkt, 0 });
        NotePendingArp(nextHop);
    }
    else
        ++droppedPending;

    if (!alreadyPending)
        arp.SendArpRequest(nextHop, egress);
}

void EndDevice::TcpEchoClient(Ipv4 targetIp, uint16_t dstPort, const std::string &text)
{
    Port *egress = nullptr;
    Ipv4 nextHop;
    if (!ResolveNextHop(targetIp, egress, nextHop))
    {
        std::cout << "tcp-lite: no route to " << targetIp.ToString() << "\n";
        return;
    }

    tcpClient.active = true;
    tcpClient.peer = targetIp;
    tcpClient.dport = dstPort;
    tcpClient.sport = 40001;
    tcpClient.seq = 1000;
    tcpClient.ack = 0;
    tcpClient.state = 1;
    tcpClient.text = text;

    SendTcpTo(targetIp, tcpClient.sport, dstPort, tcpClient.seq, 0,
              TcpSegment::kSyn, std::vector<uint8_t>());
    std::cout << "tcp-lite: connecting to " << targetIp.ToString()
              << ":" << dstPort << "\n";
}

void EndDevice::HandleTcp(Port *, const IpPacket &pkt, uint64_t)
{
    TcpSegment seg;
    if (!TcpSegment::TryFromBytes(pkt.payload, seg))
        return;

    uint8_t flags = seg.flags;
    bool syn = (flags & TcpSegment::kSyn) != 0;
    bool ack = (flags & TcpSegment::kAck) != 0;
    bool fin = (flags & TcpSegment::kFin) != 0;
    bool psh = (flags & TcpSegment::kPsh) != 0;

    if (tcpEchoEnabled && seg.dstPort == tcpEchoPort)
    {
        if (syn && !ack)
        {
            tcpSrvActive = true;
            tcpSrvPeer = pkt.srcIp;
            tcpSrvPeerPort = seg.srcPort;
            tcpSrvAck = seg.seq + 1;
            tcpSrvSeq = 2000;
            SendTcpTo(tcpSrvPeer, tcpEchoPort, tcpSrvPeerPort, tcpSrvSeq,
                      tcpSrvAck, TcpSegment::kSyn | TcpSegment::kAck,
                      std::vector<uint8_t>());
            tcpSrvSeq += 1;
            return;
        }

        if (psh && !seg.payload.empty())
        {
            tcpSrvAck = seg.seq + uint32_t(seg.payload.size());
            SendTcpTo(pkt.srcIp, tcpEchoPort, seg.srcPort, tcpSrvSeq,
                      tcpSrvAck, TcpSegment::kAck | TcpSegment::kPsh,
                      seg.payload);
            tcpSrvSeq += uint32_t(seg.payload.size());
            return;
        }

        if (fin)
        {
            tcpSrvAck = seg.seq + 1;
            SendTcpTo(pkt.srcIp, tcpEchoPort, seg.srcPort, tcpSrvSeq,
                      tcpSrvAck, TcpSegment::kAck, std::vector<uint8_t>());
            SendTcpTo(pkt.srcIp, tcpEchoPort, seg.srcPort, tcpSrvSeq,
                      tcpSrvAck, TcpSegment::kFin | TcpSegment::kAck,
                      std::vector<uint8_t>());
            tcpSrvSeq += 1;
            tcpSrvActive = false;
            return;
        }
        return;
    }

    if (tcpClient.active && seg.dstPort == tcpClient.sport)
    {
        if (syn && ack)
        {
            tcpClient.ack = seg.seq + 1;
            tcpClient.seq += 1;
            SendTcpTo(tcpClient.peer, tcpClient.sport, tcpClient.dport,
                      tcpClient.seq, tcpClient.ack, TcpSegment::kAck,
                      std::vector<uint8_t>());
            std::vector<uint8_t> data(tcpClient.text.begin(), tcpClient.text.end());
            SendTcpTo(tcpClient.peer, tcpClient.sport, tcpClient.dport,
                      tcpClient.seq, tcpClient.ack,
                      TcpSegment::kAck | TcpSegment::kPsh, data);
            tcpClient.seq += uint32_t(data.size());
            tcpClient.state = 2;
            return;
        }

        if (psh && !seg.payload.empty())
        {
            std::string text(seg.payload.begin(), seg.payload.end());
            std::cout << "tcp-lite echo from " << pkt.srcIp.ToString() << ":"
                      << seg.srcPort << " \"" << text << "\"\n";
            tcpClient.ack = seg.seq + uint32_t(seg.payload.size());
            SendTcpTo(tcpClient.peer, tcpClient.sport, tcpClient.dport,
                      tcpClient.seq, tcpClient.ack, TcpSegment::kAck,
                      std::vector<uint8_t>());
            SendTcpTo(tcpClient.peer, tcpClient.sport, tcpClient.dport,
                      tcpClient.seq, tcpClient.ack,
                      TcpSegment::kFin | TcpSegment::kAck,
                      std::vector<uint8_t>());
            tcpClient.seq += 1;
            tcpClient.state = 3;
            return;
        }

        if (fin)
        {
            tcpClient.ack = seg.seq + 1;
            SendTcpTo(tcpClient.peer, tcpClient.sport, tcpClient.dport,
                      tcpClient.seq, tcpClient.ack, TcpSegment::kAck,
                      std::vector<uint8_t>());
            tcpClient.active = false;
            tcpClient.state = 0;
            std::cout << "tcp-lite: connection closed\n";
            return;
        }
    }
}

void EndDevice::SetNicRate(uint64_t bps)
{
    nicRateBps = bps;
    for(Port *p : portList)
        p->nicRateBps = bps;
}

void EndDevice::SendUdp(Ipv4 targetIp, uint16_t dstPort, const std::string &payload,
                        uint16_t srcPort, bool dontFragment, uint8_t dscp,
                        uint8_t ecn)
{
    Port *egress = nullptr;
    Ipv4 nextHop;

    for (Port *p : portList)
    {
        if (p->hasIp && p->subnet.Contains(targetIp))
        {
            egress = p;
            nextHop = targetIp;
            break;
        }
    }

    if (!egress)
    {
        if (!hasGateway)
            return;
        nextHop = gateway;
        for (Port *p : portList)
        {
            if (p->hasIp && p->subnet.Contains(gateway))
            {
                egress = p;
                break;
            }
        }
    }

    if (!egress)
        return;

    UdpDatagram d;
    d.srcPort = srcPort ? srcPort : uint16_t(40000);
    d.dstPort = dstPort;
    d.payload.assign(payload.begin(), payload.end());

    IpPacket pkt(egress->ip, targetIp, IpPacket::kUdp, d.ToBytes());
    pkt.dontFragment = dontFragment;
    pkt.dscp = dscp;
    pkt.ecn = ecn;

    Mac dstMac;
    if (arp.Lookup(nextHop, dstMac))
    {
        egress->Send(std::make_shared<const EthernetFrame>(
            dstMac, egress->mac, EthernetFrame::kIPv4, pkt.ToBytes()));
    }
    else
    {
        bool alreadyPending =
            pendingArpCounts.find(nextHop.value) != pendingArpCounts.end();
        if (pendingPings.size() < kMaxPending)
        {
            pendingPings.push_back(PendingPing{ egress, nextHop, pkt, 0 });
            NotePendingArp(nextHop);
        }
        else
            ++droppedPending;

        if (!alreadyPending)
            arp.SendArpRequest(nextHop, egress);
    }
}

void EndDevice::IgmpJoin(Ipv4 group)
{
    multicastGroups.insert(group);
    SendIgmp(IgmpMessage::kReport, group);
}

void EndDevice::IgmpLeave(Ipv4 group)
{
    if(multicastGroups.erase(group) == 0)
        return;
    SendIgmp(IgmpMessage::kLeave, group);
}

void EndDevice::SendIgmp(uint8_t type, Ipv4 group)
{
    Port *egress = nullptr;
    for(Port *p : portList)
        if(p->hasIp)
        {
            egress = p;
            break;
        }
    if(!egress)
        return;

    IgmpMessage msg;
    msg.type = type;
    msg.group = group;
    IpPacket pkt(egress->ip, group, IpPacket::kIgmp, msg.ToBytes());
    pkt.ttl = 1;
    egress->Send(std::make_shared<const EthernetFrame>(
        MulticastMac(group), egress->mac, EthernetFrame::kIPv4, pkt.ToBytes()));
}

void EndDevice::MldJoin(const Ipv6 &group, Port *port)
{
    mld6Groups.insert(group);
    Port *egress = port;
    if(!egress || !egress->hasIp6)
    {
        egress = nullptr;
        for(Port *p : portList)
            if(p->hasIp6)
            {
                egress = p;
                break;
            }
    }
    SendMld(131, group, egress);
}

void EndDevice::MldLeave(const Ipv6 &group)
{
    if(mld6Groups.erase(group) == 0)
        return;
    Port *egress = nullptr;
    for(Port *p : portList)
        if(p->hasIp6)
        {
            egress = p;
            break;
        }
    SendMld(132, group, egress);
}

void EndDevice::SendMld(uint8_t type, const Ipv6 &group, Port *egress)
{
    if(!egress || !egress->hasIp6)
        return;

    Icmpv6Message msg;
    msg.type = type;
    msg.code = 0;
    msg.id = 0;
    msg.seq = 0;
    msg.payload.assign(group.bytes.begin(), group.bytes.end());
    Ipv6Packet pkt(egress->ip6, group, Icmpv6Message::kNextHeader,
                   msg.ToBytes(egress->ip6, group));
    pkt.hopLimit = 1;
    egress->Send(std::make_shared<const EthernetFrame>(
        Ipv6MulticastMac(group), egress->mac, EthernetFrame::kIPv6,
        pkt.ToBytes()));
}

void EndDevice::SendMulticast6(const Ipv6 &group, uint16_t dstPort,
                               const std::string &payload, Port *egress)
{
    if(!egress || !egress->hasIp6)
    {
        egress = nullptr;
        for(Port *p : portList)
            if(p->hasIp6)
            {
                egress = p;
                break;
            }
    }
    if(!egress)
        return;

    UdpDatagram d;
    d.srcPort = 40000;
    d.dstPort = dstPort;
    d.payload.assign(payload.begin(), payload.end());
    Ipv6Packet pkt(egress->ip6, group, IpPacket::kUdp, d.ToBytes());
    pkt.hopLimit = 64;
    egress->Send(std::make_shared<const EthernetFrame>(
        Ipv6MulticastMac(group), egress->mac, EthernetFrame::kIPv6,
        pkt.ToBytes()));
}

void EndDevice::SendMulticast(Ipv4 group, uint16_t dstPort,
                              const std::string &payload)
{
    Port *egress = nullptr;
    for(Port *p : portList)
        if(p->hasIp)
        {
            egress = p;
            break;
        }
    if(!egress)
        return;

    UdpDatagram d;
    d.srcPort = 40000;
    d.dstPort = dstPort;
    d.payload.assign(payload.begin(), payload.end());
    IpPacket pkt(egress->ip, group, IpPacket::kUdp, d.ToBytes());
    pkt.ttl = 64;
    egress->Send(std::make_shared<const EthernetFrame>(
        MulticastMac(group), egress->mac, EthernetFrame::kIPv4, pkt.ToBytes()));
}

void EndDevice::SnmpGet(Ipv4 targetIp, const std::string &community,
                        const std::string &oid)
{
    SnmpMessage req;
    req.pduType = SnmpMessage::kGetRequest;
    req.community = community;
    req.requestId = int32_t(snmpRequestId++);
    if(!SnmpMessage::ParseOid(oid, req.oid))
        return;
    snmpPending = true;
    snmpPendingOid = oid;
    std::vector<uint8_t> bytes = req.ToBytes();
    SendUdp(targetIp, 161, std::string(bytes.begin(), bytes.end()), 40001);
}

void EndDevice::SnmpSet(Ipv4 targetIp, const std::string &community,
                        const std::string &oid, const std::string &value)
{
    SnmpMessage req;
    req.pduType = SnmpMessage::kSetRequest;
    req.community = community;
    req.requestId = int32_t(snmpRequestId++);
    req.valueType = SnmpMessage::kOctetString;
    req.stringValue = value;
    if(!SnmpMessage::ParseOid(oid, req.oid))
        return;
    snmpPending = true;
    snmpPendingOid = oid;
    std::vector<uint8_t> bytes = req.ToBytes();
    SendUdp(targetIp, 161, std::string(bytes.begin(), bytes.end()), 40001);
}

void EndDevice::SnmpTrap(Ipv4 managerIp, const std::string &community,
                         const std::string &trapOid)
{
    std::vector<uint32_t> oid;
    if(!SnmpMessage::ParseOid(trapOid, oid))
        return;

    SnmpMessage trap;
    trap.version = 1;
    trap.community = community;
    trap.pduType = SnmpMessage::kTrapV2;
    trap.requestId = int32_t(snmpRequestId++);

    SnmpVarbind uptime;
    uptime.oid = { 1, 3, 6, 1, 2, 1, 1, 3, 0 };
    uptime.valueType = SnmpMessage::kTimeTicks;
    uint64_t ticks = clock ? clock->Now() * 100 : 0;
    uptime.intValue = int32_t(ticks > 0x7FFFFFFFull ? 0x7FFFFFFF : ticks);

    SnmpVarbind trapId;
    trapId.oid = { 1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0 };
    trapId.valueType = SnmpMessage::kOid;
    trapId.oidValue = oid;

    trap.varbinds = { uptime, trapId };
    std::vector<uint8_t> bytes = trap.ToBytes();
    SendUdp(managerIp, 162, std::string(bytes.begin(), bytes.end()), 40002);
}

void EndDevice::SnmpGet3(Ipv4 targetIp, const std::string &user,
                         const std::string &auth, const std::string &pass,
                         const std::string &oid, bool priv)
{
    snmpV3Agent = targetIp;
    snmpV3User = user;
    snmpV3Auth = auth;
    snmpV3Pass = pass;
    snmpV3Oid = oid;
    snmpV3Value.clear();
    snmpV3IsSet = false;
    snmpV3Priv = priv;
    snmpV3EngineId.clear();
    snmpV3State = 1;
    snmpV3Pending = true;
    if(++snmpV3Xid == 0)
        snmpV3Xid = 1;
    SnmpV3Send(true);
}

void EndDevice::SnmpSet3(Ipv4 targetIp, const std::string &user,
                         const std::string &auth, const std::string &pass,
                         const std::string &oid, const std::string &value,
                         bool priv)
{
    snmpV3Agent = targetIp;
    snmpV3User = user;
    snmpV3Auth = auth;
    snmpV3Pass = pass;
    snmpV3Oid = oid;
    snmpV3Value = value;
    snmpV3IsSet = true;
    snmpV3Priv = priv;
    snmpV3EngineId.clear();
    snmpV3State = 1;
    snmpV3Pending = true;
    if(++snmpV3Xid == 0)
        snmpV3Xid = 1;
    SnmpV3Send(true);
}

void EndDevice::SnmpV3Send(bool discovery)
{
    std::vector<uint32_t> oid;
    if(!SnmpMessage::ParseOid(snmpV3Oid, oid))
        return;

    SnmpV3Message msg;
    msg.msgId = int32_t(snmpV3Xid & 0x7FFFFFFFu);
    msg.flags = 0;
    msg.security.user = discovery ? std::string() : snmpV3User;
    msg.security.engineId = discovery ? std::vector<uint8_t>()
                                      : snmpV3EngineId;
    msg.security.boots = 1;
    msg.security.time = 0;
    msg.contextEngineId = discovery ? std::vector<uint8_t>()
                                    : snmpV3EngineId;
    msg.pdu.version = 3;
    msg.pdu.community.clear();
    msg.pdu.pduType = (!discovery && snmpV3IsSet)
        ? SnmpMessage::kSetRequest : SnmpMessage::kGetRequest;
    msg.pdu.requestId = int32_t(snmpV3Xid & 0x7FFFFFFFu);
    if(discovery || !snmpV3IsSet)
    {
        msg.pdu.oid = oid;
        msg.pdu.valueType = SnmpMessage::kNull;
    }
    else
    {
        msg.pdu.oid = oid;
        msg.pdu.valueType = SnmpMessage::kOctetString;
        msg.pdu.stringValue = snmpV3Value;
    }

    bool md5 = snmpV3Auth == "md5";
    std::vector<uint8_t> key;
    if(!discovery && snmpV3Auth != "none" && !snmpV3Auth.empty())
    {
        msg.flags |= SnmpV3Message::kAuthFlag;
        msg.security.authParams.assign(12, 0);
        key = SnmpV3Message::LocalizeKey(snmpV3Pass, snmpV3EngineId, md5);
    }
    std::vector<uint8_t> privKey;
    if(!discovery && snmpV3Priv && !key.empty())
    {
        msg.flags |= SnmpV3Message::kPrivFlag;
        msg.security.privParams = SaltBytes(snmpV3Salt++);
        privKey = SnmpV3Message::LocalizePrivacyKey(
            snmpV3Pass, snmpV3EngineId, md5);
    }

    std::vector<uint8_t> bytes = msg.ToBytes(key, md5, privKey);
    SendUdp(snmpV3Agent, 161, std::string(bytes.begin(), bytes.end()),
            40003);
}

void EndDevice::HandleSnmpV3Reply(const std::vector<uint8_t> &payload)
{
    bool md5 = snmpV3Auth == "md5";
    std::vector<uint8_t> key;
    if(snmpV3Auth != "none" && !snmpV3Auth.empty() && !snmpV3EngineId.empty())
        key = SnmpV3Message::LocalizeKey(snmpV3Pass, snmpV3EngineId, md5);

    std::vector<uint8_t> privKey;
    if(snmpV3Priv && !key.empty())
        privKey = SnmpV3Message::LocalizePrivacyKey(
            snmpV3Pass, snmpV3EngineId, md5);

    SnmpV3Message msg;
    if(!SnmpV3Message::TryFromBytes(payload, msg, key, md5, privKey))
        return;

    if(snmpV3State == 1)
    {
        if(msg.pdu.pduType != SnmpV3Message::kReport ||
           msg.security.engineId.empty())
            return;
        snmpV3EngineId = msg.security.engineId;
        snmpV3State = 2;
        SnmpV3Send(false);
        return;
    }

    if(msg.pdu.pduType != SnmpMessage::kGetResponse)
        return;
    std::string value = "null";
    if(!msg.pdu.varbinds.empty())
    {
        const SnmpVarbind &vb = msg.pdu.varbinds[0];
        if(vb.valueType == SnmpMessage::kInteger ||
           vb.valueType == SnmpMessage::kTimeTicks ||
           vb.valueType == SnmpMessage::kCounter32 ||
           vb.valueType == SnmpMessage::kGauge32)
            value = std::to_string(vb.intValue);
        else if(vb.valueType == SnmpMessage::kOctetString)
            value = vb.stringValue;
        else if(vb.valueType == SnmpMessage::kOid)
            value = SnmpMessage::OidString(vb.oidValue);
    }
    else if(msg.pdu.valueType == SnmpMessage::kInteger)
        value = std::to_string(msg.pdu.intValue);
    else if(msg.pdu.valueType == SnmpMessage::kOctetString)
        value = msg.pdu.stringValue;
    std::cout << "snmp3 " << SnmpMessage::OidString(msg.pdu.oid)
              << " = " << value << "\n";
    snmpV3Pending = false;
    snmpV3State = 0;
}

void EndDevice::Dhcp6Client(Port *port)
{
    if(!port || !port->hasIp6)
        return;

    dhcp6ClientPending = true;
    dhcp6ClientState = 1;
    if(++dhcp6Xid == 0)
        dhcp6Xid = 1;

    Dhcp6Message msg;
    msg.type = Dhcp6Message::Solicit;
    msg.transactionId = dhcp6Xid & 0xFFFFFFu;
    msg.options.push_back(Dhcp6Option{ 1, BuildDuid(port->mac) });
    msg.options.push_back(Dhcp6Option{ 3, BuildIaNa(nullptr, 0, 0) });
    msg.options.push_back(Dhcp6Option{ 6, { 0, 23 } });
    SendDhcp6(port, Ipv6("ff02::1:2"),
              Mac(0x33, 0x33, 0x00, 0x01, 0x00, 0x02),
              msg, 546, 547);
}

void EndDevice::Dhcp6PdClient(Port *port)
{
    if(!port || !port->hasIp6)
        return;

    dhcp6PdClientPending = true;
    dhcp6PdClientState = 1;
    if(++dhcp6Xid == 0)
        dhcp6Xid = 1;

    Dhcp6Message msg;
    msg.type = Dhcp6Message::Solicit;
    msg.transactionId = dhcp6Xid & 0xFFFFFFu;
    msg.options.push_back(Dhcp6Option{ 1, BuildDuid(port->mac) });
    msg.options.push_back(Dhcp6Option{ 25, BuildIaPd(nullptr, 0, 0, 0) });
    SendDhcp6(port, Ipv6("ff02::1:2"),
              Mac(0x33, 0x33, 0x00, 0x01, 0x00, 0x02),
              msg, 546, 547);
}

std::string EndDevice::Dhcp6PdStatus() const
{
    if(dhcp6PdClientPending)
        return "pending";
    if(dhcp6PdClientState == 3)
        return dhcp6PdPrefix.ToString() + "/" +
               std::to_string(int(dhcp6PdPrefixLen));
    return "idle";
}

std::string EndDevice::Dhcp6ClientId() const
{
    for(Port *p : portList)
        return BytesKey(BuildDuid(p->mac));
    return {};
}

void EndDevice::SendDhcp6Raw(Port *port, const Ipv6 &dst, const Mac &dstMac,
                             const std::vector<uint8_t> &payload,
                             uint16_t srcPort, uint16_t dstPort)
{
    if(!port || !port->hasIp6)
        return;
    UdpDatagram udp;
    udp.srcPort = srcPort;
    udp.dstPort = dstPort;
    udp.payload = payload;
    Ipv6Packet pkt(port->ip6, dst, IpPacket::kUdp, udp.ToBytes());
    pkt.hopLimit = 64;
    port->Send(std::make_shared<const EthernetFrame>(
        dstMac, port->mac, EthernetFrame::kIPv6, pkt.ToBytes()));
}

void EndDevice::SendDhcp6(Port *port, const Ipv6 &dst, const Mac &dstMac,
                          const Dhcp6Message &msg, uint16_t srcPort,
                          uint16_t dstPort)
{
    SendDhcp6Raw(port, dst, dstMac, msg.ToBytes(), srcPort, dstPort);
}

bool EndDevice::BuildDhcp6Reply(Port *port, const Dhcp6Message &req,
                                Dhcp6Message &reply)
{
    const Dhcp6Option *client = req.Find(1);
    if(!client)
        return false;

    reply = Dhcp6Message();
    reply.type = req.type == Dhcp6Message::Solicit
        ? Dhcp6Message::Advertise : Dhcp6Message::Reply;
    reply.transactionId = req.transactionId;
    reply.options.push_back(Dhcp6Option{ 1, client->data });
    reply.options.push_back(Dhcp6Option{ 2, BuildDuid(port->mac) });

    bool have = false;
    if(dhcp6PdServerEnabled && req.Find(25))
    {
        std::string key = BytesKey(client->data);
        Ipv6 prefix;
        auto bit = dhcp6PdBindings.find(key);
        if(bit != dhcp6PdBindings.end())
            prefix = bit->second;
        else
        {
            for(uint16_t i = 0; i < dhcp6PdCount; ++i)
            {
                Ipv6 candidate = PrefixAt(dhcp6PdPoolStart, i,
                                          dhcp6PdLength);
                bool used = false;
                for(const auto &b : dhcp6PdBindings)
                    if(b.second == candidate)
                    {
                        used = true;
                        break;
                    }
                if(!used)
                {
                    prefix = candidate;
                    dhcp6PdBindings[key] = candidate;
                    break;
                }
            }
            auto bit2 = dhcp6PdBindings.find(key);
            if(bit2 == dhcp6PdBindings.end())
                return false;
            prefix = bit2->second;
        }
        reply.options.push_back(Dhcp6Option{
            25, BuildIaPd(&prefix, dhcp6PdLength, 1800, dhcp6LeaseTime) });
        have = true;
    }

    if(dhcp6ServerEnabled && req.Find(3))
    {
        std::string key = BytesKey(client->data);
        Ipv6 addr;
        auto bit = dhcp6Bindings.find(key);
        if(bit != dhcp6Bindings.end())
            addr = bit->second;
        else
        {
            for(Ipv6 a = dhcp6PoolStart; !(dhcp6PoolEnd < a); a = Ipv6Next(a))
            {
                bool used = false;
                for(const auto &b : dhcp6Bindings)
                    if(b.second == a)
                    {
                        used = true;
                        break;
                    }
                if(!used)
                {
                    addr = a;
                    dhcp6Bindings[key] = a;
                    break;
                }
            }
            auto bit2 = dhcp6Bindings.find(key);
            if(bit2 == dhcp6Bindings.end())
                return false;
            addr = bit2->second;
        }
        reply.options.push_back(Dhcp6Option{
            3, BuildIaNa(&addr, 1800, dhcp6LeaseTime) });
        if(dhcp6HasDns)
            reply.options.push_back(Dhcp6Option{
                23, std::vector<uint8_t>(dhcp6Dns.bytes.begin(),
                                         dhcp6Dns.bytes.end()) });
        have = true;
    }

    return have;
}

void EndDevice::HandleDhcp6(Port *port, const Ipv6Packet &pkt,
                            const UdpDatagram &udp, const Mac &srcMac)
{
    Dhcp6RelayMessage relay;
    if(Dhcp6RelayMessage::TryFromBytes(udp.payload, relay))
    {
        if(relay.type != Dhcp6RelayMessage::kRelayForward)
            return;
        const Dhcp6Option *innerOpt = relay.Find(9);
        if(!innerOpt)
            return;
        Dhcp6Message inner;
        if(!Dhcp6Message::TryFromBytes(innerOpt->data, inner))
            return;
        Dhcp6Message reply;
        if(!BuildDhcp6Reply(port, inner, reply))
            return;

        Dhcp6RelayMessage out;
        out.type = Dhcp6RelayMessage::kRelayReply;
        out.hopCount = relay.hopCount;
        out.linkAddress = relay.linkAddress;
        out.peerAddress = relay.peerAddress;
        out.options.push_back(Dhcp6Option{ 9, reply.ToBytes() });
        if(const Dhcp6Option *iface = relay.Find(18))
            out.options.push_back(*iface);
        if(const Dhcp6Option *clientLl = relay.Find(79))
            out.options.push_back(*clientLl);
        SendDhcp6Raw(port, pkt.srcIp, srcMac, out.ToBytes(), 547, 547);
        return;
    }

    Dhcp6Message msg;
    if(!Dhcp6Message::TryFromBytes(udp.payload, msg))
        return;

    if(dhcp6PdServerEnabled && msg.Find(25) &&
       (msg.type == Dhcp6Message::Solicit ||
        msg.type == Dhcp6Message::Request))
    {
        const Dhcp6Option *client = msg.Find(1);
        if(!client)
            return;
        std::string key = BytesKey(client->data);
        Ipv6 prefix;
        bool have = false;
        auto bit = dhcp6PdBindings.find(key);
        if(bit != dhcp6PdBindings.end())
        {
            prefix = bit->second;
            have = true;
        }
        else
        {
            for(uint16_t i = 0; i < dhcp6PdCount; ++i)
            {
                Ipv6 candidate = PrefixAt(dhcp6PdPoolStart, i,
                                          dhcp6PdLength);
                bool used = false;
                for(const auto &b : dhcp6PdBindings)
                    if(b.second == candidate)
                    {
                        used = true;
                        break;
                    }
                if(!used)
                {
                    prefix = candidate;
                    dhcp6PdBindings[key] = candidate;
                    have = true;
                    break;
                }
            }
        }
        if(!have)
            return;

        Dhcp6Message reply;
        reply.type = msg.type == Dhcp6Message::Solicit
            ? Dhcp6Message::Advertise : Dhcp6Message::Reply;
        reply.transactionId = msg.transactionId;
        reply.options.push_back(Dhcp6Option{ 1, client->data });
        reply.options.push_back(Dhcp6Option{ 2, BuildDuid(port->mac) });
        reply.options.push_back(Dhcp6Option{
            25, BuildIaPd(&prefix, dhcp6PdLength, 1800, dhcp6LeaseTime) });
        SendDhcp6(port, pkt.srcIp, srcMac, reply, 547, 546);
        return;
    }

    if(dhcp6ServerEnabled &&
       (msg.type == Dhcp6Message::Solicit ||
        msg.type == Dhcp6Message::Request))
    {
        const Dhcp6Option *client = msg.Find(1);
        if(!client)
            return;
        std::string key = BytesKey(client->data);
        Ipv6 addr;
        bool have = false;
        auto bit = dhcp6Bindings.find(key);
        if(bit != dhcp6Bindings.end())
        {
            addr = bit->second;
            have = true;
        }
        else
        {
            for(Ipv6 a = dhcp6PoolStart; !(dhcp6PoolEnd < a);
                a = Ipv6Next(a))
            {
                bool used = false;
                for(const auto &b : dhcp6Bindings)
                    if(b.second == a)
                    {
                        used = true;
                        break;
                    }
                if(!used)
                {
                    addr = a;
                    dhcp6Bindings[key] = a;
                    have = true;
                    break;
                }
            }
        }
        if(!have)
            return;

        Dhcp6Message reply;
        reply.type = msg.type == Dhcp6Message::Solicit
            ? Dhcp6Message::Advertise : Dhcp6Message::Reply;
        reply.transactionId = msg.transactionId;
        reply.options.push_back(Dhcp6Option{ 1, client->data });
        reply.options.push_back(Dhcp6Option{ 2, BuildDuid(port->mac) });
        reply.options.push_back(Dhcp6Option{
            3, BuildIaNa(&addr, 1800, dhcp6LeaseTime) });
        if(dhcp6HasDns)
            reply.options.push_back(Dhcp6Option{
                23, std::vector<uint8_t>(dhcp6Dns.bytes.begin(),
                                         dhcp6Dns.bytes.end()) });
        SendDhcp6(port, pkt.srcIp, srcMac, reply, 547, 546);
        return;
    }

    if(dhcp6PdClientPending &&
       msg.transactionId == (dhcp6Xid & 0xFFFFFFu))
    {
        if(msg.type == Dhcp6Message::Advertise)
        {
            const Dhcp6Option *server = msg.Find(2);
            const Dhcp6Option *ia = msg.Find(25);
            uint8_t plen = 0;
            if(!server || !ia || !ParseIaPd(ia->data, dhcp6PdPrefix, plen))
                return;
            dhcp6PdPrefixLen = plen;
            dhcp6PdServerAddr = pkt.srcIp;
            dhcp6PdServerMac = srcMac;
            dhcp6PdClientState = 2;

            Dhcp6Message req;
            req.type = Dhcp6Message::Request;
            req.transactionId = dhcp6Xid & 0xFFFFFFu;
            req.options.push_back(Dhcp6Option{ 1, BuildDuid(port->mac) });
            req.options.push_back(Dhcp6Option{ 2, server->data });
            req.options.push_back(Dhcp6Option{
                25, BuildIaPd(&dhcp6PdPrefix, plen, 1800, dhcp6LeaseTime) });
            SendDhcp6(port, dhcp6PdServerAddr, dhcp6PdServerMac,
                      req, 546, 547);
            return;
        }
        if(msg.type == Dhcp6Message::Reply)
        {
            const Dhcp6Option *ia = msg.Find(25);
            uint8_t plen = 0;
            if(!ia || !ParseIaPd(ia->data, dhcp6PdPrefix, plen))
                return;
            dhcp6PdPrefixLen = plen;
            dhcp6PdClientPending = false;
            dhcp6PdClientState = 3;
            std::cout << "dhcp6-pd: delegated "
                      << dhcp6PdPrefix.ToString() << "/"
                      << int(dhcp6PdPrefixLen) << "\n";
            return;
        }
    }

    if(!dhcp6ClientPending || msg.transactionId != (dhcp6Xid & 0xFFFFFFu))
        return;

    if(msg.type == Dhcp6Message::Advertise)
    {
        const Dhcp6Option *server = msg.Find(2);
        const Dhcp6Option *ia = msg.Find(3);
        if(!server || !ia || !ParseIaNa(ia->data, dhcp6Offered))
            return;
        dhcp6ServerAddr = pkt.srcIp;
        dhcp6ServerMac = srcMac;
        dhcp6ClientState = 2;

        Dhcp6Message req;
        req.type = Dhcp6Message::Request;
        req.transactionId = dhcp6Xid & 0xFFFFFFu;
        req.options.push_back(Dhcp6Option{ 1, BuildDuid(port->mac) });
        req.options.push_back(Dhcp6Option{ 2, server->data });
        req.options.push_back(Dhcp6Option{
            3, BuildIaNa(&dhcp6Offered, 1800, dhcp6LeaseTime) });
        req.options.push_back(Dhcp6Option{ 6, { 0, 23 } });
        SendDhcp6(port, dhcp6ServerAddr, dhcp6ServerMac, req, 546, 547);
        return;
    }

    if(msg.type == Dhcp6Message::Reply)
    {
        const Dhcp6Option *ia = msg.Find(3);
        Ipv6 addr;
        if(!ia || !ParseIaNa(ia->data, addr))
            return;
        port->ip6 = addr;
        port->hasIp6 = true;
        dhcp6ClientPending = false;
        dhcp6ClientState = 3;
        std::cout << "dhcp6: leased " << addr.ToString() << "/"
                  << int(port->prefix6) << "\n";
    }
}

void EndDevice::Traceroute(Ipv4 targetIp, uint8_t maxHops)
{
    traceHops.clear();
    traceTarget = targetIp;
    traceMaxHops = maxHops;
    traceTtl = 1;
    traceActive = true;

    std::cout << "traceroute to " << targetIp.ToString()
              << " (" << int(maxHops) << " hops max)\n";
    SendTraceProbe();
}

void EndDevice::SendTraceProbe()
{
    if (!traceActive)
        return;
    if (traceTtl > traceMaxHops)
    {
        traceActive = false;
        return;
    }

    uint16_t seq = ++nextPingSeq;
    traceHops[seq] = traceTtl;
    SendEcho(traceTarget, seq, traceTtl);
}

void EndDevice::ScheduleNextTrace()
{
    if (!traceActive)
        return;
    if (traceTtl >= traceMaxHops)
    {
        traceActive = false;
        return;
    }

    if (scheduler)
        scheduler->ScheduleAfter(1, std::make_unique<TraceNextEvent>(this));
    else
        AdvanceTrace();
}

void EndDevice::AdvanceTrace()
{
    if (!traceActive)
        return;
    ++traceTtl;
    SendTraceProbe();
}

void EndDevice::FlushPending()
{
    uint64_t now = clock ? clock->Now() : 0;

    for (auto it = pendingPings.begin(); it != pendingPings.end(); )
    {
        Mac mac;
        if (arp.Lookup(it->nextHop, mac))
        {
            auto o = outstanding.find(it->seq);
            if (o != outstanding.end())
            {
                o->second.sentAt = now;
                o->second.sent = true;
            }
            it->egress->Send(std::make_shared<const EthernetFrame>(
                mac, it->egress->mac, EthernetFrame::kIPv4, it->pkt.ToBytes()));
            DropPendingArp(it->nextHop);
            it = pendingPings.erase(it);
        }
        else
        {
            ++it;
        }
    }
}

void EndDevice::OnPing6Timeout(uint16_t seq)
{
    auto it = outstanding6.find(seq);
    if(it == outstanding6.end())
        return;

    auto th = traceHops6.find(seq);
    if(th != traceHops6.end())
    {
        std::cout << "hop " << int(th->second) << ": *\n";
        traceHops6.erase(th);
        outstanding6.erase(it);
        for(auto pit = pendingPing6.begin(); pit != pendingPing6.end();)
        {
            std::vector<PendingPing6> &v = pit->second;
            v.erase(std::remove_if(v.begin(), v.end(),
                    [seq](const PendingPing6 &p) { return p.seq == seq; }),
                    v.end());
            if(v.empty()) pit = pendingPing6.erase(pit);
            else ++pit;
        }
        ScheduleNextTrace6();
        return;
    }

    std::cout << "ping6 timeout from " << it->second.target.ToString()
              << " seq=" << seq << "\n";
    outstanding6.erase(it);

    for(auto pit = pendingPing6.begin(); pit != pendingPing6.end();)
    {
        std::vector<PendingPing6> &v = pit->second;
        v.erase(std::remove_if(v.begin(), v.end(),
                [seq](const PendingPing6 &p) { return p.seq == seq; }),
                v.end());
        if(v.empty()) pit = pendingPing6.erase(pit);
        else ++pit;
    }
}

void EndDevice::OnPingTimeout(uint16_t seq)
{
    auto it = outstanding.find(seq);
    if (it == outstanding.end())
        return;

    auto th = traceHops.find(seq);
    if (th != traceHops.end())
    {
        std::cout << "hop " << int(th->second) << ": *\n";
        traceHops.erase(th);
        outstanding.erase(it);
        for (auto p = pendingPings.begin(); p != pendingPings.end(); )
        {
            if (p->seq == seq)
            {
                DropPendingArp(p->nextHop);
                p = pendingPings.erase(p);
            }
            else ++p;
        }
        ScheduleNextTrace();
        return;
    }

    std::cout << "ping timeout from " << it->second.dst.ToString()
              << " seq=" << seq << "\n";
    outstanding.erase(it);

    for (auto p = pendingPings.begin(); p != pendingPings.end(); )
    {
        if (p->seq == seq)
        {
            DropPendingArp(p->nextHop);
            p = pendingPings.erase(p);
        }
        else
            ++p;
    }
}
