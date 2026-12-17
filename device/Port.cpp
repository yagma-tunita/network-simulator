#include "Port.hpp"
#include "../link/Link.hpp"
#include "Device.hpp"
#include "../core/IpPacket.hpp"
#include "../core/Ipv6Packet.hpp"
#include "../core/Ipv6Fragment.hpp"
#include "../core/TimeUnits.hpp"
#include "../engine/Clock.hpp"
#include "../engine/Event.hpp"
#include "../engine/Scheduler.hpp"
#include <memory>
#include <utility>
#include <algorithm>

namespace
{
    struct PortQueueEvent : Event
    {
        Port *port;
        explicit PortQueueEvent(Port *p) : port(p) {}
        void Execute(Engine &) override { port->DrainQueue(); }
        const char *Name() const override { return "port-queue"; }
    };

    std::size_t FrameBytes(const FramePtr &frame)
    {
        return std::size_t(14) + frame->payload.size() +
               (frame->hasVlanTag ? 4 : 0);
    }

    FramePtr MarkEcn(const FramePtr &frame)
    {
        EthernetFrame out = *frame;
        if(frame->type == EthernetFrame::kIPv4)
        {
            IpPacket pkt;
            if(!IpPacket::TryFromBytes(frame->payload, pkt))
                return frame;
            if(pkt.ecn != 1 && pkt.ecn != 2)
                return frame;
            pkt.ecn = 3;
            out.payload = pkt.ToBytes();
            return std::make_shared<const EthernetFrame>(out);
        }
        if(frame->type == EthernetFrame::kIPv6)
        {
            Ipv6Packet pkt;
            if(!Ipv6Packet::TryFromBytes(frame->payload, pkt))
                return frame;
            if((pkt.trafficClass & 3) != 1 && (pkt.trafficClass & 3) != 2)
                return frame;
            pkt.trafficClass = uint8_t((pkt.trafficClass & ~3u) | 3u);
            out.payload = pkt.ToBytes();
            return std::make_shared<const EthernetFrame>(out);
        }
        return frame;
    }

    uint8_t FrameDscp(const FramePtr &frame)
    {
        if(frame->type == EthernetFrame::kIPv4)
        {
            IpPacket pkt;
            if(IpPacket::TryFromBytes(frame->payload, pkt))
                return pkt.dscp;
            return 0;
        }
        if(frame->type == EthernetFrame::kIPv6)
        {
            Ipv6Packet pkt;
            if(Ipv6Packet::TryFromBytes(frame->payload, pkt))
                return uint8_t(pkt.trafficClass >> 2);
        }
        return 0;
    }

    double RedProbability(double avgBytes, const Port::QueueRedProfile &prof)
    {
        if(prof.maxBytes == 0 || prof.maxP <= 0.0)
            return 0.0;
        if(avgBytes < double(prof.minBytes))
            return 0.0;
        if(avgBytes >= double(prof.maxBytes))
            return 1.0;
        if(prof.maxBytes <= prof.minBytes)
            return 0.0;
        double span = double(prof.maxBytes - prof.minBytes);
        return prof.maxP * (avgBytes - double(prof.minBytes)) / span;
    }

    uint32_t QueueSeed(const Mac &mac)
    {
        uint32_t h = 2166136261u;
        for(std::size_t i = 0; i < 6; ++i)
            h = (h ^ mac.bytes[i]) * 16777619u;
        return h != 0 ? h : 1u;
    }
}

const char *DropReasonName(DropReason reason)
{
    switch(reason)
    {
        case DropReason::LinkDown: return "link-down";
        case DropReason::Loss: return "loss";
        case DropReason::Mtu: return "mtu";
        case DropReason::Acl: return "acl";
        case DropReason::Ttl: return "ttl";
        case DropReason::NoRoute: return "no-route";
        case DropReason::NoEgress: return "no-egress";
        case DropReason::ArpPending: return "arp-pending";
        case DropReason::Fragment: return "fragment";
        case DropReason::Stp: return "stp";
        case DropReason::Vlan: return "vlan";
        case DropReason::Parse: return "parse";
        case DropReason::Resource: return "resource";
        case DropReason::Security: return "security";
        case DropReason::Storm: return "storm";
        case DropReason::Lacp: return "lacp";
        case DropReason::BpduGuard: return "bpdu-guard";
        case DropReason::DhcpSnooping: return "dhcp-snooping";
        case DropReason::Qos: return "qos";
        default: return "none";
    }
}

void Port::Send(const FramePtr &frame)
{
    if(!link)
        return;

    if(queueEnabled && owner && owner->scheduler)
    {
        std::size_t bytes = FrameBytes(frame);
        if((queueCapacity > 0 && egressQueue.size() >= queueCapacity) ||
           (queueCapacityBytes > 0 && queueBytes + bytes > queueCapacityBytes))
        {
            ++queueDrops;
            CountDrop(DropReason::Qos);
            return;
        }
        FramePtr stored = frame;
        bool marked = false;
        if(queueMgmt != QueueTailDrop)
        {
            QueueRedProfile prof = queueRed;
            if(queueMgmt == QueueWred)
            {
                auto wit = queueWred.find(FrameDscp(frame));
                if(wit != queueWred.end())
                    prof = wit->second;
            }
            double p = RedProbability(queueAvgBytes, prof);
            if(p > 0.0)
            {
                std::uniform_real_distribution<double> dist(0.0, 1.0);
                if(dist(queueRng) < p)
                {
                    FramePtr markedFrame = queueEcnProb ? MarkEcn(frame) : frame;
                    if(markedFrame != frame)
                    {
                        stored = markedFrame;
                        marked = true;
                        ++queueEcnMarks;
                    }
                    else
                    {
                        ++queueRedDrops;
                        ++queueDrops;
                        CountDrop(DropReason::Qos);
                        return;
                    }
                }
            }
        }
        if(!marked && !queueEcnProb && queueEcnThreshold > 0 &&
           queueBytes >= queueEcnThreshold)
        {
            FramePtr markedFrame = MarkEcn(frame);
            if(markedFrame != frame)
            {
                stored = markedFrame;
                ++queueEcnMarks;
            }
        }
        queueAvgBytes += (double(queueBytes) - queueAvgBytes) / 16.0;
        uint64_t enqueuedAt = owner && owner->clock ? owner->clock->Now() : 0;
        egressQueue.push_back(QueuedFrame{stored, enqueuedAt});
        queueBytes += bytes;
        if(egressQueue.size() > queueMaxDepth)
            queueMaxDepth = egressQueue.size();
        if(queueBytes > queueMaxBytes)
            queueMaxBytes = queueBytes;
        ScheduleQueueDrain();
        return;
    }

    if(owner && owner->FragmentIpv6AtEgress() &&
       frame->type == EthernetFrame::kIPv6)
    {
        Ipv6Packet pkt;
        if(Ipv6Packet::TryFromBytes(frame->payload, pkt))
        {
            uint16_t mtu = link->mtu;
            uint16_t pathMtu = owner->PathMtuIpv6(pkt.dstIp);
            if(pathMtu != 0 && pathMtu < mtu)
                mtu = pathMtu;
            if(pkt.nextHeader == 44 ||
               pkt.payload.size() + Ipv6Packet::kHeaderSize <= mtu)
            {
                link->Transmit(this, frame);
                return;
            }

            std::vector<Ipv6Packet> fragments = Ipv6FragmentPacket(pkt, mtu);
            if(!fragments.empty())
            {
                for(const Ipv6Packet &frag : fragments)
                {
                    EthernetFrame out = *frame;
                    out.payload = frag.ToBytes();
                    link->Transmit(this,
                        std::make_shared<const EthernetFrame>(out));
                }
                return;
            }
        }
    }

    link->Transmit(this, frame);
}

void Port::Receive(FramePtr frame)
{
    ++rx;
    if(!owner) return;

    if(frame->type == EthernetFrame::kIPv4)
    {
        IpPacket pkt;
        if(IpPacket::TryFromBytes(frame->payload, pkt) && pkt.IsFragment())
        {
            if(!HandleIpFragment(frame, pkt))
                return;
        }
    }
    else if(frame->type == EthernetFrame::kIPv6 && owner->ReassembleIpv6())
    {
        Ipv6Packet pkt;
        if(Ipv6Packet::TryFromBytes(frame->payload, pkt) &&
           pkt.nextHeader == 44)
        {
            if(!HandleIpv6Fragment(frame, pkt))
                return;
        }
    }
    owner->OnFrame(this, frame);
}

bool Port::HandleIpFragment(FramePtr &frame, const IpPacket &pkt)
{
    uint64_t now = owner && owner->clock ? owner->clock->Now() : 0;
    for(auto it = ipFragments.begin(); it != ipFragments.end();)
    {
        if(now > it->second.lastSeen + Seconds(300))
            it = ipFragments.erase(it);
        else
            ++it;
    }

    IpFragKey key{ pkt.srcIp.value, pkt.dstIp.value,
                   pkt.identification, pkt.protocol };
    if(ipFragments.find(key) == ipFragments.end() &&
       ipFragments.size() >= kMaxFragBuffers)
    {
        CountDrop(DropReason::Fragment);
        return false;
    }

    IpFragBuffer &buf = ipFragments[key];
    uint32_t offset = uint32_t(pkt.fragmentOffset) * 8;
    uint32_t totalSize = uint32_t(offset + pkt.payload.size());
    if(totalSize > 65535)
    {
        ipFragments.erase(key);
        CountDrop(DropReason::Fragment);
        return false;
    }

    buf.lastSeen = now;
    buf.chunks[offset] = pkt.payload;
    if(!pkt.moreFragments)
    {
        buf.total = totalSize;
        buf.hasLast = true;
    }
    if(!buf.hasLast)
        return false;

    uint32_t filled = 0;
    for(const auto &kv : buf.chunks)
    {
        if(kv.first > filled)
            return false;
        filled = std::max(filled, kv.first + uint32_t(kv.second.size()));
    }
    if(filled < buf.total)
        return false;

    std::vector<uint8_t> data(buf.total);
    for(const auto &kv : buf.chunks)
    {
        if(kv.first >= buf.total)
            continue;
        std::size_t len = std::min<std::size_t>(
            kv.second.size(), buf.total - kv.first);
        std::copy_n(kv.second.begin(), len, data.begin() + kv.first);
    }

    IpPacket full(pkt.srcIp, pkt.dstIp, pkt.protocol, std::move(data));
    full.ttl = pkt.ttl;
    full.ecn = pkt.ecn;
    EthernetFrame out = *frame;
    out.payload = full.ToBytes();
    frame = std::make_shared<const EthernetFrame>(out);
    ipFragments.erase(key);
    return true;
}

bool Port::HandleIpv6Fragment(FramePtr &frame, const Ipv6Packet &pkt)
{
    Ipv6FragmentInfo info;
    if(!Ipv6ParseFragment(pkt, info))
    {
        CountDrop(DropReason::Parse);
        return false;
    }

    const std::vector<uint8_t> &fragmentData = pkt.payload;
    std::size_t headerBytes = 8;
    if(info.more && (fragmentData.size() - headerBytes) % 8 != 0)
    {
        CountDrop(DropReason::Fragment);
        return false;
    }

    uint64_t now = owner && owner->clock ? owner->clock->Now() : 0;
    for(auto it = ip6Fragments.begin(); it != ip6Fragments.end();)
    {
        if(now > it->second.lastSeen + Seconds(60))
            it = ip6Fragments.erase(it);
        else
            ++it;
    }

    Ipv6FragKey key{ pkt.srcIp, pkt.dstIp, info.identification };
    if(ip6Fragments.find(key) == ip6Fragments.end() &&
       ip6Fragments.size() >= kMaxFragBuffers)
    {
        CountDrop(DropReason::Fragment);
        return false;
    }

    Ipv6FragBuffer &buf = ip6Fragments[key];
    uint32_t offset = info.offset;
    uint32_t size = uint32_t(fragmentData.size() - headerBytes);
    uint32_t totalSize = offset + size;
    if(totalSize > 65535)
    {
        ip6Fragments.erase(key);
        CountDrop(DropReason::Fragment);
        return false;
    }

    buf.lastSeen = now;
    buf.nextHeader = info.nextHeader;
    buf.trafficClass = pkt.trafficClass;
    buf.flowLabel = pkt.flowLabel;
    buf.hopLimit = pkt.hopLimit;
    buf.chunks[offset].assign(
        fragmentData.begin() + std::ptrdiff_t(headerBytes),
        fragmentData.end());
    if(!info.more)
    {
        buf.total = totalSize;
        buf.hasLast = true;
    }
    if(!buf.hasLast)
        return false;

    uint32_t filled = 0;
    for(const auto &kv : buf.chunks)
    {
        if(kv.first > filled)
            return false;
        filled = std::max(filled, kv.first + uint32_t(kv.second.size()));
    }
    if(filled < buf.total)
        return false;

    std::vector<uint8_t> data(buf.total);
    for(const auto &kv : buf.chunks)
    {
        if(kv.first >= buf.total)
            continue;
        std::size_t len = std::min<std::size_t>(
            kv.second.size(), buf.total - kv.first);
        std::copy_n(kv.second.begin(), len, data.begin() + kv.first);
    }

    Ipv6Packet full(pkt.srcIp, pkt.dstIp, buf.nextHeader, std::move(data));
    full.trafficClass = buf.trafficClass;
    full.flowLabel = buf.flowLabel;
    full.hopLimit = buf.hopLimit;
    EthernetFrame out = *frame;
    out.payload = full.ToBytes();
    frame = std::make_shared<const EthernetFrame>(out);
    ip6Fragments.erase(key);
    return true;
}

void Port::SetPortQueue(bool on, uint32_t capacityPackets,
                        uint32_t capacityBytes, uint32_t ecnThreshold)
{
    queueEnabled = on;
    queueCapacity = capacityPackets;
    queueCapacityBytes = capacityBytes;
    queueEcnThreshold = ecnThreshold;
    queueAvgBytes = 0.0;
    queueRng.seed(QueueSeed(mac));
    if(!on && !egressQueue.empty() && link)
    {
        std::deque<QueuedFrame> pending = std::move(egressQueue);
        egressQueue.clear();
        queueBytes = 0;
        for(const QueuedFrame &q : pending)
            link->Transmit(this, q.frame);
    }
}

void Port::ScheduleQueueDrain()
{
    if(queueDrainPending || !owner || !owner->scheduler)
        return;
    queueDrainPending = true;
    uint64_t now = owner->clock ? owner->clock->Now() : 0;
    uint64_t freeAt = link ? link->FreeAt(this) : now;
    uint64_t delay = freeAt > now ? freeAt - now : 0;
    owner->scheduler->ScheduleAfter(delay, std::make_unique<PortQueueEvent>(this));
}

void Port::DrainQueue()
{
    queueDrainPending = false;
    if(!link)
        return;
    while(!egressQueue.empty())
    {
        uint64_t now = owner && owner->clock ? owner->clock->Now() : 0;
        uint64_t freeAt = link->FreeAt(this);
        if(freeAt > now)
        {
            ScheduleQueueDrain();
            return;
        }
        QueuedFrame item = egressQueue.front();
        egressQueue.pop_front();
        std::size_t bytes = FrameBytes(item.frame);
        queueBytes = queueBytes >= bytes ? queueBytes - bytes : 0;
        uint64_t delay = now >= item.enqueuedAt ? now - item.enqueuedAt : 0;
        queueDelaySum += delay;
        if(delay > queueDelayMax)
            queueDelayMax = delay;
        link->Transmit(this, item.frame);
    }
    queueAvgBytes = 0.0;
}

void Port::SetIp(Ipv4 newip, uint8_t prefix)
{
    ip = newip;
    subnet = Ipv4Subnet(newip, prefix);
    hasIp = true;
}

void Port::Attach(Link *l){ link = l;}

Port::Port(Mac mac, Device *owner, Ipv4 newip, uint8_t prefix, Link *l)
    :mac(mac), owner(owner)
{
    SetIp(newip, prefix);
    Attach(l);
}
