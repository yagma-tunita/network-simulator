#include "Port.hpp"
#include "../core/PfcFrame.hpp"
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
#include <cmath>

namespace
{
    struct PortQueueEvent : Event
    {
        Port *port;
        explicit PortQueueEvent(Port *p) : port(p) {}
        void Execute(Engine &) override { port->DrainQueue(); }
        const char *Name() const override { return "port-queue"; }
    };

    struct FaultFailEvent : Event
    {
        Port *port;
        uint64_t gen;
        FaultFailEvent(Port *p, uint64_t g) : port(p), gen(g) {}
        void Execute(Engine &) override { port->OnFaultFail(gen); }
        const char *Name() const override { return "port-fault"; }
    };

    struct FaultRecoverEvent : Event
    {
        Port *port;
        uint64_t gen;
        FaultRecoverEvent(Port *p, uint64_t g) : port(p), gen(g) {}
        void Execute(Engine &) override { port->OnFaultRecover(gen); }
        const char *Name() const override { return "port-recover"; }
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

    double RedProbability(double avgBytes, const Port::QueueRedProfile &prof,
                          bool gentle = false)
    {
        if(prof.maxBytes == 0 || prof.maxP <= 0.0)
            return 0.0;
        if(avgBytes < double(prof.minBytes))
            return 0.0;
        if(avgBytes >= double(prof.maxBytes))
            return gentle ? prof.maxP : 1.0;
        if(prof.maxBytes <= prof.minBytes)
            return 0.0;
        double span = double(prof.maxBytes - prof.minBytes);
        return prof.maxP * (avgBytes - double(prof.minBytes)) / span;
    }

    uint32_t QueueSeed(const Mac &mac, std::size_t index)
    {
        uint32_t h = 2166136261u;
        for(std::size_t i = 0; i < 6; ++i)
            h = (h ^ mac.bytes[i]) * 16777619u;
        h = (h ^ uint32_t(index)) * 16777619u;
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
        case DropReason::PortDown: return "port-down";
        case DropReason::DeviceDown: return "device-down";
        case DropReason::Fcs: return "fcs";
        default: return "none";
    }
}

void Port::Send(const FramePtr &frame)
{
    if(fault.down)
    {
        CountDrop(DropReason::PortDown);
        return;
    }
    if(fault.deviceDown)
    {
        CountDrop(DropReason::DeviceDown);
        return;
    }
    if(!link)
        return;

    if(queue.enabled && owner && owner->scheduler)
    {
        uint8_t dscp = 0xFF;
        std::size_t qi = QueueClassIndex(frame, dscp);
        if(qi >= queue.list.size())
            qi = 0;
        if(queue.list.empty())
            EnsureQueue(0);
        PortQueue &q = queue.list[qi];
        std::size_t bytes = FrameBytes(frame);
        if((q.capacity > 0 && q.frames.size() >= q.capacity) ||
           (q.capacityBytes > 0 && q.bytes + bytes > q.capacityBytes))
        {
            ++q.drops;
            CountDrop(DropReason::Qos);
            return;
        }
        FramePtr stored = frame;
        bool marked = false;
        if(q.mgmt != QueueTailDrop)
        {
            QueueRedProfile prof = q.red;
            if(q.mgmt == QueueWred || q.mgmt == QueueWredGentle)
            {
                if(dscp == 0xFF)
                    dscp = FrameDscp(frame);
                auto wit = q.wred.find(dscp);
                if(wit != q.wred.end())
                    prof = wit->second;
            }
            const bool gentle = q.mgmt == QueueRedGentle || q.mgmt == QueueWredGentle;
            double p = RedProbability(q.avgBytes, prof, gentle);
            if(p > 0.0)
            {
                std::uniform_real_distribution<double> dist(0.0, 1.0);
                if(dist(q.rng) < p)
                {
                    FramePtr markedFrame = q.ecnProb ? MarkEcn(frame) : frame;
                    if(markedFrame != frame)
                    {
                        stored = markedFrame;
                        marked = true;
                        ++q.ecnMarks;
                    }
                    else
                    {
                        ++q.redDrops;
                        ++q.drops;
                        CountDrop(DropReason::Qos);
                        return;
                    }
                }
            }
        }
        if(!marked && !q.ecnProb && q.ecnThreshold > 0 &&
           q.bytes >= q.ecnThreshold)
        {
            FramePtr markedFrame = MarkEcn(frame);
            if(markedFrame != frame)
            {
                stored = markedFrame;
                ++q.ecnMarks;
            }
        }
        q.avgBytes += (double(q.bytes) - q.avgBytes) / 16.0;
        if(owner && !owner->TryReserveBuffer(bytes))
        {
            ++q.drops;
            CountDrop(DropReason::Qos);
            return;
        }
        uint64_t enqueuedAt = owner && owner->clock ? owner->clock->Now() : 0;
        q.frames.push_back(QueuedFrame{stored, enqueuedAt});
        q.bytes += bytes;
        if(pfc.enabled && link)
        {
            const std::size_t pp = std::size_t(qi) < 8 ? std::size_t(qi) : 0;
            const bool wantXoff = pfc.xoffBytes > 0 && q.bytes >= pfc.xoffBytes;
            const bool wantXon = q.bytes <= pfc.xonBytes;
            if(wantXoff && !pfc.xoffActive[pp])
                SendPfcPause(pp, true);
            else if(wantXon && pfc.xoffActive[pp])
                SendPfcPause(pp, false);
        }
        if(q.frames.size() > q.maxDepth)
            q.maxDepth = q.frames.size();
        if(q.bytes > q.maxBytes)
            q.maxBytes = q.bytes;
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
    if(frame && frame->type == Pfc::kEtherType)
    {
        Pfc::PfcFrame pf;
        if(Pfc::PfcFrame::TryFromBytes(frame->payload, pf))
        {
            ++pfc.received;
            const uint64_t rnow = owner && owner->clock ? owner->clock->Now() : 0;
            const uint64_t rate = link && link->rateBps ? link->rateBps : 10000000000ull;
            for(std::size_t i = 0; i < 8; ++i)
            {
                if(!(pf.enableVector & (1u << i)))
                    continue;
                if(pf.quanta[i] == 0)
                    pfc.pausedUntil[i] = 0;
                else
                    pfc.pausedUntil[i] =
                        rnow + uint64_t(pf.quanta[i]) * 512ull * kSecond / rate;
            }
            ScheduleQueueDrain();
        }
        return;
    }
    ++counters.rx;
    if(fault.down)
    {
        CountDrop(DropReason::PortDown);
        return;
    }
    if(fault.deviceDown)
    {
        CountDrop(DropReason::DeviceDown);
        return;
    }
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

Port::PortQueue &Port::EnsureQueue(std::size_t index)
{
    std::size_t old = queue.list.size();
    if(old <= index)
        queue.list.resize(index + 1);
    for(std::size_t i = old; i < queue.list.size(); ++i)
        queue.list[i].rng.seed(QueueSeed(mac, i));
    return queue.list[index];
}

void Port::ConfigurePortQueue(std::size_t index, uint32_t capacityPackets,
                              uint32_t capacityBytes, uint32_t ecnThreshold,
                              uint8_t mgmt, bool ecnProb)
{
    PortQueue &q = EnsureQueue(index);
    q.capacity = capacityPackets;
    q.capacityBytes = capacityBytes;
    q.ecnThreshold = ecnThreshold;
    q.mgmt = mgmt;
    q.ecnProb = ecnProb;
}

void Port::SetQueueSched(uint8_t sched, const std::vector<uint32_t> &weights)
{
    queue.sched = sched;
    queue.weights = weights;
    queue.wrrCursor = 0;
    queue.wrrCredit = 0;
}

std::size_t Port::QueueClassIndex(const FramePtr &frame, uint8_t &dscp) const
{
    if(!queue.classes.any)
        return 0;
    if(frame->hasVlanTag)
    {
        int8_t pcpClass = queue.classes.pcp[frame->vlanPcp & 7u];
        if(pcpClass >= 0)
            return std::size_t(pcpClass);
    }
    dscp = FrameDscp(frame);
    int8_t dscpClass = queue.classes.dscp[dscp & 63u];
    if(dscpClass >= 0)
        return std::size_t(dscpClass);
    return 0;
}

bool Port::IsPaused(std::size_t prio, uint64_t now) const
{
    return prio < 8 && pfc.pausedUntil[prio] > now;
}

void Port::SendPfcPause(std::size_t prio, bool xoff)
{
    if(prio >= 8 || !link || !link->IsConnected())
        return;
    Pfc::PfcFrame pf;
    pf.enableVector = uint8_t(1u << prio);
    uint64_t quanta = 0;
    if(xoff)
    {
        const uint64_t rate = link->rateBps ? link->rateBps : 10000000000ull;
        quanta = pfc.pauseTicks * rate / (512ull * kSecond);
        if(quanta == 0)
            quanta = 1;
        if(quanta > 0xFFFF)
            quanta = 0xFFFF;
    }
    pf.quanta[prio] = uint16_t(quanta);
    EthernetFrame f;
    f.dst = Mac(0x01, 0x80, 0xC2, 0x00, 0x00, 0x01);
    f.src = mac;
    f.type = Pfc::kEtherType;
    f.payload = pf.ToBytes();
    pfc.xoffActive[prio] = xoff;
    ++pfc.sent;
    link->Transmit(this, std::make_shared<const EthernetFrame>(f));
}

int Port::PickQueue()
{
    if(queue.list.empty())
        return -1;
    const uint64_t pqNow = owner && owner->clock ? owner->clock->Now() : 0;
    if(queue.sched == 0)
    {
        for(std::size_t i = queue.list.size(); i > 0; --i)
            if(!queue.list[i - 1].frames.empty() && !IsPaused(i - 1, pqNow))
                return int(i - 1);
        return -1;
    }
    std::size_t n = queue.list.size();
    for(std::size_t tries = 0; tries <= n * 2; ++tries)
    {
        std::size_t q = std::size_t(queue.wrrCursor) % n;
        if(!queue.list[q].frames.empty() && !IsPaused(q, pqNow))
        {
            if(queue.wrrCredit <= 0)
            {
                uint32_t w = q < queue.weights.size() ? queue.weights[q] : 1;
                if(w == 0)
                    w = 1;
                queue.wrrCredit = (long long)w * 1500;
            }
            return int(q);
        }
        queue.wrrCredit = 0;
        queue.wrrCursor = uint8_t((q + 1) % n);
    }
    return -1;
}

void Port::SetPortQueue(bool on, uint32_t capacityPackets,
                        uint32_t capacityBytes, uint32_t ecnThreshold)
{
    PortQueue &q = EnsureQueue(0);
    q.capacity = capacityPackets;
    q.capacityBytes = capacityBytes;
    q.ecnThreshold = ecnThreshold;
    q.avgBytes = 0.0;
    queue.enabled = on;
    if(!on && link)
    {
        for(PortQueue &pq : queue.list)
        {
            std::deque<QueuedFrame> pending = std::move(pq.frames);
            pq.frames.clear();
            pq.bytes = 0;
            pq.avgBytes = 0.0;
            for(const QueuedFrame &f : pending)
            {
                if(owner)
                    owner->ReleaseBuffer(FrameBytes(f.frame));
                link->Transmit(this, f.frame);
            }
        }
    }
}

void Port::ScheduleQueueDrain()
{
    if(queue.drainPending || !owner || !owner->scheduler)
        return;
    uint64_t now = owner->clock ? owner->clock->Now() : 0;
    uint64_t freeAt = link ? link->FreeAt(this) : now;
    uint64_t delay = freeAt > now ? freeAt - now : 0;
    queue.drainPending = true;
    owner->scheduler->ScheduleAfter(delay,
        std::make_unique<PortQueueEvent>(this));
}

void Port::DrainQueue()
{
    queue.drainPending = false;
    if(!link)
        return;
    while(true)
    {
        int picked = PickQueue();
        if(picked < 0)
        {
            const uint64_t dnow = owner && owner->clock ? owner->clock->Now() : 0;
            uint64_t next = 0;
            for(std::size_t i = 0; i < queue.list.size() && i < 8; ++i)
                if(!queue.list[i].frames.empty() && pfc.pausedUntil[i] > dnow &&
                   (next == 0 || pfc.pausedUntil[i] < next))
                    next = pfc.pausedUntil[i];
            if(next > dnow && owner && owner->scheduler && !queue.drainPending)
            {
                queue.drainPending = true;
                owner->scheduler->ScheduleAfter(next - dnow,
                    std::make_unique<PortQueueEvent>(this));
            }
            break;
        }
        uint64_t now = owner && owner->clock ? owner->clock->Now() : 0;
        uint64_t freeAt = link->FreeAt(this);
        if(freeAt > now)
        {
            ScheduleQueueDrain();
            return;
        }
        PortQueue &pq = queue.list[std::size_t(picked)];
        QueuedFrame item = pq.frames.front();
        pq.frames.pop_front();
        std::size_t bytes = FrameBytes(item.frame);
        pq.bytes = pq.bytes >= bytes ? pq.bytes - bytes : 0;
        if(owner)
            owner->ReleaseBuffer(bytes);
        uint64_t delay = now >= item.enqueuedAt ? now - item.enqueuedAt : 0;
        pq.delaySum += delay;
        ++pq.served;
        if(delay > pq.delayMax)
            pq.delayMax = delay;
        link->Transmit(this, item.frame);
        if(queue.sched != 0)
        {
            queue.wrrCredit -= (long long)bytes;
            if(queue.wrrCredit <= 0)
            {
                queue.wrrCredit = 0;
                queue.wrrCursor = uint8_t((std::size_t(picked) + 1) % queue.list.size());
            }
        }
    }
    for(PortQueue &pq : queue.list)
        pq.avgBytes = 0.0;
}

void Port::SetPortDown(bool down)
{
    if(fault.down == down)
        return;
    fault.down = down;
    if(!owner)
        return;
    if(down)
        owner->OnLinkDown(this);
    else
        owner->OnLinkUp(this);
}

void Port::SetDeviceDown(bool down)
{
    if(fault.deviceDown == down)
        return;
    fault.deviceDown = down;
    if(!owner)
        return;
    if(down)
        owner->OnLinkDown(this);
    else
        owner->OnLinkUp(this);
}

void Port::StartMtbf(double mtbfSec, uint64_t mttr, bool deviceWide)
{
    fault.mtbfSeconds = mtbfSec;
    fault.mttrTicks = mttr;
    fault.deviceWide = deviceWide;
    ++fault.gen;
    if(mtbfSec <= 0.0 || !owner || !owner->scheduler)
        return;
    std::uniform_real_distribution<double> u(0.0, 1.0);
    double draw = u(fault.rng);
    double secs = -mtbfSec * std::log(1.0 - draw);
    uint64_t ticks = uint64_t(secs * double(kSecond));
    if(ticks < 1)
        ticks = 1;
    owner->scheduler->ScheduleAfter(ticks,
        std::make_unique<FaultFailEvent>(this, fault.gen));
}

void Port::OnFaultFail(uint64_t gen)
{
    if(gen != fault.gen || fault.mtbfSeconds <= 0.0)
        return;
    ++fault.random;
    if(fault.deviceWide)
        SetDeviceDown(true);
    else
        SetPortDown(true);
    if(fault.mttrTicks > 0 && owner && owner->scheduler)
        owner->scheduler->ScheduleAfter(fault.mttrTicks,
            std::make_unique<FaultRecoverEvent>(this, gen));
}

void Port::OnFaultRecover(uint64_t gen)
{
    if(gen != fault.gen)
        return;
    ++fault.recovered;
    if(fault.deviceWide)
        SetDeviceDown(false);
    else
        SetPortDown(false);
    if(!owner || !owner->scheduler || fault.mtbfSeconds <= 0.0)
        return;
    std::uniform_real_distribution<double> u(0.0, 1.0);
    double draw = u(fault.rng);
    double secs = -fault.mtbfSeconds * std::log(1.0 - draw);
    uint64_t ticks = uint64_t(secs * double(kSecond));
    if(ticks < 1)
        ticks = 1;
    owner->scheduler->ScheduleAfter(ticks,
        std::make_unique<FaultFailEvent>(this, gen));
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
