#pragma once

#include "../core/Mac.hpp"
#include "../core/Ipv4.hpp"
#include "../core/Ipv6.hpp"
#include "../core/Ipv4Subnet.hpp"
#include "../core/EthernetFrame.hpp"
#include "StpBpdu.hpp"
#include <cstdint>
#include <array>
#include <map>
#include <set>
#include <random>
#include <vector>
#include <deque>

struct Link;
struct Device;
struct IpPacket;
struct Ipv6Packet;

struct IpFragKey
{
    uint32_t src = 0;
    uint32_t dst = 0;
    uint16_t id = 0;
    uint8_t protocol = 0;

    bool operator<(const IpFragKey &o) const
    {
        if(src != o.src) return src < o.src;
        if(dst != o.dst) return dst < o.dst;
        if(id != o.id) return id < o.id;
        return protocol < o.protocol;
    }
};

struct IpFragBuffer
{
    std::map<uint32_t, std::vector<uint8_t>> chunks;
    uint32_t total = 0;
    bool hasLast = false;
    uint64_t lastSeen = 0;
};

struct Ipv6FragKey
{
    Ipv6 src;
    Ipv6 dst;
    uint32_t id = 0;

    bool operator<(const Ipv6FragKey &o) const
    {
        if(src != o.src) return src < o.src;
        if(dst != o.dst) return dst < o.dst;
        return id < o.id;
    }
};

struct Ipv6FragBuffer
{
    std::map<uint32_t, std::vector<uint8_t>> chunks;
    uint32_t total = 0;
    bool hasLast = false;
    uint64_t lastSeen = 0;
    uint8_t nextHeader = 0;
    uint8_t trafficClass = 0;
    uint32_t flowLabel = 0;
    uint8_t hopLimit = 64;
};

enum class StpPortState
{
    Disabled,
    Blocking,
    Listening,
    Learning,
    Forwarding
};

enum class StpPortRole
{
    None,
    Root,
    Designated,
    Alternate
};

enum class DropReason : uint8_t
{
    None = 0,
    LinkDown,
    Loss,
    Mtu,
    Acl,
    Ttl,
    NoRoute,
    NoEgress,
    ArpPending,
    Fragment,
    Stp,
    Vlan,
    Parse,
    Resource,
    Security,
    Storm,
    Lacp,
    BpduGuard,
    DhcpSnooping,
    Qos,
    PortDown,
    DeviceDown,
    Fcs,
    Count
};

constexpr std::size_t DropReasonCount =
    static_cast<std::size_t>(DropReason::Count);
const char *DropReasonName(DropReason reason);

struct Port
{
    struct StormBucket
    {
        uint32_t pps = 0;
        double tokens = 0;
        uint64_t last = 0;
        uint64_t drops = 0;
    };

    struct PfcState
    {
        bool enabled = false;
        uint8_t prioMask = 0;
        uint32_t xoffBytes = 0;
        uint32_t xonBytes = 0;
        uint64_t pauseTicks = 1000000;
        uint64_t pausedUntil[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };
        bool xoffActive[8] = { false, false, false, false, false, false, false, false };
        uint64_t sent = 0;
        uint64_t received = 0;
    };
    PfcState pfc;
    bool IsPaused(std::size_t prio, uint64_t now) const;
    void SendPfcPause(std::size_t prio, bool xoff);
    struct Counters
    {
        uint64_t rx = 0;
        uint64_t tx = 0;
        uint64_t drop = 0;
        uint64_t dropByReason[DropReasonCount] = {};
    };

    struct Qos
    {
        bool markSet = false;
        uint8_t mark = 0;
        uint32_t pps = 0;
        double tokens = 0;
        uint64_t last = 0;
        uint64_t drops = 0;
        std::map<uint8_t, uint8_t> remark;
        uint32_t shapePps = 0;
        uint64_t shapeDrops = 0;
        std::set<uint8_t> high;
    };

    enum QueueMgmt : uint8_t
    {
        QueueTailDrop = 0,
        QueueRed = 1,
        QueueWred = 2,
        QueueRedGentle = 3,
        QueueWredGentle = 4
    };

    struct QueueRedProfile
    {
        uint32_t minBytes = 0;
        uint32_t maxBytes = 0;
        double maxP = 0.0;
    };

    struct QueuedFrame
    {
        FramePtr frame;
        uint64_t enqueuedAt = 0;
    };

    struct PortQueue
    {
        uint32_t capacity = 0;
        uint32_t capacityBytes = 0;
        uint32_t ecnThreshold = 0;
        bool ecnProb = false;
        uint8_t mgmt = QueueTailDrop;
        QueueRedProfile red;
        std::map<uint8_t, QueueRedProfile> wred;
        double avgBytes = 0.0;
        std::deque<QueuedFrame> frames;
        uint64_t bytes = 0;
        uint64_t drops = 0;
        uint64_t redDrops = 0;
        uint64_t ecnMarks = 0;
        uint64_t maxDepth = 0;
        uint64_t maxBytes = 0;
        uint64_t delaySum = 0;
        uint64_t served = 0;
        uint64_t delayMax = 0;
        std::mt19937 rng{ 0x51ed5eedu };
    };

    struct ClassTable
    {
        std::array<int8_t, 64> dscp;
        std::array<int8_t, 8> pcp;
        bool any = false;
        ClassTable()
        {
            dscp.fill(-1);
            pcp.fill(-1);
        }
        void Clear()
        {
            dscp.fill(-1);
            pcp.fill(-1);
            any = false;
        }
        void Set(uint8_t d, int8_t q)
        {
            dscp[d & 63u] = q;
            any = true;
        }
        void SetPcp(uint8_t p, int8_t q)
        {
            pcp[p & 7u] = q;
            any = true;
        }
        bool Empty() const { return !any; }
    };

    struct QueueSet
    {
        bool enabled = false;
        std::vector<PortQueue> list;
        uint8_t sched = 0;
        std::vector<uint32_t> weights;
        uint8_t wrrCursor = 0;
        long long wrrCredit = 0;
        ClassTable classes;
        bool drainPending = false;
    };

    struct Stp
    {
        uint32_t cost = 19;
        StpPortState state = StpPortState::Forwarding;
        StpPortRole role = StpPortRole::None;
        bool portFast = false;
        bool bpduGuard = false;
        bool errDisabled = false;
        uint64_t bpduGuardCount = 0;
        bool hasBest = false;
        StpBpdu best;
        uint64_t bestAt = 0;
        bool proposal = false;
        bool agreement = false;
        bool fallbackPending = false;
    };

    struct Security
    {
        bool enabled = false;
        uint32_t max = 0;
        bool shutdownAction = true;
        bool shutdown = false;
        uint64_t violations = 0;
        std::set<Mac> macs;
    };

    struct Storm
    {
        StormBucket broadcast;
        StormBucket multicast;
    };

    struct Lacp
    {
        bool member = false;
        uint16_t key = 0;
        bool active = true;
        bool synced = false;
        bool seen = false;
        uint64_t lastRx = 0;
        uint16_t partnerKey = 0;
        uint16_t partnerPort = 0;
        Mac partnerSystem;
        uint8_t partnerState = 0;
    };

    struct Fault
    {
        bool down = false;
        bool deviceDown = false;
        double mtbfSeconds = 0.0;
        uint64_t mttrTicks = 0;
        bool deviceWide = false;
        std::mt19937 rng{ 0x1234abcdu };
        uint64_t gen = 0;
        uint64_t injected = 0;
        uint64_t random = 0;
        uint64_t recovered = 0;
    };

    static constexpr std::size_t kMaxFragBuffers = 64;

    Mac mac;
    uint16_t vlan = 0;
    bool tagged = false;
    bool hasIp = false;
    Ipv4 ip;
    Ipv4Subnet subnet;
    bool hasIp6 = false;
    Ipv6 ip6;
    uint8_t prefix6 = 64;
    bool slaac = false;
    uint64_t nicRateBps = 0;

    Counters counters;
    Qos qos;
    QueueSet queue;
    Stp stp;
    Security security;
    Storm storm;
    Lacp lacp;
    Fault fault;

    void CountDrop(DropReason reason)
    {
        ++counters.drop;
        ++counters.dropByReason[static_cast<std::size_t>(reason)];
    }

    Link *link = nullptr;
    Device *owner = nullptr;
    std::map<IpFragKey, IpFragBuffer> ipFragments;
    std::map<Ipv6FragKey, Ipv6FragBuffer> ip6Fragments;

    void Send(const FramePtr &frame);
    void Receive(FramePtr frame);
    bool HandleIpFragment(FramePtr &frame, const IpPacket &pkt);
    bool HandleIpv6Fragment(FramePtr &frame, const Ipv6Packet &pkt);

    void SetIp(Ipv4 newip, uint8_t prefix);
    void SetPortDown(bool down);
    void SetDeviceDown(bool down);
    void StartMtbf(double mtbfSec, uint64_t mttrTicks, bool deviceWide = false);
    void OnFaultFail(uint64_t gen);
    void OnFaultRecover(uint64_t gen);
    void SetPortQueue(bool on, uint32_t capacityPackets = 0,
                      uint32_t capacityBytes = 0, uint32_t ecnThreshold = 0);
    PortQueue &EnsureQueue(std::size_t index);
    void ConfigurePortQueue(std::size_t index, uint32_t capacityPackets,
                            uint32_t capacityBytes, uint32_t ecnThreshold,
                            uint8_t mgmt, bool ecnProb);
    void SetQueueSched(uint8_t sched, const std::vector<uint32_t> &weights);
    std::size_t QueueClassIndex(const FramePtr &frame, uint8_t &dscp) const;
    int PickQueue();
    void ScheduleQueueDrain();
    void DrainQueue();
    void Attach(Link *l);

    Port() = default;
    Port(Mac mac, Device *owner, Ipv4 newip, uint8_t prefix, Link *l);
};
