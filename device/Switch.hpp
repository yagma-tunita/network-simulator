#pragma once

#include "../core/Mac.hpp"
#include "../core/Ipv4.hpp"
#include "../core/Ipv6.hpp"
#include "../core/TimeUnits.hpp"
#include "Device.hpp"
#include <unordered_map>
#include <map>
#include <set>
#include <utility>
#include <cstdint>
#include <cstddef>

struct ARP;
struct IpPacket;
struct Ipv6Packet;


struct Switch : Device
{
    struct Entry
    {
        Port*    port = nullptr;
        uint64_t lastSeen = 0;
    };

    struct MacTableKeyHash
    {
        std::size_t operator()(
            const std::pair<uint16_t, Mac> &key) const
        {
            std::size_t h = key.first;
            for(uint8_t b : key.second.bytes)
                h = (h ^ b) * 16777619u;
            return h;
        }
    };

    static constexpr uint64_t kAgingTimeout = Seconds(300);
    static constexpr uint64_t kSweepInterval = Seconds(50);
    static constexpr uint64_t kForwardDelay = Seconds(15);
    static constexpr uint64_t kHello = Seconds(2);
    static constexpr uint64_t kMaxAge = Seconds(20);

    std::unordered_map<std::pair<uint16_t, Mac>, Entry, MacTableKeyHash>
        macTable;
    uint64_t lastSweep = 0;

    bool stpEnabled = false;
    bool rstp = false;
    bool stpTopologyChange = false;
    uint64_t stpTcUntil = 0;
    bool stpBridgeMacSet = false;
    Mac stpBridgeMac;
    uint16_t stpBridgePriority = 32768;
    uint16_t stpRootPriority = 32768;
    Mac stpRootMac;
    uint32_t stpRootCost = 0;
    int stpRootPort = -1;
    uint64_t lacpGen = 0;
    Port *spanSource = nullptr;
    Port *spanDest = nullptr;

    struct DhcpBinding
    {
        Mac mac;
        Ipv4 ip;
        Port *port = nullptr;
        uint64_t expires = 0;
    };

    bool dhcpSnooping = false;
    bool arpInspection = false;
    bool igmpSnooping = false;
    bool mldSnooping = false;
    uint64_t bufferBytes = 0;
    uint64_t bufferUsed = 0;
    uint64_t fabricDelay = 0;
    double fabricSpeedup = 0.0;
    uint64_t fabricBusyUntil = 0;
    std::map<Port*, bool> dhcpTrusted;
    std::map<Ipv4, DhcpBinding> dhcpBindings;
    std::map<Mac, Port*> dhcpClientPorts;
    std::map<std::pair<uint16_t, Ipv4>, std::set<Port*>> igmpMembers;
    std::map<Ipv6, std::set<Port*>> mldMembers;

    void OnFrame(Port* port, const FramePtr &frame) override;
    bool TryReserveBuffer(uint64_t bytes) override;
    void ReleaseBuffer(uint64_t bytes) override;
    void SetSpan(Port *source, Port *dest)
    {
        spanSource = source;
        spanDest = dest;
    }
    void OnLinkUp(Port* port) override;
    void OnLinkDown(Port* port) override;
    void Emit(Port* out, uint16_t vid, const FramePtr &frame);
    void EmitNow(Port* out, uint16_t vid, const FramePtr &frame);
    void Flood(Port* except, uint16_t vlan, const FramePtr &frame);
    void AgeOut(uint64_t now);

    void SetStpEnabled(bool on);
    void SetStpRapid(bool rapid);
    void SetBridgePriority(uint16_t prio);
    void HandleBpdu(Port* port, const EthernetFrame &frame);
    void RecomputeStp();
    void SendBpdus();
    void SendBpdu(Port* port);
    void ScheduleHello();
    void OnStpHello();
    uint16_t StpPortId(Port* port) const;
    Mac ComputeBridgeMac() const;
    void ScheduleStp(std::size_t idx, int phase);
    void OnStpTimer(std::size_t idx, int phase);
    void ScheduleRstpFallback(std::size_t idx);
    void OnRstpFallback(std::size_t idx);
    void MarkTopologyChange();
    void PrintStp() const;

    void StartLacp();
    void LacpTick(uint64_t gen);
    void SendLacp(Port *port);
    void HandleLacp(Port *port, const EthernetFrame &frame);
    Port *LacpSelect(uint16_t key, const Mac &hash, Port *except = nullptr);
    bool HasLacpMembers() const;

    bool ProcessDhcpSnooping(Port *port, const FramePtr &frame);
    bool ArpInspectionAllows(Port *port, const ARP &msg);
    void AgeDhcpBindings(uint64_t now);
    void HandleIgmp(Port *port, uint16_t vlan, const IpPacket &pkt);
    void HandleMld(Port *port, const Ipv6Packet &pkt);
};
