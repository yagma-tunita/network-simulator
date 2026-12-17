#pragma once

#include <vector>
#include <string>
#include <cstdint>
#include "../core/EthernetFrame.hpp"

struct Port;
struct Clock;
struct Scheduler;
struct IpPacket;
struct UdpDatagram;
struct SnmpMessage;
struct Ipv6;

struct Device
{
    struct LldpNeighbor
    {
        Port *port = nullptr;
        Mac chassis;
        std::string portId;
        uint64_t expires = 0;
    };

    std::vector<Port*> portList;
    Clock *clock = nullptr;
    Scheduler *scheduler = nullptr;
    bool lldpEnabled = false;
    uint64_t lldpGen = 0;
    std::vector<LldpNeighbor> lldpNeighbors;
    bool snmpEnabled = false;
    std::string snmpCommunity;
    std::string snmpName;
    std::string snmpContact;
    std::string snmpLocation;
    bool snmpV3Enabled = false;
    std::string snmpV3User;
    std::string snmpV3Auth;
    std::string snmpV3Pass;
    bool snmpV3Priv = false;
    uint64_t snmpV3Salt = 1;
    std::vector<uint8_t> snmpV3EngineId;
    int32_t snmpV3Boots = 1;
    uint64_t snmpV3Start = 0;

    Device() = default;
    Device(const Device &) = delete;
    Device &operator=(const Device &) = delete;

    virtual void AddPort(Port *p);
    virtual void SetClock(Clock *c);
    void SetScheduler(Scheduler *s);
    void SetLldp(bool on);
    void LldpTick(uint64_t gen);
    void SendLldp(Port *port);
    bool HandleLldp(Port *port, const FramePtr &frame);
    bool HandleSnmp(Port *port, const FramePtr &frame);
    bool HandleSnmpV3(Port *port, const FramePtr &frame, const IpPacket &ip,
                      const UdpDatagram &udp);
    void SnmpProcessPdu(const SnmpMessage &req, SnmpMessage &resp);

    virtual void OnLinkUp(Port *) {}
    virtual void OnLinkDown(Port *) {}
    virtual bool FragmentIpv6AtEgress() const { return false; }
    virtual uint64_t EgressRateLimit() const { return 0; }
    virtual bool TryReserveBuffer(uint64_t) { return true; }
    virtual void ReleaseBuffer(uint64_t) {}
    virtual bool ReassembleIpv6() const { return false; }
    virtual uint16_t PathMtuIpv6(const Ipv6 &) const { return 0; }

    virtual void OnFrame(Port *port, const FramePtr &frame) = 0;
    virtual ~Device() = default;
};
