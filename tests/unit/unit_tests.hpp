#pragma once
// Shared harness and helpers for the unit test translation units (the single
// 5.6k-line unit_tests.cpp was split by topic during the 0.2.0 refactor).
#include "app/LineEditor.hpp"
#include "core/ARP.hpp"
#include "core/Aes.hpp"
#include "core/Ber.hpp"
#include "core/BgpMessage.hpp"
#include "core/ByteIO.hpp"
#include "core/Checksum.hpp"
#include "core/Dhcp6Message.hpp"
#include "core/Dhcp6Relay.hpp"
#include "core/DhcpMessage.hpp"
#include "core/DnsMessage.hpp"
#include "core/EthernetFrame.hpp"
#include "core/PfcFrame.hpp"
#include "core/ByteIO.hpp"
#include "core/Hmac.hpp"
#include "core/IcmpMessage.hpp"
#include "core/Icmpv6Message.hpp"
#include "core/IgmpMessage.hpp"
#include "core/IpPacket.hpp"
#include "core/IpsecAh.hpp"
#include "core/Ipv4.hpp"
#include "core/Ipv4Subnet.hpp"
#include "core/Ipv6.hpp"
#include "core/Ipv6Packet.hpp"
#include "core/Ipv6Subnet.hpp"
#include "core/Ipv6Fragment.hpp"
#include "core/LacpPacket.hpp"
#include "core/Lldp.hpp"
#include "core/Mac.hpp"
#include "core/Md5.hpp"
#include "core/Ospf6Packet.hpp"
#include "core/OspfPacket.hpp"
#include "core/Pim6Message.hpp"
#include "core/PimMessage.hpp"
#include "core/RipMessage.hpp"
#include "core/RouterAdvert.hpp"
#include "core/Sha.hpp"
#include "core/SnmpMessage.hpp"
#include "core/SnmpV3Message.hpp"
#include "core/TcpSegment.hpp"
#include "core/TimeUnits.hpp"
#include "core/UdpDatagram.hpp"
#include "core/Vrrp6Packet.hpp"
#include "core/VrrpPacket.hpp"
#include "device/EndDevice.hpp"
#include "device/Port.hpp"
#include "device/Router.hpp"
#include "device/StpBpdu.hpp"
#include "device/Switch.hpp"
#include "device/router/PimRpUtil.hpp"
#include "engine/Engine.hpp"
#include "engine/Event.hpp"
#include "engine/EventPool.hpp"
#include "engine/Pcap.hpp"
#include "link/Link.hpp"
#include "netstack/TcpConnection.hpp"
#include "topo/CommandRunner.hpp"
#include "topo/TopoCommand.hpp"
#include "topo/CommandCatalog.hpp"
#include "topo/ExperimentSpec.hpp"
#include "topo/Export.hpp"
#include "topo/JsonConfig.hpp"
#include "topo/Lint.hpp"
#include "topo/Scaffold.hpp"
#include "topo/Topology.hpp"
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <functional>
#include <iostream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <set>
#include <utility>
#include <vector>
inline int g_pass = 0;
inline int g_fail = 0;
inline void check(bool cond, const char *expr, const char *file, int line) {
  if (cond) {
    ++g_pass;
  } else {
    ++g_fail;
    std::fprintf(stderr, "FAIL %s:%d  %s\n", file, line, expr);
  }
}
#define CHECK(x) check((x), #x, __FILE__, __LINE__)

#include "device/router/PimNbrUtil.hpp"
#include <filesystem>
#include <random>
    inline std::string TmpPath(const char *name) {
  return (std::filesystem::temp_directory_path() / name).string();
}
struct ChainEvent : Event {
  void Execute(Engine &en) override {
    en.ScheduleAfter(1, std::make_unique<ChainEvent>());
    en.ScheduleAfter(1, std::make_unique<ChainEvent>());
  }
  const char *Name() const override { return "chain"; }
};
struct CountEvent : Event {
  int *counter;
  explicit CountEvent(int *c) : counter(c) {}
  void Execute(Engine &) override { ++*counter; }
  const char *Name() const override { return "count"; }
};
inline std::string Capture(const std::function<void()> &fn) {
  std::ostringstream ss;
  std::streambuf *old = std::cout.rdbuf(ss.rdbuf());
  try {
    fn();
  } catch (...) {
    std::cout.rdbuf(old);
    throw;
  }
  std::cout.rdbuf(old);
  return ss.str();
}
struct SegEvent : Event {
  TcpConnection *dst;
  TcpSegment seg;
  Ipv4 src;
  SegEvent(TcpConnection *d, const TcpSegment &s, const Ipv4 &ip)
      : dst(d), seg(s), src(ip) {}
  void Execute(Engine &) override { dst->OnSegment(seg, src); }
  const char *Name() const override { return "tcp-wire"; }
};
struct Wire {
  Engine *engine;
  TcpConnection *a;
  TcpConnection *b;
  bool dropA = false;
  Wire(Engine *e, TcpConnection *A, TcpConnection *B) : engine(e), a(A), b(B) {
    a->out = [this](const TcpSegment &s) {
      if (dropA) {
        dropA = false;
        return;
      }
      engine->ScheduleAfter(1, std::make_unique<SegEvent>(b, s, a->localIp));
    };
    b->out = [this](const TcpSegment &s) {
      engine->ScheduleAfter(1, std::make_unique<SegEvent>(a, s, b->localIp));
    };
  }
};

struct AqmResult {
  uint64_t drops = 0;
  uint64_t marks = 0;
  uint64_t redDrops = 0;
};

inline AqmResult RunAqmBurst(int sends, uint8_t dscp, uint8_t ecn, double avg,
                             uint8_t mgmt, bool ecnProb,
                             const Port::QueueRedProfile &red,
                             const std::map<uint8_t, Port::QueueRedProfile> &wred) {
  Engine e;
  Topology t;
  t.AddEndDevice("A");
  t.AddEndDevice("B");
  t.AddPort("A", Mac("02:00:00:00:41:01"));
  t.AddPort("B", Mac("02:00:00:00:41:02"));
  t.Connect("A", 0, "B", 0, Seconds(1));
  t.SetEngine(&e);
  Port *pa = t.FindPort("A", 0);
  pa->SetPortQueue(true, 10000, 0, 0);
  Port::PortQueue &pq0 = pa->queue.list[0];
  pq0.mgmt = mgmt;
  pq0.ecnProb = ecnProb;
  pq0.red = red;
  pq0.wred = wred;
  pq0.avgBytes = avg;
  for (int i = 0; i < sends; ++i) {
    IpPacket ip(Ipv4("10.41.0.1"), Ipv4("10.41.0.2"), IpPacket::kUdp,
                std::vector<uint8_t>(20, 0));
    ip.dscp = dscp;
    ip.ecn = ecn;
    pa->Send(std::make_shared<const EthernetFrame>(
        Mac("02:00:00:00:41:02"), Mac("02:00:00:00:41:01"),
        EthernetFrame::kIPv4, ip.ToBytes()));
  }
  AqmResult r;
  r.drops = pa->queue.list[0].drops;
  r.marks = pa->queue.list[0].ecnMarks;
  r.redDrops = pa->queue.list[0].redDrops;
  return r;
}

inline uint64_t ExtractPingTime(const std::string &out) {
  std::size_t pos = out.find("time=");
  if (pos == std::string::npos)
    return 0;
  return std::stoull(out.substr(pos + 5));
}

struct FragmentSink : Device {
  FramePtr last;
  void OnFrame(Port *, const FramePtr &frame) override { last = frame; }
  bool ReassembleIpv6() const override { return true; }
};

inline std::string Md5Hex(const std::vector<uint8_t> &data) {
  std::array<uint8_t, 16> d = Md5(data);
  static const char *hex = "0123456789abcdef";
  std::string out;
  for (uint8_t b : d) {
    out.push_back(hex[b >> 4]);
    out.push_back(hex[b & 0x0f]);
  }
  return out;
}

inline std::vector<uint8_t> TcpTsOpt(uint32_t val, uint32_t ecr) {
  std::vector<uint8_t> o{8, 10};
  for (int i = 3; i >= 0; --i)
    o.push_back(uint8_t(val >> (8 * i)));
  for (int i = 3; i >= 0; --i)
    o.push_back(uint8_t(ecr >> (8 * i)));
  return o;
}

void RunCoreTests();
void RunEngineTests();
void RunHardwareTests();
void RunRoutingTests();
void RunNetstackTests();
