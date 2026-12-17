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
#include "engine/Pcap.hpp"
#include "link/Link.hpp"
#include "netstack/TcpConnection.hpp"
#include "topo/CommandRunner.hpp"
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
static int g_pass = 0;
static int g_fail = 0;
static void check(bool cond, const char *expr, const char *file, int line) {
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
    static std::string TmpPath(const char *name) {
  return (std::filesystem::temp_directory_path() / name).string();
}
namespace {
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
std::string Capture(const std::function<void()> &fn) {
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
} // namespace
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
static void TestIpv4() {
  Ipv4 a;
  CHECK(Ipv4::TryParse("192.168.1.1", a));
  CHECK(a.ToString() == "192.168.1.1");
  CHECK(a == Ipv4(192, 168, 1, 1));
  CHECK(!Ipv4::TryParse("256.0.0.1", a));
  CHECK(!Ipv4::TryParse("1.2.3", a));
  CHECK(!Ipv4::TryParse("1.2.3.4.5", a));
  CHECK(!Ipv4::TryParse("1.2.3.a", a));
  CHECK(!Ipv4::TryParse("", a));
  CHECK(Ipv4::Any() == Ipv4(0, 0, 0, 0));
  CHECK(Ipv4::Broadcast() == Ipv4(255, 255, 255, 255));
}
static void TestSubnet() {
  Ipv4Subnet s("192.168.1.0/24");
  CHECK(s.prefix == 24);
  CHECK(s.Contains(Ipv4("192.168.1.1")));
  CHECK(s.Contains(Ipv4("192.168.1.254")));
  CHECK(!s.Contains(Ipv4("192.168.2.1")));
  CHECK(s.Mask() == Ipv4("255.255.255.0"));
  CHECK(s.Broadcast() == Ipv4("192.168.1.255"));
  Ipv4Subnet z("0.0.0.0/0");
  CHECK(z.Contains(Ipv4("8.8.8.8")));
  Ipv4Subnet h("10.0.0.5/32");
  CHECK(h.network == Ipv4("10.0.0.5"));
  CHECK(h.Contains(Ipv4("10.0.0.5")));
  CHECK(!h.Contains(Ipv4("10.0.0.6")));
  Ipv4Subnet bad;
  CHECK(!Ipv4Subnet::TryParse("10.0.0.0/33", bad));
  CHECK(!Ipv4Subnet::TryParse("10.0.0.0", bad));
}
static void TestMac() {
  Mac m;
  CHECK(Mac::TryParse("aa:bb:cc:dd:ee:ff", m));
  CHECK(m.ToString() == "aa:bb:cc:dd:ee:ff");
  Mac n;
  CHECK(Mac::TryParse("AA-BB-CC-DD-EE-FF", n));
  CHECK(n == m);
  CHECK(!Mac::TryParse("aa:bb:cc:dd:ee", m));
  CHECK(!Mac::TryParse("gg:bb:cc:dd:ee:ff", m));
  CHECK(Mac::Broadcast().IsGroup());
  CHECK(!m.IsGroup());
  CHECK(m != Mac::Broadcast());
}
static void TestArp() {
  ARP req = ARP::MakeRequest(Ipv4("192.168.1.1"), Mac("aa:aa:aa:aa:aa:01"),
                             Ipv4("192.168.1.2"));
  std::vector<uint8_t> b = req.ToBytes();
  CHECK(b.size() == 28);
  ARP out;
  CHECK(ARP::TryFromBytes(b, out));
  CHECK(out == req);
  CHECK(out.IsRequest());
  std::vector<uint8_t> shortBuf(b.begin(), b.begin() + 27);
  CHECK(!ARP::TryFromBytes(shortBuf, out));
  b[1] = 0x02;
  CHECK(!ARP::TryFromBytes(b, out));
}
static void TestArpExtra() {
  ARP req = ARP::MakeRequest(Ipv4("10.0.0.1"), Mac("aa:aa:aa:aa:aa:01"),
                             Ipv4("10.0.0.2"));
  CHECK(req.ToString().find("request") != std::string::npos);
  ARP rep = ARP::MakeReply(Ipv4("10.0.0.2"), Mac("aa:aa:aa:aa:aa:02"),
                           Ipv4("10.0.0.1"), Mac("aa:aa:aa:aa:aa:01"));
  CHECK(rep.IsReply());
  CHECK(!rep.IsRequest());
  CHECK(rep.ToString().find("reply") != std::string::npos);
  ARP unknown(9, Mac("aa:aa:aa:aa:aa:03"), Ipv4("10.0.0.3"), Mac::Zero(),
              Ipv4("10.0.0.4"));
  CHECK(unknown.ToString().find("unknown(9)") != std::string::npos);
  std::vector<uint8_t> b = req.ToBytes();
  b.push_back(0xEE);
  ARP out;
  CHECK(ARP::TryFromBytes(b, out));
  CHECK(out == req);
  CHECK(!(out == rep));
  b[2] = 0x86;
  CHECK(!ARP::TryFromBytes(b, out));
  b = req.ToBytes();
  b[4] = 5;
  CHECK(!ARP::TryFromBytes(b, out));
  b[4] = 6;
  b[5] = 3;
  CHECK(!ARP::TryFromBytes(b, out));
}
static void TestIpPacket() {
  std::vector<uint8_t> data{1, 2, 3, 4, 5};
  IpPacket p(Ipv4("10.0.0.1"), Ipv4("10.0.0.2"), IpPacket::kIcmp, data);
  std::vector<uint8_t> b = p.ToBytes();
  CHECK(b.size() == IpPacket::kHeaderSize + data.size());
  IpPacket out;
  CHECK(IpPacket::TryFromBytes(b, out));
  CHECK(out == p);
  IpPacket q(Ipv4("10.0.0.1"), Ipv4("10.0.0.2"), IpPacket::kUdp, data);
  q.dscp = 46;
  q.ecn = 2;
  b = q.ToBytes();
  CHECK(IpPacket::TryFromBytes(b, out));
  CHECK(out.dscp == 46);
  CHECK(out.ecn == 2);
  IpPacket f(Ipv4("10.0.0.1"), Ipv4("10.0.0.2"), IpPacket::kUdp,
             std::vector<uint8_t>(24, 0xAB));
  f.identification = 0x1234;
  f.dontFragment = true;
  f.moreFragments = true;
  f.fragmentOffset = 185;
  std::vector<uint8_t> fb = f.ToBytes();
  IpPacket fo;
  CHECK(IpPacket::TryFromBytes(fb, fo));
  CHECK(fo == f);
  CHECK(fo.IsFragment());
  CHECK(fo.dontFragment);
  CHECK(fo.moreFragments);
  CHECK(fo.fragmentOffset == 185);
  f.moreFragments = false;
  f.fragmentOffset = 0;
  fb = f.ToBytes();
  CHECK(IpPacket::TryFromBytes(fb, fo));
  CHECK(fo == f);
  CHECK(!fo.IsFragment());
  CHECK(!IpPacket::TryFromBytes(std::vector<uint8_t>(10, 0), out));
  std::vector<uint8_t> bad = b;
  bad[0] = 0x44;
  CHECK(!IpPacket::TryFromBytes(bad, out));
  std::vector<uint8_t> badck = b;
  badck[8] ^= 0x01;
  CHECK(!IpPacket::TryFromBytes(badck, out));
  std::vector<uint8_t> trunc(b.begin(), b.begin() + 12);
  CHECK(!IpPacket::TryFromBytes(trunc, out));
  IpPacket t;
  t.ttl = 1;
  t.DecTtl();
  CHECK(t.ttl == 0);
  t.DecTtl();
  CHECK(t.ttl == 0);
}
static void TestIcmp() {
  IcmpMessage m;
  m.type = IcmpMessage::kEchoRequest;
  m.id = 0x1234;
  m.seq = 7;
  m.payload = {9, 8, 7};
  std::vector<uint8_t> b = m.ToBytes();
  IcmpMessage out;
  CHECK(IcmpMessage::TryFromBytes(b, out));
  CHECK(out == m);
  CHECK(!IcmpMessage::TryFromBytes(std::vector<uint8_t>(7, 0), out));
  IcmpMessage pm;
  pm.type = IcmpMessage::kDestUnreachable;
  pm.code = IcmpMessage::kFragNeeded;
  pm.nextHopMtu = 576;
  pm.payload = {1, 2, 3, 4};
  b = pm.ToBytes();
  CHECK(IcmpMessage::TryFromBytes(b, out));
  CHECK(out == pm);
  CHECK(out.nextHopMtu == 576);
}
static void TestEthernet() {
  Mac d("01:00:00:00:00:02");
  Mac s("0a:00:00:00:00:01");
  std::vector<uint8_t> pl{1, 2, 3, 4};
  EthernetFrame f(d, s, EthernetFrame::kIPv4, pl);
  std::vector<uint8_t> plain = f.ToBytes();
  CHECK(plain.size() == 14 + pl.size());
  CHECK(plain[12] == 0x08 && plain[13] == 0x00);
  EthernetFrame r;
  CHECK(EthernetFrame::TryFromBytes(plain, r));
  CHECK(r == f);
  CHECK(!r.HasVlan());
  EthernetFrame t = f.WithVlan(100, 5, true);
  std::vector<uint8_t> tagged = t.ToBytes();
  CHECK(tagged.size() == 18 + pl.size());
  CHECK(tagged[12] == 0x81 && tagged[13] == 0x00);
  CHECK(tagged[16] == 0x08 && tagged[17] == 0x00);
  EthernetFrame rt;
  CHECK(EthernetFrame::TryFromBytes(tagged, rt));
  CHECK(rt == t);
  CHECK(rt.HasVlan());
  CHECK(rt.VlanId() == 100);
  CHECK(rt.vlanPcp == 5);
  CHECK(rt.vlanDei);
  CHECK(rt.Tci() == t.Tci());
  EthernetFrame u = rt.WithoutVlan();
  CHECK(!u.HasVlan());
  CHECK(!EthernetFrame::TryFromBytes(std::vector<uint8_t>(13, 0), r));
  std::vector<uint8_t> shortTagged(tagged.begin(), tagged.begin() + 17);
  CHECK(!EthernetFrame::TryFromBytes(shortTagged, rt));
  CHECK(!f.IsBroadcast());
  EthernetFrame bcast(Mac::Broadcast(), s, EthernetFrame::kARP, {});
  CHECK(bcast.IsBroadcast());
  CHECK(f.ToString().find("bytes") != std::string::npos);
  CHECK(t.ToString().find("vlan=100") != std::string::npos);
  CHECK(!EthernetFrame::TryFromBytes(nullptr, 0, r));
  std::vector<uint8_t> tag16(tagged.begin(), tagged.begin() + 16);
  CHECK(!EthernetFrame::TryFromBytes(tag16, rt));
  std::vector<uint8_t> tag18(tagged.begin(), tagged.begin() + 18);
  CHECK(EthernetFrame::TryFromBytes(tag18, rt));
  CHECK(rt.payload.empty());
  EthernetFrame masked = f.WithVlan(0x1FFF, 9, false);
  CHECK(masked.vlanId == 0x0FFF);
  CHECK(masked.vlanPcp == 1);
  CHECK(!masked.vlanDei);
  EthernetFrame stripped = masked.WithoutVlan();
  CHECK(stripped.vlanId == 0);
  CHECK(stripped.vlanPcp == 0);
  CHECK(!stripped.vlanDei);
  EthernetFrame different = f;
  different.type = EthernetFrame::kARP;
  CHECK(!(different == f));
  different = f;
  different.hasVlanTag = true;
  CHECK(!(different == f));
}
static void TestStpBpdu() {
  StpBpdu b;
  b.version = StpBpdu::kRstpVersion;
  b.flags = StpBpdu::kFlagProposal | StpBpdu::kFlagAgreement |
            (StpBpdu::kRoleDesignated << 2);
  b.rootPriority = 4096;
  b.rootMac = Mac("11:11:11:11:11:01");
  b.rootPathCost = 19;
  b.bridgePriority = 32768;
  b.bridgeMac = Mac("22:22:22:22:22:01");
  b.portId = 2;
  b.messageAge = 0;
  std::vector<uint8_t> raw = b.ToBytes();
  CHECK(raw.size() == StpBpdu::kSize);
  StpBpdu out;
  CHECK(StpBpdu::TryFromBytes(raw, out));
  CHECK(out == b);
  CHECK(out.version == StpBpdu::kRstpVersion);
  CHECK((out.flags & StpBpdu::kFlagProposal) != 0);
  CHECK((out.flags & StpBpdu::kFlagAgreement) != 0);
  CHECK(((out.flags & StpBpdu::kFlagRoleMask) >> 2) ==
        StpBpdu::kRoleDesignated);
  CHECK(!StpBpdu::TryFromBytes(std::vector<uint8_t>(34, 0), out));
  std::vector<uint8_t> bad = raw;
  bad[3] = 0x02;
  CHECK(!StpBpdu::TryFromBytes(bad, out));
}
static void TestTopologyCaps() {
  Topology t;
  for (std::size_t i = 0; i < Topology::kMaxDevices; ++i)
    t.AddEndDevice("D" + std::to_string(i));
  bool threw = false;
  try {
    t.AddEndDevice("overflow");
  } catch (const std::length_error &) {
    threw = true;
  }
  CHECK(threw);
}
static void TestEngineEventCap() {
  Engine e;
  e.maxEvents = 100;
  e.ScheduleAfter(0, std::make_unique<ChainEvent>());
  e.Run();
  CHECK(e.halted);
  CHECK(e.queue.Size() <= 100);
  CHECK(!e.queue.Empty());
}
static void TestIpExtra() {
  Ipv4 a;
  CHECK(Ipv4::TryParse("0.0.0.0", a));
  CHECK(a == Ipv4::Any());
  CHECK(Ipv4::TryParse("255.255.255.255", a));
  CHECK(a == Ipv4::Broadcast());
  CHECK(!Ipv4::TryParse("1.2.3.256", a));
  CHECK(!Ipv4::TryParse("1..2.3", a));
  CHECK(!Ipv4::TryParse("1.2.3.", a));
  bool threw = false;
  try {
    Ipv4Subnet bad(Ipv4("10.0.0.0"), 33);
  } catch (const std::invalid_argument &) {
    threw = true;
  }
  CHECK(threw);
  Ipv4Subnet s;
  CHECK(!Ipv4Subnet::TryParse("10.0.0.0/", s));
  CHECK(!Ipv4Subnet::TryParse("10.0.0.0/abc", s));
  Mac m("aa:bb:cc:dd:ee:ff");
  CHECK(m.ToString() == "aa:bb:cc:dd:ee:ff");
  CHECK(!(m == Mac::Broadcast()));
  CHECK(Mac::Zero() < m);
}
static void TestMessagesExtra() {
  ARP rep = ARP::MakeReply(Ipv4("10.0.0.2"), Mac("aa:aa:aa:aa:aa:02"),
                           Ipv4("10.0.0.1"), Mac("aa:aa:aa:aa:aa:01"));
  CHECK(rep.IsReply());
  CHECK(rep.ToString().find("reply") != std::string::npos);
  std::vector<uint8_t> rb = rep.ToBytes();
  rb[3] = 0x02;
  ARP outArp;
  CHECK(!ARP::TryFromBytes(rb, outArp));
  IpPacket p(Ipv4("1.1.1.1"), Ipv4("2.2.2.2"), IpPacket::kIcmp, {1, 2});
  CHECK(p.ToString().find("1.1.1.1") != std::string::npos);
  bool threw = false;
  try {
    IpPacket huge(Ipv4::Any(), Ipv4::Any(), 1, std::vector<uint8_t>(65600, 0));
    (void)huge.ToBytes();
  } catch (const std::length_error &) {
    threw = true;
  }
  CHECK(threw);
  IcmpMessage icmp;
  icmp.type = IcmpMessage::kTimeExceeded;
  std::vector<uint8_t> ib = icmp.ToBytes();
  IcmpMessage iout;
  CHECK(IcmpMessage::TryFromBytes(ib, iout));
  CHECK(iout.type == IcmpMessage::kTimeExceeded);
  CHECK(iout.ToString().find("ICMP") != std::string::npos);
  StpBpdu b;
  b.version = StpBpdu::kRstpVersion;
  StpBpdu bout;
  CHECK(StpBpdu::TryFromBytes(b.ToBytes(), bout));
  CHECK(bout.version == StpBpdu::kRstpVersion);
}
static void TestEngineBasics() {
  Engine e;
  int count = 0;
  e.ScheduleAt(Seconds(10), std::make_unique<CountEvent>(&count));
  e.ScheduleAt(Seconds(5), std::make_unique<CountEvent>(&count));
  e.RunUntil(Seconds(5));
  CHECK(count == 1);
  CHECK(e.Now() == Seconds(5));
  e.RunUntil(Seconds(10));
  CHECK(count == 2);
  e.Reset();
  CHECK(e.Now() == 0);
  CHECK(e.queue.Empty());
  int traced = 0;
  e.trace = [&](uint64_t, uint64_t, const char *) { ++traced; };
  e.ScheduleAfter(1, std::make_unique<CountEvent>(&count));
  e.Run();
  CHECK(traced == 1);
  Engine ce;
  int ran = 0;
  ce.ScheduleAt(10, std::make_unique<CountEvent>(&ran));
  std::unique_ptr<CountEvent> cancelledEv = std::make_unique<CountEvent>(&ran);
  CountEvent *cancelled = cancelledEv.get();
  ce.ScheduleAt(50, std::move(cancelledEv));
  cancelled->cancelled = true;
  ce.RunUntil(Seconds(100));
  CHECK(ran == 1);
  CHECK(ce.Now() == 10);
  CHECK(ce.queue.Empty());
  EventQueue raw;
  raw.Reserve(4);
  CHECK(raw.Empty());
  CHECK(raw.Size() == 0);
  CHECK(raw.Pop() == nullptr);
  CHECK(raw.Top() == nullptr);
  Engine ordered;
  std::vector<uint64_t> order;
  ordered.trace = [&](uint64_t, uint64_t seq, const char *) {
    order.push_back(seq);
  };
  int same = 0;
  ordered.ScheduleAt(7, std::make_unique<CountEvent>(&same));
  ordered.ScheduleAt(7, std::make_unique<CountEvent>(&same));
  ordered.ScheduleAt(7, std::make_unique<CountEvent>(&same));
  ordered.Run();
  CHECK(same == 3);
  CHECK(order.size() == 3);
  CHECK(order[0] < order[1] && order[1] < order[2]);
}
static void TestTopologyBuilder() {
  Topology t;
  t.AddEndDevice("A");
  t.AddSwitch("S");
  t.AddRouter("R");
  t.AddPort("A", Mac("aa:aa:aa:aa:aa:01"), Ipv4("10.0.0.1"), 24);
  t.AddPort("S", Mac("11:11:11:11:11:01"));
  t.AddPort("R", Mac("22:22:22:22:22:01"), Ipv4("10.0.0.254"), 24);
  t.Connect("A", 0, "S", 0, 2);
  CHECK(t.FindPort("A", 0) != nullptr);
  bool threw = false;
  try {
    t.FindDevice("nope");
  } catch (const std::invalid_argument &) {
    threw = true;
  }
  CHECK(threw);
  threw = false;
  try {
    t.FindPort("A", 9);
  } catch (const std::out_of_range &) {
    threw = true;
  }
  CHECK(threw);
  threw = false;
  try {
    t.AddEndDevice("A");
  } catch (const std::invalid_argument &) {
    threw = true;
  }
  CHECK(threw);
  t.RenameDevice("A", "HOST");
  CHECK(t.devices.count("HOST") == 1);
  CHECK(t.devices.count("A") == 0);
  t.SetPortIp("HOST", 0, Ipv4("10.0.0.9"), 24);
  CHECK(t.FindPort("HOST", 0)->ip == Ipv4("10.0.0.9"));
  t.Disconnect("HOST", 0);
  CHECK(t.links.empty());
  t.Connect("HOST", 0, "S", 0);
  t.RemovePort("S", 0);
  t.RemoveDevice("HOST");
  CHECK(t.devices.count("HOST") == 0);
  t.AddRoute("R", Ipv4Subnet("192.168.0.0/24"), Ipv4("10.0.0.1"));
  Router *r = dynamic_cast<Router *>(t.FindDevice("R"));
  CHECK(r != nullptr);
  CHECK(r->FindRoute(Ipv4("192.168.0.5")) != nullptr);
  threw = false;
  try {
    t.AddRoute("S", Ipv4Subnet("192.168.1.0/24"), Ipv4("10.0.0.1"));
  } catch (const std::invalid_argument &) {
    threw = true;
  }
  CHECK(threw);
  threw = false;
  try {
    t.RenameDevice("R", "");
  } catch (const std::invalid_argument &) {
    threw = true;
  }
  CHECK(threw);
  threw = false;
  try {
    t.RenameDevice("missing", "X");
  } catch (const std::invalid_argument &) {
    threw = true;
  }
  CHECK(threw);
  threw = false;
  try {
    t.SetPortIp("missing", 0, Ipv4("10.0.0.2"), 24);
  } catch (const std::invalid_argument &) {
    threw = true;
  }
  CHECK(threw);
  threw = false;
  try {
    t.SetPortIp("R", 9, Ipv4("10.0.0.2"), 24);
  } catch (const std::out_of_range &) {
    threw = true;
  }
  CHECK(threw);
  threw = false;
  try {
    t.RemovePort("R", 9);
  } catch (const std::out_of_range &) {
    threw = true;
  }
  CHECK(threw);
  t.Clear();
  CHECK(t.devices.empty());
  CHECK(t.ports.empty());
  CHECK(t.links.empty());
}
static void TestPortQueue() {
  Engine e;
  Topology t;
  t.AddEndDevice("A");
  t.AddEndDevice("B");
  t.AddPort("A", Mac("02:00:00:00:40:01"));
  t.AddPort("B", Mac("02:00:00:00:40:02"));
  t.Connect("A", 0, "B", 0, 1);
  t.SetEngine(&e);
  Port *pa = t.FindPort("A", 0);
  CHECK(pa != nullptr);
  pa->SetPortQueue(true, 2, 0, 0);
  for (int i = 0; i < 3; ++i) {
    EthernetFrame f(Mac("02:00:00:00:40:02"), Mac("02:00:00:00:40:01"),
                    EthernetFrame::kIPv4, std::vector<uint8_t>(20, 0));
    pa->Send(std::make_shared<const EthernetFrame>(f));
  }
  CHECK(pa->queue.list[0].drops == 1);
  CHECK(pa->queue.list[0].maxDepth == 2);
  CHECK(pa->queue.list[0].frames.size() == 2);
  e.RunUntil(Seconds(20));
  CHECK(pa->queue.list[0].frames.empty());
  CHECK(pa->queue.list[0].drops == 1);
  CHECK(pa->queue.list[0].delaySum == 36);
  CHECK(pa->queue.list[0].delayMax == 36);
  pa->SetPortQueue(false, 0, 0, 0);

  auto makeIpFrame = [&]() {
    IpPacket ip(Ipv4("10.40.0.1"), Ipv4("10.40.0.2"), IpPacket::kUdp,
                std::vector<uint8_t>(20, 0));
    ip.ecn = 2;
    return std::make_shared<const EthernetFrame>(
        Mac("02:00:00:00:40:02"), Mac("02:00:00:00:40:01"),
        EthernetFrame::kIPv4, ip.ToBytes());
  };
  uint64_t dropsBefore = pa->queue.list[0].drops;
  pa->SetPortQueue(true, 10, 100, 0);
  pa->Send(makeIpFrame());
  pa->Send(makeIpFrame());
  CHECK(pa->queue.list[0].drops == dropsBefore + 1);
  CHECK(pa->queue.list[0].bytes == 54);
  pa->SetPortQueue(false, 0, 0, 0);

  pa->SetPortQueue(true, 10, 1000, 1);
  pa->Send(makeIpFrame());
  pa->Send(makeIpFrame());
  CHECK(pa->queue.list[0].frames.size() == 2);
  CHECK(pa->queue.list[0].ecnMarks == 1);
  IpPacket marked;
  CHECK(IpPacket::TryFromBytes(pa->queue.list[0].frames.back().frame->payload, marked));
  CHECK(marked.ecn == 3);
  pa->SetPortQueue(false, 0, 0, 0);
  e.RunUntil(Seconds(30));
}

struct AqmResult {
  uint64_t drops = 0;
  uint64_t marks = 0;
  uint64_t redDrops = 0;
};

static AqmResult RunAqmBurst(int sends, uint8_t dscp, uint8_t ecn, double avg,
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

static void TestQueueAqm() {
  Port::QueueRedProfile red{1000, 2000, 1.0};
  std::map<uint8_t, Port::QueueRedProfile> none;
  AqmResult below = RunAqmBurst(10, 0, 0, 0.0, Port::QueueRed, false, red, none);
  CHECK(below.drops == 0);
  AqmResult mid = RunAqmBurst(64, 0, 0, 1500.0, Port::QueueRed, false, red, none);
  CHECK(mid.drops > 0);
  CHECK(mid.drops < 64);
  CHECK(mid.redDrops == mid.drops);
  AqmResult midAgain = RunAqmBurst(64, 0, 0, 1500.0, Port::QueueRed, false, red, none);
  CHECK(midAgain.drops == mid.drops);
  AqmResult above = RunAqmBurst(10, 0, 0, 6000.0, Port::QueueRed, false, red, none);
  CHECK(above.drops == 10);
  AqmResult marked = RunAqmBurst(10, 0, 2, 6000.0, Port::QueueRed, true, red, none);
  CHECK(marked.drops == 0);
  CHECK(marked.marks == 10);
  AqmResult nonEct = RunAqmBurst(10, 0, 0, 6000.0, Port::QueueRed, true, red, none);
  CHECK(nonEct.drops == 10);
  CHECK(nonEct.marks == 0);
  std::map<uint8_t, Port::QueueRedProfile> wred;
  wred[46] = Port::QueueRedProfile{0, 1000, 1.0};
  AqmResult wredDrop = RunAqmBurst(10, 46, 0, 6000.0, Port::QueueWred, false,
                                   Port::QueueRedProfile{}, wred);
  CHECK(wredDrop.drops == 10);
  AqmResult wredPass = RunAqmBurst(10, 0, 0, 6000.0, Port::QueueWred, false,
                                   Port::QueueRedProfile{}, wred);
  CHECK(wredPass.drops == 0);
}

static void TestQueueSched() {
  Engine e;
  Topology t;
  t.AddEndDevice("A");
  t.AddEndDevice("B");
  t.AddPort("A", Mac("02:00:00:00:42:01"));
  t.AddPort("B", Mac("02:00:00:00:42:02"));
  t.Connect("A", 0, "B", 0, 0);
  t.SetEngine(&e);
  Port *pa = t.FindPort("A", 0);
  pa->ConfigurePortQueue(0, 100, 0, 0, Port::QueueTailDrop, false);
  pa->ConfigurePortQueue(1, 100, 0, 0, Port::QueueTailDrop, false);
  pa->queue.classes.Set(46, 1);
  pa->queue.enabled = true;
  auto frame = [](uint8_t dscp) {
    IpPacket ip(Ipv4("10.42.0.1"), Ipv4("10.42.0.2"), IpPacket::kUdp,
                std::vector<uint8_t>(20, 0));
    ip.dscp = dscp;
    return std::make_shared<const EthernetFrame>(
        Mac("02:00:00:00:42:02"), Mac("02:00:00:00:42:01"),
        EthernetFrame::kIPv4, ip.ToBytes());
  };
  pa->Send(frame(0));
  pa->Send(frame(46));
  CHECK(pa->queue.list[0].frames.size() == 1);
  CHECK(pa->queue.list[1].frames.size() == 1);
  CHECK(pa->PickQueue() == 1);
  e.RunUntil(10000);
  CHECK(pa->queue.list[0].frames.empty());
  CHECK(pa->queue.list[1].frames.empty());
  pa->SetQueueSched(1, {1, 3});
  CHECK(pa->queue.sched == 1);
  for (int i = 0; i < 3; ++i) {
    pa->Send(frame(0));
    pa->Send(frame(46));
  }
  CHECK(pa->PickQueue() == 0);
  uint64_t credit = pa->queue.wrrCredit;
  CHECK(credit == 1500);
  e.RunUntil(100000);
  CHECK(pa->queue.list[0].frames.empty());
  CHECK(pa->queue.list[1].frames.empty());
  pa->SetQueueSched(0, {});
  CHECK(pa->queue.sched == 0);
  pa->queue.classes.Clear();
  uint8_t dscpOut = 0;
  CHECK(pa->QueueClassIndex(frame(46), dscpOut) == 0);
  CHECK(dscpOut == 0);
  pa->queue.classes.Set(46, 1);
  CHECK(pa->QueueClassIndex(frame(46), dscpOut) == 1);
  CHECK(dscpOut == 46);
  pa->queue.classes.SetPcp(5, 0);
  CHECK(pa->queue.classes.pcp[5] == 0);
  pa->queue.classes.Clear();
  CHECK(pa->queue.classes.Empty());
}

static void TestFaultModel() {
  Engine e;
  Topology t;
  t.AddEndDevice("A");
  t.AddEndDevice("B");
  t.AddPort("A", Mac("02:00:00:00:45:01"), Ipv4("10.45.0.1"), 24);
  t.AddPort("B", Mac("02:00:00:00:45:02"), Ipv4("10.45.0.2"), 24);
  t.Connect("A", 0, "B", 0, 0);
  t.SetEngine(&e);
  Port *pa = t.FindPort("A", 0);
  EndDevice *a = dynamic_cast<EndDevice *>(t.FindDevice("A"));
  CHECK(pa != nullptr && a != nullptr);
  std::string first = Capture([&]() {
    a->SendPing(Ipv4("10.45.0.2"));
    e.RunUntil(e.Now() + Seconds(5));
  });
  CHECK(first.find("ping reply") != std::string::npos);
  pa->SetPortDown(true);
  CHECK(pa->fault.down);
  std::string down = Capture([&]() {
    a->SendPing(Ipv4("10.45.0.2"));
    e.RunUntil(e.Now() + Seconds(60));
  });
  CHECK(down.find("ping timeout") != std::string::npos);
  CHECK(pa->counters.dropByReason[static_cast<std::size_t>(DropReason::PortDown)] > 0);
  pa->SetPortDown(false);
  std::string up = Capture([&]() {
    a->SendPing(Ipv4("10.45.0.2"));
    e.RunUntil(e.Now() + Seconds(5));
  });
  CHECK(up.find("ping reply") != std::string::npos);
  pa->SetDeviceDown(true);
  CHECK(pa->fault.deviceDown);
  std::string devDown = Capture([&]() {
    a->SendPing(Ipv4("10.45.0.2"));
    e.RunUntil(e.Now() + Seconds(60));
  });
  CHECK(devDown.find("ping timeout") != std::string::npos);
  CHECK(pa->counters.dropByReason[static_cast<std::size_t>(DropReason::DeviceDown)] > 0);
  pa->SetDeviceDown(false);
  pa->StartMtbf(1.0, Seconds(1));
  e.RunUntil(e.Now() + Seconds(30));
  CHECK(pa->fault.random > 0);
  CHECK(pa->fault.recovered > 0);
  pa->StartMtbf(0.0, 0);
  e.RunUntil(e.Now() + Seconds(2));
  pa->SetPortDown(false);
}

static uint64_t ExtractPingTime(const std::string &out) {
  std::size_t pos = out.find("time=");
  if (pos == std::string::npos)
    return 0;
  return std::stoull(out.substr(pos + 5));
}

static void TestSwitchFabric() {
  Engine e;
  Topology t;
  t.AddEndDevice("A");
  t.AddSwitch("SW");
  t.AddEndDevice("B");
  t.AddPort("A", Mac("02:00:00:00:44:01"), Ipv4("10.44.0.1"), 24);
  t.AddPort("SW", Mac("02:00:00:00:44:02"));
  t.AddPort("SW", Mac("02:00:00:00:44:03"));
  t.AddPort("B", Mac("02:00:00:00:44:04"), Ipv4("10.44.0.2"), 24);
  t.Connect("A", 0, "SW", 0, 0);
  t.Connect("SW", 1, "B", 0, 0);
  t.SetEngine(&e);
  EndDevice *a = dynamic_cast<EndDevice *>(t.FindDevice("A"));
  Switch *sw = dynamic_cast<Switch *>(t.FindDevice("SW"));
  CHECK(a != nullptr && sw != nullptr);
  uint64_t base = ExtractPingTime(Capture([&]() {
    a->SendPing(Ipv4("10.44.0.2"));
    e.RunUntil(Seconds(5));
  }));
  CHECK(base > 0);
  sw->fabricDelay = 1000;
  uint64_t delayed = ExtractPingTime(Capture([&]() {
    a->SendPing(Ipv4("10.44.0.2"));
    e.RunUntil(Seconds(5));
  }));
  CHECK(delayed >= base + 2000);
  sw->fabricDelay = 0;
  sw->fabricSpeedup = 0.01;
  uint64_t slow = ExtractPingTime(Capture([&]() {
    a->SendPing(Ipv4("10.44.0.2"));
    e.RunUntil(Seconds(5));
  }));
  CHECK(slow > base);
  sw->fabricSpeedup = 0.0;
  a->SetNicRate(100000000ull);
  uint64_t nic = ExtractPingTime(Capture([&]() {
    a->SendPing(Ipv4("10.44.0.2"));
    e.RunUntil(Seconds(5));
  }));
  CHECK(nic > base);
  a->SetNicRate(0);
}

static void TestUdpFlow() {
  Engine e;
  Topology t;
  t.AddEndDevice("A");
  t.AddEndDevice("B");
  t.AddPort("A", Mac("02:00:00:00:51:01"), Ipv4("10.51.0.1"), 24);
  t.AddPort("B", Mac("02:00:00:00:51:02"), Ipv4("10.51.0.2"), 24);
  t.Connect("A", 0, "B", 0, 1);
  t.SetEngine(&e);
  EndDevice *a = dynamic_cast<EndDevice *>(t.FindDevice("A"));
  EndDevice *b = dynamic_cast<EndDevice *>(t.FindDevice("B"));
  CHECK(a != nullptr && b != nullptr);
  a->SendPing(Ipv4("10.51.0.2"));
  e.RunUntil(Seconds(20));
  b->SetUdpSink(true, 5000);
  a->StartUdpFlow(Ipv4("10.51.0.2"), 5000, 4, 50, 2);
  e.RunUntil(Seconds(60));
  CHECK(a->udpFlowSent == 4);
  CHECK(!a->udpFlowActive);
  CHECK(b->udpSinkPackets == 4);
  CHECK(b->udpSinkBytes == 200);
  a->StartUdpFlow(Ipv4("10.51.0.2"), 5000, 10, 50, 2);
  a->StopUdpFlow();
  CHECK(!a->udpFlowActive);
}

static void TestDropReasons() {
  Port p;
  p.CountDrop(DropReason::Mtu);
  p.CountDrop(DropReason::Mtu);
  p.CountDrop(DropReason::Acl);
  CHECK(p.counters.drop == 3);
  CHECK(p.counters.dropByReason[static_cast<std::size_t>(DropReason::Mtu)] == 2);
  CHECK(p.counters.dropByReason[static_cast<std::size_t>(DropReason::Acl)] == 1);
  CHECK(std::string(DropReasonName(DropReason::Mtu)) == "mtu");
  CHECK(std::string(DropReasonName(DropReason::NoRoute)) == "no-route");
}
static void TestPingEndToEnd() {
  Engine e;
  Topology t;
  t.SetEngine(&e);
  t.AddEndDevice("A");
  t.AddEndDevice("B");
  t.AddPort("A", Mac("aa:aa:aa:aa:aa:01"), Ipv4("10.0.0.1"), 24);
  t.AddPort("B", Mac("aa:aa:aa:aa:aa:02"), Ipv4("10.0.0.2"), 24);
  t.Connect("A", 0, "B", 0);
  EndDevice *a = dynamic_cast<EndDevice *>(t.FindDevice("A"));
  CHECK(a != nullptr);
  std::string out = Capture([&]() {
    a->SendPing(Ipv4("10.0.0.2"));
    e.RunUntil(Seconds(1000));
  });
  CHECK(out.find("ping reply") != std::string::npos);
}
static void TestRouteEndToEnd() {
  Engine e;
  Topology t;
  t.SetEngine(&e);
  t.AddEndDevice("A");
  t.AddEndDevice("B");
  t.AddRouter("R");
  t.AddPort("A", Mac("aa:aa:aa:aa:aa:01"), Ipv4("10.0.0.2"), 24);
  t.AddPort("R", Mac("22:22:22:22:22:01"), Ipv4("10.0.0.254"), 24);
  t.AddPort("B", Mac("bb:bb:bb:bb:bb:02"), Ipv4("10.0.1.2"), 24);
  t.AddPort("R", Mac("22:22:22:22:22:02"), Ipv4("10.0.1.254"), 24);
  t.Connect("A", 0, "R", 0);
  t.Connect("R", 1, "B", 0);
  EndDevice *a = dynamic_cast<EndDevice *>(t.FindDevice("A"));
  CHECK(a != nullptr);
  a->SetGateway(Ipv4("10.0.0.254"));
  std::string out = Capture([&]() {
    a->SendPing(Ipv4("10.0.1.2"));
    e.RunUntil(Seconds(1000));
  });
  CHECK(out.find("ping reply") != std::string::npos);
}
static void TestIcmpErrors() {
  Engine e;
  Topology t;
  t.SetEngine(&e);
  t.AddEndDevice("A");
  t.AddEndDevice("B");
  t.AddRouter("R");
  t.AddPort("A", Mac("aa:aa:aa:aa:aa:01"), Ipv4("10.0.0.2"), 24);
  t.AddPort("R", Mac("22:22:22:22:22:01"), Ipv4("10.0.0.254"), 24);
  t.AddPort("B", Mac("bb:bb:bb:bb:bb:02"), Ipv4("10.0.1.2"), 24);
  t.AddPort("R", Mac("22:22:22:22:22:02"), Ipv4("10.0.1.254"), 24);
  t.Connect("A", 0, "R", 0);
  t.Connect("R", 1, "B", 0);
  EndDevice *a = dynamic_cast<EndDevice *>(t.FindDevice("A"));
  CHECK(a != nullptr);
  a->SetGateway(Ipv4("10.0.0.254"));
  std::string out = Capture([&]() {
    a->SendPing(Ipv4("10.9.9.9"));
    e.RunUntil(Seconds(1000));
  });
  CHECK(out.find("icmp unreachable") != std::string::npos);
  std::string out2 = Capture([&]() {
    a->SendPing(Ipv4("10.0.1.2"), 0, 1);
    e.RunUntil(Seconds(2000));
  });
  CHECK(out2.find("icmp time exceeded") != std::string::npos);
}
static void TestPcapCaps() {
  PcapWriter w;
  w.maxFrames = 2;
  w.maxBytes = 1024;
  CHECK(w.Open(TmpPath("yanas_unit.pcap").c_str()));
  std::vector<uint8_t> frame(10, 0);
  w.Write(0, frame);
  w.Write(1, frame);
  w.Write(2, frame);
  CHECK(w.overflow);
  CHECK(w.Count() == 2);
  w.Close();
  std::remove(TmpPath("yanas_unit.pcap").c_str());
  PcapWriter bad;
  CHECK(!bad.Open("/no/such/dir/x.pcap"));
  PcapWriter bytes;
  bytes.maxBytes = 5;
  CHECK(bytes.Open(TmpPath("yanas_bytes.pcap").c_str()));
  bytes.Write(0, std::vector<uint8_t>(10, 0));
  CHECK(bytes.overflow);
  CHECK(bytes.Count() == 0);
  bytes.Close();
  std::remove(TmpPath("yanas_bytes.pcap").c_str());
  PcapWriter reopen;
  CHECK(reopen.Open(TmpPath("yanas_reopen.pcap").c_str()));
  reopen.Write(0, {});
  CHECK(reopen.Count() == 1);
  reopen.Close();
  CHECK(reopen.Open(TmpPath("yanas_reopen.pcap").c_str()));
  reopen.Close();
  std::remove(TmpPath("yanas_reopen.pcap").c_str());
}
static void TestJsonRoundTrip() {
  Topology t;
  t.AddEndDevice("A");
  t.AddEndDevice("B");
  t.AddPort("A", Mac("aa:aa:aa:aa:aa:01"), Ipv4("10.0.0.1"), 24);
  t.AddPort("B", Mac("aa:aa:aa:aa:aa:02"), Ipv4("10.0.0.2"), 24);
  t.Connect("A", 0, "B", 0);
  Port *pa = t.FindPort("A", 0);
  CHECK(pa != nullptr);
  pa->hasIp6 = true;
  pa->ip6 = Ipv6("2001:db8::1");
  pa->SetPortQueue(true, 5, 1000, 200);
  LayoutMap layout;
  layout["A"] = std::make_pair(10, 20);
  std::string err;
  CHECK(SaveTopologyJson(t, TmpPath("yanas_unit.yn").c_str(), layout, err));
  std::vector<std::string> cmds;
  LayoutMap parsed;
  std::string err2;
  CHECK(ParseConfigJson(TmpPath("yanas_unit.yn").c_str(), cmds, parsed, err2));
  CHECK(!cmds.empty());
  CHECK(parsed.count("A") == 1);
  bool hasIpv6 = false;
  bool hasQueue = false;
  for (const std::string &c : cmds)
  {
    if (c == "set-ip6 A:0 2001:db8::1/64")
      hasIpv6 = true;
    if (c == "port-queue A:0 on 1000 5 ecn 200")
      hasQueue = true;
  }
  CHECK(hasIpv6);
  CHECK(hasQueue);
  CHECK(!ParseConfigJson(TmpPath("yanas_missing.yn").c_str(), cmds, parsed,
                         err2));
  std::remove(TmpPath("yanas_unit.yn").c_str());
}
static void TestCommandRunner() {
  Engine e;
  Topology t;
  t.SetEngine(&e);
  CommandContext ctx;
  ctx.engine = &e;
  ctx.topo = &t;
  std::string out = Capture([&]() {
    RunScriptLine(ctx, "add-device PC1 end");
    RunScriptLine(ctx, "state");
  });
  CHECK(t.devices.count("PC1") == 1);
  CHECK(out.find("\"name\":\"PC1\"") != std::string::npos);
  RunScriptLine(ctx, "remove-device PC1");
  CHECK(t.devices.count("PC1") == 0);
  Capture([&]() { RunScriptLine(ctx, "new"); });
  CHECK(t.devices.empty());
}
static void TestCommandSmoke() {
  Engine e;
  Topology t;
  t.SetEngine(&e);
  CommandContext ctx;
  ctx.engine = &e;
  ctx.topo = &t;
  ctx.quiet = true;
  auto safe = [&](const std::string &cmd) {
    try {
      Capture([&]() { RunScriptLine(ctx, cmd); });
    } catch (const std::exception &) {
    }
  };
  safe("new");
  safe("add-device SW1 switch");
  safe("add-device PC1 end");
  safe("add-device PC2 end");
  safe("add-port SW1 02:00:00:00:10:01");
  safe("add-port SW1 02:00:00:00:10:02");
  safe("add-port SW1 02:00:00:00:10:03");
  safe("add-port PC1 02:00:00:00:10:11 10.10.0.1/24");
  safe("add-port PC2 02:00:00:00:10:12 10.10.0.2/24");
  safe("connect PC1:0 SW1:0");
  safe("connect PC2:0 SW1:1");
  safe("set-vlan SW1:0 10");
  safe("set-vlan SW1:1 10");
  safe("set-trunk SW1:2");
  safe("set-stp SW1 on");
  safe("set-stp-mode SW1 rstp");
  safe("set-stp-portfast SW1 SW1:0 on");
  safe("set-stp-bpdu-guard SW1 SW1:0 on");
  safe("stp-status SW1");
  safe("span SW1 SW1:0 SW1:2");
  safe("lacp SW1 SW1:0 7 active");
  safe("lacp-status SW1");
  safe("port-security SW1 SW1:0 max 2 drop");
  safe("port-security-status SW1");
  safe("storm-control SW1 SW1:0 broadcast 1000");
  safe("dhcp-snooping SW1 on");
  safe("arp-inspection SW1 on");
  safe("dhcp-snooping-status SW1");
  safe("lldp SW1 on");
  safe("lldp-table SW1");
  safe("snmp SW1 on public");
  safe("snmp-name SW1 core-sw");
  safe("snmp-contact SW1 netops");
  safe("snmp-location SW1 lab");
  safe("snmp-status SW1");
  safe("snmp-v3 SW1 on admin md5 secret");
  safe("snmp-v3-status SW1");
  safe("qos-mark SW1 SW1:0 46");
  safe("qos-remark SW1 SW1:0 46 34");
  safe("qos-police SW1 SW1:0 100");
  safe("qos-shape SW1 SW1:0 100");
  safe("qos-priority SW1 SW1:0 46");
  safe("qos-status SW1");
  safe("storm-control SW1 SW1:0 off");
  safe("port-security SW1 SW1:0 off");
  safe("span SW1 off");
  safe("lacp SW1 clear");
  safe("report");
  safe("draw");
  safe("check");
  safe("new");
  safe("add-device R1 router");
  safe("add-device R2 router");
  safe("add-device PC1 end");
  safe("add-device PC2 end");
  safe("add-port PC1 02:00:00:00:20:01 10.20.0.1/24");
  safe("add-port R1 02:00:00:00:20:11 10.20.0.254/24");
  safe("add-port R1 02:00:00:00:20:12 10.21.0.1/24");
  safe("add-port R2 02:00:00:00:20:13 10.21.0.2/24");
  safe("add-port R2 02:00:00:00:20:14 10.22.0.254/24");
  safe("add-port PC2 02:00:00:00:20:02 10.22.0.2/24");
  safe("connect PC1:0 R1:0");
  safe("connect R1:1 R2:0");
  safe("connect R2:1 PC2:0");
  safe("set-gateway PC1 10.20.0.254");
  safe("set-gateway PC2 10.22.0.254");
  safe("ospf R1 on");
  safe("ospf-router-id R1 1.1.1.1");
  safe("ospf-cost R1 R1:0 5");
  safe("ospf-passive R1 R1:0 off");
  safe("ospf-area R1 R1:0 0.0.0.0");
  safe("ospf-area-type R1 0.0.0.0 normal");
  safe("ospf-auth R1 R1:0 md5 secret");
  safe("ospf-status R1");
  safe("ospf6 R1 on");
  safe("ospf6-router-id R1 1.1.1.1");
  safe("ospf6-cost R1 R1:0 5");
  safe("ospf6-auth R1 R1:0 md5 secret");
  safe("ospf6-status R1");
  safe("rip R1 on");
  safe("rip-status R1");
  safe("bgp R1 on");
  safe("bgp-as R1 65001");
  safe("bgp-router-id R1 1.1.1.1");
  safe("bgp-neighbor R1 10.21.0.2 65002");
  safe("bgp-network R1 192.0.2.0/24");
  safe("bgp-status R1");
  safe("pim R1 on 10.21.0.2");
  safe("pim-status R1");
  safe("pim6 R1 on 2001:db8::2");
  safe("pim6-status R1");
  safe("vrrp R1 R1:0 1 10.20.0.253 150");
  safe("vrrp-status R1");
  safe("mroute R1 239.1.1.1 R1:0 R1:1");
  safe("mroute-status R1");
  safe("mroute6 R1 ff3e::1 R1:0 R1:1");
  safe("mroute6-status R1");
  safe("pbr R1 10.20.0.0/24 192.0.2.0/24 any 10.22.0.2");
  safe("pbr-status R1");
  safe("acl R1 in permit 10.0.0.0/8 192.0.2.0/24 any");
  safe("acl6 R1 in permit 2001:db8::/32 2001:db8:1::/48 any");
  safe("nat R1 inside R1:0 outside R1:1");
  safe("nat-port R1 tcp 8080 10.20.0.1 80");
  safe("nat-table R1");
  safe("vrf R1 create blue");
  safe("vrf-route R1 blue 203.0.113.0/24 10.21.0.2");
  safe("vrf-status R1");
  safe("dhcp-server PC2 on 10.22.0.100 10.22.0.110 24 10.22.0.254");
  safe("dhcp-client PC1 0");
  safe("dns-server PC2 on");
  safe("dns-record PC2 example.com 10.22.0.2");
  safe("dns-query PC1 10.22.0.2 example.com");
  safe("tcp-listen PC2 on 8080");
  safe("tcp-connect PC1 10.22.0.2 8080 hi");
  safe("tcp-status PC2");
  safe("set-ip6 PC1:0 2001:db8:20::1/64");
  safe("set-ip6 R1:0 2001:db8:20::254/64");
  safe("set-ip6 R1:1 2001:db8:21::1/64");
  safe("set-ip6 R2:0 2001:db8:21::2/64");
  safe("set-gateway6 PC1 2001:db8:20::254");
  safe("add-route6 R1 2001:db8:30::/64 2001:db8:21::2");
  safe("slaac PC1 0 on");
  safe("ra R1 R1:0 on");
  safe("ra-status R1");
  safe("ospf6-area R1 R1:0 0.0.0.1");
  safe("ospf6-area-type R1 0.0.0.1 stub");
  safe("ospf6-virtual-link R1 0.0.0.0 2.2.2.2 2001:db8:21::2");
  safe("vrrp6 R1 R1:0 1 2001:db8:20::253 150");
  safe("vrrp6-status R1");
  safe("join-group6 PC2 ff3e::1");
  safe("mld-snooping SW1 on");
  safe("mld-status SW1");
  safe("mld6-status PC2");
  safe("multicast6-send PC1 ff3e::1 5000 hi");
  safe("leave-group6 PC2 ff3e::1");
  safe("dhcp6-server PC2 on 2001:db8:22::100 2001:db8:22::110 64");
  safe("dhcp6-relay R1 R1:0 2001:db8::2");
  safe("dhcp6-relay R1 R1:0 off");
  safe("dhcp6-client PC1 0");
  safe("dhcp6-status PC2");
  safe("dhcp6-pd-server PC2 on 2001:db8:100:: 56 10");
  safe("dhcp6-pd-client PC1 0");
  safe("dhcp6-pd-status PC2");
  safe("dns-aaaa PC2 host.example.com 2001:db8::5");
  safe("dns-cname PC2 www.example.com example.com");
  safe("dns-mx PC2 example.com 10 mail.example.com");
  safe("dns-zone PC2 example.com");
  safe("dns-tsig PC2 key1 secret sha256");
  safe("tcp-congestion PC1 cubic");
  safe("tcp-plpmtud PC1 on");
  safe("tcp-port-range PC1 41000 42000");
  safe("tcp-backlog PC2 32");
  safe("tcp-tlp PC1 off");
  safe("tcp-prr PC1 off");
  safe("tcp-rack PC1 off");
  safe("tcp-pacing PC1 on");
  safe("ecn-mark R1 R1:0 on");
  safe("qos-mark R1 R1:0 46");
  safe("qos-remark R1 R1:0 46 34");
  safe("qos-police R1 R1:0 100");
  safe("qos-shape R1 R1:0 100");
  safe("qos-priority R1 R1:0 46");
  safe("qos-status R1");
  safe("set-link PC1:0 down");
  safe("set-link PC1:0 up");
  safe("set-link PC1:0 loss 10");
  safe("set-link PC1:0 dup 5");
  safe("set-link PC1:0 jitter 2");
  safe("set-link PC1:0 mtu 1200");
  safe("set-link PC1:0 clear");
  safe("stats");
  safe("stats PC1");
  safe("disconnect R1:1");
  safe("connect R1:1 R2:0");
  safe("rename-device PC2 PC3");
  safe("rename-device PC3 PC2");
  safe("tcp-lite-echo PC2 on 9000");
  safe("tcp-lite-echo-client PC1 10.22.0.2 9000 hi");
  safe("dhcp-lease-time PC2 600");
  safe("dhcp-release PC1");
  safe("dhcp6-lease-time PC2 600");
  safe("dns-ttl PC2 120");
  safe("dns-negative-ttl PC2 30");
  safe("dns-cache-size PC1 32");
  safe("dns-ttl-bounds PC1 10 300");
  safe("dns-resolver PC1 10.22.0.2");
  safe("dns-retry PC1 3");
  safe("bgp-local-pref R1 10.21.0.2 200");
  safe("bgp-med R1 192.0.2.0/24 50");
  safe("bgp-prepend R1 192.0.2.0/24 2");
  safe("bgp-filter R1 10.21.0.2 permit 192.0.2.0/24");
  safe("bgp-as-filter R1 10.21.0.2 permit 65002");
  safe("bgp-community R1 192.0.2.0/24 65001:100");
  safe("bgp-community-filter R1 10.21.0.2 permit 65001:100");
  safe("bgp-route-target R1 192.0.2.0/24 65001:200");
  safe("bgp-route-target-filter R1 10.21.0.2 permit 65001:200");
  safe("bgp-max-prefix R1 10.21.0.2 100");
  safe("bgp-shutdown R1 10.21.0.2 off");
  safe("bgp-reflector R1 on");
  safe("bgp-rr-client R1 10.21.0.2 on");
  safe("bgp-path R1 10.21.0.2 198.51.100.0/24 10.21.0.2 65002");
  safe("bgp-aggregate R1 192.0.0.0/16");
  safe("ospf-summary R1 0.0.0.0 192.0.2.0/24");
  safe("ospf-external R1 192.0.2.0/24");
  safe("ospf-default-originate R1 on");
  safe("ospf-redistribute R1 connected");
  safe("ospf-virtual-link R1 0.0.0.0 2.2.2.2");
  safe("ospf6-external R1 2001:db8:99::/64");
  safe("ospf6-default-originate R1 on");
  safe("ospf6-redistribute R1 connected");
  safe("vrrp R1 R1:0 off");
  safe("vrrp6 R1 R1:0 off");
  safe("snmp-get PC1 10.22.0.2 public 1.3.6.1.2.1.1.5.0");
  safe("snmp-set PC1 10.22.0.2 public 1.3.6.1.2.1.1.5.0 core");
  safe("snmp-trap PC1 10.22.0.2 public 1.3.6.1.6.3.1.1.5.1");
  safe("snmp-get3 PC1 10.22.0.2 user none - 1.3.6.1.2.1.1.5.0");
  safe("set-bridge SW1 32768 02:00:00:00:10:ff");
  safe("stp-status SW1");
  safe("igmp-snooping SW1 on");
  safe("igmp-status SW1");
  safe("pim-bsr R1 on 100");
  safe("pim-crp R1 on 10.21.0.2 50");
  safe("pim6-bsr R1 on 100");
  safe("pim6-crp R1 on 2001:db8::2 50");
  safe("dhcp-snooping SW1 trust SW1:2 on");
  safe("dhcp-snooping-status SW1");
  safe("tcp-congestion PC1 reno");
  safe("tcp-status PC1");
  safe("tcp-port-range PC1 43000 44000");
  safe("dns-secondary PC2 on");
  safe("dns-notify-target PC2 10.22.0.1");
  safe("dns-notify PC2 example.com");
  safe("dns-ns PC2 example.com ns1.example.com");
  safe("dns-soa PC2 example.com ns1.example.com admin.example.com");
  safe("dns-axfr PC2 example.com");
  safe("dns-ixfr PC2 example.com");
  safe("dns-axfr-allow PC2 10.22.0.0/24");
  safe("dns-update-allow PC2 10.22.0.0/24");
  safe("dns-update-add PC2 host.example.com 10.22.0.9");
  safe("dns-update-del PC2 host.example.com");
  safe("dns-update-check PC2 host.example.com");
  safe("nat clear R1");
  safe("qos-status R1");
  safe("add-device Q badkind");
  safe("add-port Q");
  safe("connect Q:0 Z:0");
  safe("add-route R1 notip");
  safe("add-route6 R1 zz");
  safe("pbr R1 clear");
  safe("pbr-status R1");
  safe("mroute R1 clear");
  safe("mroute6 R1 clear");
  safe("generate bad");
  safe("bgp-community R1 192.0.2.0/24 999999:1");
  safe("bgp-rt R1 192.0.2.0/24 bad");
  safe("tcp-status PC1");
  safe("export dot /tmp/ysn_cov.dot");
  safe("export json /tmp/ysn_cov.json");
  safe("export csv /tmp/ysn_cov.csv");
  safe("pcap /tmp/ysn_cov.pcap on");
  safe("pcap off");
  safe("tree");
  safe("topology");
  safe("save /tmp/ysn_cov_saved.yn");
  safe("load /tmp/ysn_cov_saved.yn");
  safe("report");
  safe("check");
  safe("state");
}
static void TestUxCommands() {
  Engine e;
  Topology t;
  t.SetEngine(&e);
  CommandContext ctx;
  ctx.engine = &e;
  ctx.topo = &t;
  std::string out = Capture([&]() {
    RunScriptLine(ctx, "guide two-host");
    RunScriptLine(ctx, "ls");
    RunScriptLine(ctx, "show arp PC1");
    RunScriptLine(ctx, "doctor");
  });
  CHECK(t.devices.size() == 2);
  CHECK(out.find("ping reply") != std::string::npos);
  CHECK(out.find("devices (2)") != std::string::npos);
  CHECK(out.find("summary:") != std::string::npos);
  out = Capture([&]() { RunScriptLine(ctx, "help ospf6"); });
  CHECK(out.find("usage: ospf6") != std::string::npos);
  out = Capture([&]() { RunScriptLine(ctx, "guide vlan"); });
  CHECK(t.devices.size() == 4);
  CHECK(out.find("ping timeout") != std::string::npos);
  out = Capture([&]() {
    RunScriptLine(ctx, "new");
    RunScriptLine(ctx, "guide nat");
  });
  CHECK(t.devices.size() == 4);
  CHECK(out.find("nat R1") != std::string::npos);
  out = Capture([&]() {
    RunScriptLine(ctx, "new");
    RunScriptLine(ctx, "guide vrrp");
  });
  CHECK(t.devices.size() == 4);
  CHECK(out.find("vrrp R1") != std::string::npos);
  bool threw = false;
  try {
    RunScriptLine(ctx, "ospf6-stauts");
  } catch (const std::invalid_argument &err) {
    threw = true;
    CHECK(std::string(err.what()).find("did you mean") != std::string::npos);
  }
  CHECK(threw);
  Capture([&]() { RunScriptLine(ctx, "new"); });
  CHECK(t.devices.empty());
}
static void TestStateIpv6() {
  Engine e;
  Topology t;
  t.SetEngine(&e);
  t.AddEndDevice("A");
  t.AddRouter("R");
  t.AddPort("A", Mac("aa:aa:aa:aa:aa:01"));
  t.AddPort("R", Mac("aa:00:00:00:00:01"));
  t.AddPort("R", Mac("aa:00:00:00:00:02"));
  Port *pa = t.FindPort("A", 0);
  pa->hasIp6 = true;
  pa->ip6 = Ipv6("2001:db8:1::1");
  pa->prefix6 = 64;
  EndDevice *a = dynamic_cast<EndDevice *>(t.FindDevice("A"));
  CHECK(a != nullptr);
  a->ndCache[Ipv6("2001:db8:1::254")] = Mac("aa:00:00:00:00:01");
  Router *r = dynamic_cast<Router *>(t.FindDevice("R"));
  CHECK(r != nullptr);
  Port *r0 = t.FindPort("R", 0);
  Port *r1 = t.FindPort("R", 1);
  r0->hasIp6 = true;
  r0->ip6 = Ipv6("2001:db8:1::254");
  r0->prefix6 = 64;
  r1->hasIp6 = true;
  r1->ip6 = Ipv6("2001:db8:2::254");
  r1->prefix6 = 64;
  r->RebuildConnected6();
  std::string out = StateSnapshot(t, e);
  CHECK(out.find("\"nd6\":[{\"ip\":\"2001:db8:1::254\"") != std::string::npos);
  CHECK(out.find("\"routes6\":[") != std::string::npos);
  CHECK(out.find("2001:db8:2::/64") != std::string::npos);
}
static void TestExport() {
  Topology t;
  t.AddEndDevice("A");
  t.AddSwitch("S");
  t.AddPort("A", Mac("aa:aa:aa:aa:aa:01"), Ipv4("10.0.0.1"), 24);
  t.AddPort("S", Mac("11:11:11:11:11:01"));
  t.Connect("A", 0, "S", 0);
  std::string err;
  CHECK(ExportDot(t, TmpPath("yn_unit.dot").c_str(), err));
  CHECK(ExportSvg(t, TmpPath("yn_unit.svg").c_str(), err));
  std::ifstream dot(TmpPath("yn_unit.dot").c_str());
  std::stringstream ds;
  ds << dot.rdbuf();
  CHECK(ds.str().find("graph") != std::string::npos);
  std::ifstream svg(TmpPath("yn_unit.svg").c_str());
  std::stringstream ss;
  ss << svg.rdbuf();
  CHECK(ss.str().find("<svg") != std::string::npos);
  std::remove(TmpPath("yn_unit.dot").c_str());
  std::remove(TmpPath("yn_unit.svg").c_str());
}
static void TestTraceroute() {
  Engine e;
  Topology t;
  t.SetEngine(&e);
  t.AddEndDevice("A");
  t.AddEndDevice("B");
  t.AddRouter("R");
  t.AddPort("A", Mac("aa:aa:aa:aa:aa:01"), Ipv4("10.0.0.2"), 24);
  t.AddPort("R", Mac("22:22:22:22:22:01"), Ipv4("10.0.0.254"), 24);
  t.AddPort("B", Mac("bb:bb:bb:bb:bb:02"), Ipv4("10.0.1.2"), 24);
  t.AddPort("R", Mac("22:22:22:22:22:02"), Ipv4("10.0.1.254"), 24);
  t.Connect("A", 0, "R", 0);
  t.Connect("R", 1, "B", 0);
  EndDevice *a = dynamic_cast<EndDevice *>(t.FindDevice("A"));
  CHECK(a != nullptr);
  a->SetGateway(Ipv4("10.0.0.254"));
  std::string out = Capture([&]() {
    a->Traceroute(Ipv4("10.0.1.2"), 5);
    e.RunUntil(Seconds(2000));
  });
  CHECK(out.find("hop 1: 10.0.0.254") != std::string::npos);
  CHECK(out.find("hop 2: 10.0.1.2") != std::string::npos);
}
static void TestUdp() {
  UdpDatagram d;
  d.srcPort = 1234;
  d.dstPort = 7;
  d.payload = {1, 2, 3};
  std::vector<uint8_t> b = d.ToBytes();
  CHECK(b.size() == 11);
  UdpDatagram out;
  CHECK(UdpDatagram::TryFromBytes(b, out));
  CHECK(out == d);
  CHECK(!UdpDatagram::TryFromBytes(std::vector<uint8_t>(7, 0), out));
  std::vector<uint8_t> bad = b;
  bad[4] = 0;
  bad[5] = 4;
  CHECK(!UdpDatagram::TryFromBytes(bad, out));
}
static void TestUdpEcho() {
  Engine e;
  Topology t;
  t.SetEngine(&e);
  t.AddEndDevice("A");
  t.AddEndDevice("B");
  t.AddPort("A", Mac("aa:aa:aa:aa:aa:01"), Ipv4("10.0.0.1"), 24);
  t.AddPort("B", Mac("aa:aa:aa:aa:aa:02"), Ipv4("10.0.0.2"), 24);
  t.Connect("A", 0, "B", 0);
  EndDevice *a = dynamic_cast<EndDevice *>(t.FindDevice("A"));
  EndDevice *b = dynamic_cast<EndDevice *>(t.FindDevice("B"));
  CHECK(a != nullptr && b != nullptr);
  b->SetUdpEcho(true, 7);
  std::string out = Capture([&]() {
    a->SendUdp(Ipv4("10.0.0.2"), 7, "hello");
    e.RunUntil(Seconds(1000));
  });
  CHECK(out.find("udp from 10.0.0.2:7 \"hello\"") != std::string::npos);
}
static void TestCommands() {
  Engine e;
  Topology t;
  t.SetEngine(&e);
  CommandContext ctx;
  ctx.engine = &e;
  ctx.topo = &t;
  std::string out = Capture([&]() {
    RunScriptLine(ctx, "generate tree 2 2");
    RunScriptLine(ctx, "map");
    RunScriptLine(ctx, "devices");
    RunScriptLine(ctx, "links");
  });
  CHECK(t.devices.size() == 11);
  CHECK(out.find("map:") != std::string::npos);
  CHECK(out.find("generated tree") != std::string::npos);
  Capture([&]() { RunScriptLine(ctx, "new"); });
  std::string out2 = Capture([&]() {
    RunScriptLine(ctx, "add-device A end");
    RunScriptLine(ctx, "add-device B end");
    RunScriptLine(ctx, "add-port A aa:aa:aa:aa:aa:01 10.0.0.1/24");
    RunScriptLine(ctx, "add-port B aa:aa:aa:aa:aa:02 10.0.0.2/24");
    RunScriptLine(ctx, "connect A:0 B:0");
    RunScriptLine(ctx, "udp-echo B on 7");
    RunScriptLine(ctx, "udp-send A 10.0.0.2 7 hi");
    RunScriptLine(ctx, "run 100");
  });
  CHECK(out2.find("udp from 10.0.0.2:7 \"hi\"") != std::string::npos);
}
static void TestTcpSegment() {
  TcpSegment s;
  s.srcPort = 1234;
  s.dstPort = 80;
  s.seq = 100;
  s.ack = 200;
  s.flags = TcpSegment::kSyn | TcpSegment::kAck;
  s.payload = {1, 2};
  std::vector<uint8_t> b = s.ToBytes();
  CHECK(b.size() == 22);
  TcpSegment out;
  CHECK(TcpSegment::TryFromBytes(b, out));
  CHECK(out == s);
  CHECK(!TcpSegment::TryFromBytes(std::vector<uint8_t>(19, 0), out));
  std::vector<uint8_t> bad = b;
  bad[12] = 0x20;
  CHECK(!TcpSegment::TryFromBytes(bad, out));
  TcpSegment c;
  c.srcPort = 1111;
  c.dstPort = 2222;
  c.seq = 10;
  c.ack = 20;
  c.flags = TcpSegment::kAck;
  c.options = {2, 4, 0x05, 0xB4};
  c.payload = {9, 8};
  Ipv4 srcIp("10.0.0.1"), dstIp("10.0.0.2");
  std::vector<uint8_t> cb = c.ToBytes(srcIp, dstIp);
  TcpSegment co;
  CHECK(TcpSegment::TryFromBytes(cb, co, srcIp, dstIp));
  CHECK(co == c);
  std::vector<uint8_t> badc = cb;
  badc.back() ^= 0xFF;
  CHECK(!TcpSegment::TryFromBytes(badc, co, srcIp, dstIp));
}
static void TestDhcpMessage() {
  DhcpMessage m;
  m.op = DhcpMessage::BootRequest;
  m.xid = 0x12345678u;
  m.chaddr = Mac("aa:aa:aa:aa:aa:01");
  m.type = DhcpMessage::Discover;
  std::vector<uint8_t> b = m.ToBytes();
  CHECK(b.size() >= 240);
  DhcpMessage out;
  CHECK(DhcpMessage::TryFromBytes(b, out));
  CHECK(out.op == DhcpMessage::BootRequest);
  CHECK(out.xid == 0x12345678u);
  CHECK(out.type == DhcpMessage::Discover);
  CHECK(out.chaddr == m.chaddr);
  m.op = DhcpMessage::BootReply;
  m.type = DhcpMessage::Ack;
  m.yiaddr = Ipv4("10.0.0.100");
  m.hasServerId = true;
  m.serverId = Ipv4("10.0.0.1");
  m.hasSubnetMask = true;
  m.subnetMask = Ipv4("255.255.255.0");
  m.hasRouter = true;
  m.router = Ipv4("10.0.0.1");
  m.hasDns = true;
  m.dns = Ipv4("10.0.0.53");
  m.hasLease = true;
  m.leaseTime = 3600;
  b = m.ToBytes();
  CHECK(DhcpMessage::TryFromBytes(b, out));
  CHECK(out.type == DhcpMessage::Ack);
  CHECK(out.yiaddr == Ipv4("10.0.0.100"));
  CHECK(out.hasServerId && out.serverId == Ipv4("10.0.0.1"));
  CHECK(out.hasSubnetMask && out.subnetMask == Ipv4("255.255.255.0"));
  CHECK(out.hasRouter && out.router == Ipv4("10.0.0.1"));
  CHECK(out.hasDns && out.dns == Ipv4("10.0.0.53"));
  CHECK(out.hasLease && out.leaseTime == 3600);
  CHECK(!DhcpMessage::TryFromBytes(std::vector<uint8_t>(10, 0), out));
  std::vector<uint8_t> trunc(b.begin(), b.begin() + 239);
  CHECK(!DhcpMessage::TryFromBytes(trunc, out));
  std::vector<uint8_t> bad = b;
  bad[236] = 0x11;
  CHECK(!DhcpMessage::TryFromBytes(bad, out));
}
static void TestDnsMessage() {
  DnsMessage q;
  q.id = 7;
  q.flags = 0x0100;
  q.questions.push_back(DnsQuestion{"example.com", 1, 1});
  std::vector<uint8_t> b = q.ToBytes();
  CHECK(!b.empty());
  DnsMessage out;
  CHECK(DnsMessage::TryFromBytes(b, out));
  CHECK(out.id == 7);
  CHECK(!out.IsResponse());
  CHECK(out.questions.size() == 1);
  CHECK(out.questions[0].name == "example.com");
  CHECK(out.questions[0].qtype == 1);
  DnsMessage r;
  r.id = 7;
  r.flags = 0x8180;
  r.questions = q.questions;
  DnsAnswer a;
  a.name = "example.com";
  a.type = 1;
  a.cls = 1;
  a.ttl = 60;
  a.ip = Ipv4("10.0.0.1");
  r.answers.push_back(a);
  std::vector<uint8_t> rb = r.ToBytes();
  CHECK(DnsMessage::TryFromBytes(rb, out));
  CHECK(out.IsResponse());
  CHECK(out.Rcode() == 0);
  CHECK(out.answers.size() == 1);
  CHECK(out.answers[0].ip == Ipv4("10.0.0.1"));
  DnsMessage cname;
  cname.id = 8;
  cname.flags = 0x8180;
  cname.questions = q.questions;
  DnsAnswer ca;
  ca.name = "www.example.com";
  ca.type = 5;
  ca.target = "example.com";
  cname.answers.push_back(ca);
  std::vector<uint8_t> cb = cname.ToBytes();
  CHECK(DnsMessage::TryFromBytes(cb, out));
  CHECK(out.answers.size() == 1);
  CHECK(out.answers[0].type == 5);
  CHECK(out.answers[0].target == "example.com");
  DnsMessage mx;
  mx.id = 9;
  mx.flags = 0x8180;
  mx.questions.push_back(DnsQuestion{"example.com", DnsMessage::kTypeMx, 1});
  DnsAnswer mxa;
  mxa.name = "example.com";
  mxa.type = DnsMessage::kTypeMx;
  mxa.ttl = 300;
  mxa.preference = 10;
  mxa.target = "mail.example.com";
  mx.answers.push_back(mxa);
  std::vector<uint8_t> mb = mx.ToBytes();
  CHECK(DnsMessage::TryFromBytes(mb, out));
  CHECK(out.answers.size() == 1);
  CHECK(out.answers[0].type == DnsMessage::kTypeMx);
  CHECK(out.answers[0].ttl == 300);
  CHECK(out.answers[0].preference == 10);
  CHECK(out.answers[0].target == "mail.example.com");
  DnsMessage ptr;
  ptr.id = 10;
  ptr.flags = 0x8180;
  ptr.questions.push_back(
      DnsQuestion{"5.0.0.10.in-addr.arpa", DnsMessage::kTypePtr, 1});
  DnsAnswer pa;
  pa.name = "5.0.0.10.in-addr.arpa";
  pa.type = DnsMessage::kTypePtr;
  pa.target = "host.example.com";
  ptr.answers.push_back(pa);
  std::vector<uint8_t> pb = ptr.ToBytes();
  CHECK(DnsMessage::TryFromBytes(pb, out));
  CHECK(out.answers.size() == 1);
  CHECK(out.answers[0].type == DnsMessage::kTypePtr);
  CHECK(out.answers[0].target == "host.example.com");
  DnsMessage edns;
  edns.id = 12;
  edns.flags = 0x0100;
  edns.questions.push_back(DnsQuestion{"example.com", DnsMessage::kTypeA, 1});
  edns.hasOpt = true;
  edns.optUdpSize = 1232;
  std::vector<uint8_t> eb = edns.ToBytes();
  CHECK(DnsMessage::TryFromBytes(eb, out));
  CHECK(out.hasOpt);
  CHECK(out.optUdpSize == 1232);
  DnsMessage referral;
  referral.id = 13;
  referral.flags = 0x8180;
  referral.questions.push_back(
      DnsQuestion{"host.sub.example.com", DnsMessage::kTypeA, 1});
  DnsAnswer ns;
  ns.name = "sub.example.com";
  ns.type = DnsMessage::kTypeNs;
  ns.target = "ns1.sub.example.com";
  referral.authority.push_back(ns);
  DnsAnswer glue;
  glue.name = "ns1.sub.example.com";
  glue.type = DnsMessage::kTypeA;
  glue.ttl = 120;
  glue.ip = Ipv4("10.0.0.3");
  referral.additional.push_back(glue);
  std::vector<uint8_t> refb = referral.ToBytes();
  CHECK(DnsMessage::TryFromBytes(refb, out));
  CHECK(out.authority.size() == 1);
  CHECK(out.authority[0].type == DnsMessage::kTypeNs);
  CHECK(out.authority[0].target == "ns1.sub.example.com");
  CHECK(out.additional.size() == 1);
  CHECK(out.additional[0].ip == Ipv4("10.0.0.3"));
  DnsMessage neg;
  neg.id = 11;
  neg.flags = 0x8183;
  neg.questions.push_back(
      DnsQuestion{"missing.example", DnsMessage::kTypeA, 1});
  DnsAnswer soa;
  soa.name = "example";
  soa.type = DnsMessage::kTypeSoa;
  soa.ttl = 100;
  soa.mname = "ns.example";
  soa.rname = "hostmaster.example";
  soa.minimum = 100;
  neg.authority.push_back(soa);
  std::vector<uint8_t> nb = neg.ToBytes();
  CHECK(DnsMessage::TryFromBytes(nb, out));
  CHECK(out.Rcode() == 3);
  CHECK(out.authority.size() == 1);
  CHECK(out.authority[0].type == DnsMessage::kTypeSoa);
  CHECK(out.authority[0].ttl == 100);
  CHECK(out.authority[0].minimum == 100);
  CHECK(out.authority[0].mname == "ns.example");
  DnsMessage update;
  update.id = 14;
  update.flags = 0;
  update.SetOpcode(5);
  update.questions.push_back(
      DnsQuestion{"example.com", DnsMessage::kTypeSoa, 1});
  DnsAnswer del;
  del.name = "host.example.com";
  del.type = DnsMessage::kTypeA;
  del.cls = 255;
  del.noRdata = true;
  update.authority.push_back(del);
  std::vector<uint8_t> ub = update.ToBytes();
  CHECK(DnsMessage::TryFromBytes(ub, out));
  CHECK(out.Opcode() == 5);
  CHECK(!out.IsResponse());
  CHECK(out.authority.size() == 1);
  CHECK(out.authority[0].noRdata);
  CHECK(!DnsMessage::TryFromBytes(std::vector<uint8_t>(5, 0), out));
  DnsMessage badq;
  badq.questions.push_back(DnsQuestion{"a..b", 1, 1});
  CHECK(badq.ToBytes().empty());
}
static void TestDnsExtra() {
  DnsMessage bad;
  bad.questions.push_back(DnsQuestion{"", 1, 1});
  CHECK(bad.ToBytes().empty());
  bad.questions[0].name = std::string(64, 'a');
  CHECK(bad.ToBytes().empty());
  bad.questions[0].name = std::string(254, 'a');
  CHECK(bad.ToBytes().empty());
  DnsMessage opt;
  opt.hasOpt = true;
  opt.optUdpSize = 1400;
  opt.optVersion = 1;
  opt.optFlags = 0x8000;
  std::vector<uint8_t> ob = opt.ToBytes();
  DnsMessage out;
  CHECK(DnsMessage::TryFromBytes(ob, out));
  CHECK(out.hasOpt);
  CHECK(out.optUdpSize == 1400);
  CHECK(out.optVersion == 1);
  CHECK(out.optFlags == 0x8000);
  DnsMessage unknown;
  unknown.flags = 0x8180;
  DnsAnswer ua;
  ua.name = "x.example";
  ua.type = 99;
  ua.noRdata = true;
  unknown.answers.push_back(ua);
  std::vector<uint8_t> ub = unknown.ToBytes();
  CHECK(DnsMessage::TryFromBytes(ub, out));
  CHECK(out.answers.size() == 1);
  CHECK(out.answers[0].noRdata);
  for (const char *alg :
       {"hmac-md5.sig-alg.reg.int.", "hmac-sha1.", "hmac-sha256."}) {
    DnsMessage t;
    t.id = 100;
    t.flags = 0x8180;
    t.questions.push_back(DnsQuestion{"example.com", 1, 1});
    t.tsig.present = true;
    t.tsig.keyName = "key1";
    t.tsig.algorithm = alg;
    t.tsig.timeSigned = 1234;
    t.tsig.originalId = 100;
    CHECK(t.SignTsig("s3cret"));
    std::vector<uint8_t> tb = t.ToBytes();
    CHECK(DnsMessage::TryFromBytes(tb, out));
    CHECK(out.tsig.present);
    CHECK(out.VerifyTsig("s3cret"));
    CHECK(!out.VerifyTsig("wrong"));
    out.tsig.mac[0] ^= 1;
    CHECK(!out.VerifyTsig("s3cret"));
  }
  std::vector<uint8_t> reqMac{1, 2, 3};
  DnsMessage signedMsg;
  signedMsg.tsig.present = true;
  signedMsg.tsig.keyName = "k";
  signedMsg.tsig.algorithm = "hmac-sha256.";
  CHECK(signedMsg.SignTsig("secret", &reqMac));
  CHECK(signedMsg.VerifyTsig("secret", &reqMac));
  CHECK(!signedMsg.VerifyTsig("secret"));
  CHECK(!DnsMessage::TsigAlgorithmValid("bad"));
  DnsMessage noAlg = signedMsg;
  noAlg.tsig.algorithm = "bad";
  CHECK(!noAlg.SignTsig("secret"));
  noAlg.tsig.present = false;
  CHECK(!noAlg.SignTsig("secret"));
  CHECK(!noAlg.VerifyTsig("secret"));
  std::vector<uint8_t> header(12, 0);
  CHECK(DnsMessage::TryFromBytes(header, out));
  header[5] = 65;
  CHECK(!DnsMessage::TryFromBytes(header, out));
  header.assign(12, 0);
  header[7] = 1;
  CHECK(!DnsMessage::TryFromBytes(header, out));
  header.assign(12, 0);
  header[9] = 65;
  CHECK(!DnsMessage::TryFromBytes(header, out));
  header.assign(12, 0);
  header[11] = 65;
  CHECK(!DnsMessage::TryFromBytes(header, out));
  std::vector<uint8_t> valid = signedMsg.ToBytes();
  for (std::size_t cut = 1; cut < valid.size(); cut += 11) {
    std::vector<uint8_t> part(valid.begin(),
                              valid.begin() + std::ptrdiff_t(cut));
    CHECK(!DnsMessage::TryFromBytes(part, out));
  }
}
static void TestRipMessage() {
  RipMessage m;
  m.command = RipMessage::kResponse;
  m.entries.push_back(RipEntry{Ipv4("10.0.0.0"), Ipv4("255.255.255.0"), 1, 42,
                               Ipv4("10.0.0.1")});
  m.entries.push_back(
      RipEntry{Ipv4("192.168.2.0"), Ipv4("255.255.255.0"), 2, 0, Ipv4::Any()});
  std::vector<uint8_t> b = m.ToBytes();
  CHECK(b.size() == 4 + 40);
  RipMessage out;
  CHECK(RipMessage::TryFromBytes(b, out));
  CHECK(out.command == RipMessage::kResponse);
  CHECK(out.entries.size() == 2);
  CHECK(out.entries[0].dst == Ipv4("10.0.0.0"));
  CHECK(out.entries[0].mask == Ipv4("255.255.255.0"));
  CHECK(out.entries[0].metric == 1);
  CHECK(out.entries[0].routeTag == 42);
  CHECK(out.entries[0].nextHop == Ipv4("10.0.0.1"));
  CHECK(out.entries[1].metric == 2);
  CHECK(!RipMessage::TryFromBytes(std::vector<uint8_t>(3, 0), out));
  std::vector<uint8_t> bad = b;
  bad.pop_back();
  CHECK(!RipMessage::TryFromBytes(bad, out));
  RipMessage inf;
  inf.entries.push_back(
      RipEntry{Ipv4("10.0.0.0"), Ipv4("255.0.0.0"), 20, 0, Ipv4::Any()});
  std::vector<uint8_t> ib = inf.ToBytes();
  CHECK(RipMessage::TryFromBytes(ib, out));
  CHECK(out.entries[0].metric == 16);
}
static void TestIpv6SubnetExtra() {
  Ipv6Subnet sn(Ipv6("2001:db8:abcd::1"), 48);
  CHECK(sn.ToString() == "2001:db8:abcd::/48");
  CHECK(sn.Contains(Ipv6("2001:db8:abcd::ffff")));
  CHECK(!sn.Contains(Ipv6("2001:db8:abce::1")));
  CHECK(sn.Mask() == Ipv6("ffff:ffff:ffff::"));
  Ipv6Subnet zero(Ipv6("2001:db8::1"), 0);
  CHECK(zero.Mask().IsAny());
  CHECK(zero.Contains(Ipv6("2001:db8::2")));
  CHECK(zero.Contains(Ipv6("3001::1")));
  Ipv6Subnet full(Ipv6("2001:db8::1"), 128);
  CHECK(full.Contains(Ipv6("2001:db8::1")));
  CHECK(!full.Contains(Ipv6("2001:db8::2")));
  for (uint8_t b : full.Mask().bytes)
    CHECK(b == 0xFF);
  Ipv6Subnet sixty(Ipv6("2001:db8:1::1"), 60);
  CHECK(sixty.Contains(Ipv6("2001:db8:1::f")));
  CHECK(!sixty.Contains(Ipv6("2001:db8:1:10::1")));
  Ipv6Subnet a(Ipv6("2001:db8::1"), 48);
  Ipv6Subnet b(Ipv6("2001:db8::1"), 49);
  Ipv6Subnet c(Ipv6("2001:db9::1"), 48);
  CHECK(a == Ipv6Subnet(Ipv6("2001:db8::2"), 48));
  CHECK(a < b);
  CHECK(a < c);
  CHECK(!(b < a));
  Ipv6Subnet parsed;
  CHECK(Ipv6Subnet::TryParse("2001:db8::1", parsed));
  CHECK(parsed.prefix == 128);
  CHECK(!Ipv6Subnet::TryParse("2001:db8::1/", parsed));
  CHECK(!Ipv6Subnet::TryParse("2001:db8::1/1234", parsed));
  CHECK(!Ipv6Subnet::TryParse("2001:db8::1/6x", parsed));
  CHECK(!Ipv6Subnet::TryParse("bad", parsed));
  bool threw = false;
  try {
    Ipv6Subnet invalid(Ipv6("2001:db8::1"), 129);
  } catch (const std::invalid_argument &) {
    threw = true;
  }
  CHECK(threw);
}
static void TestIpv6() {
  Ipv6 v;
  CHECK(Ipv6::TryParse("2001:db8::1", v));
  CHECK(v.ToString() == "2001:db8::1");
  CHECK(Ipv6::TryParse("::1", v));
  CHECK(v.ToString() == "::1");
  CHECK(Ipv6::TryParse("::", v));
  CHECK(v.IsAny());
  CHECK(v.ToString() == "::");
  CHECK(Ipv6::TryParse("2001:0db8:0000:0000:0000:0000:0000:0001", v));
  CHECK(v.ToString() == "2001:db8::1");
  CHECK(Ipv6::TryParse("::ffff:192.0.2.1", v));
  CHECK(v.ToString() == "::ffff:c000:201");
  CHECK(!Ipv6::TryParse("1::2::3", v));
  CHECK(!Ipv6::TryParse("12345::", v));
  CHECK(!Ipv6::TryParse("1:2:3:4:5:6:7:8:9", v));
  DnsMessage r;
  r.id = 20;
  r.flags = 0x8180;
  r.questions.push_back(
      DnsQuestion{"host.example.com", DnsMessage::kTypeAaaa, 1});
  DnsAnswer a;
  a.name = "host.example.com";
  a.type = DnsMessage::kTypeAaaa;
  a.ttl = 120;
  CHECK(Ipv6::TryParse("2001:db8::5", a.ip6));
  r.answers.push_back(a);
  std::vector<uint8_t> bytes = r.ToBytes();
  DnsMessage out;
  CHECK(DnsMessage::TryFromBytes(bytes, out));
  CHECK(out.answers.size() == 1);
  CHECK(out.answers[0].type == DnsMessage::kTypeAaaa);
  CHECK(out.answers[0].ttl == 120);
  CHECK(out.answers[0].ip6.ToString() == "2001:db8::5");
}
static void TestIpv6Extra() {
  Ipv6 v;
  CHECK(Ipv6::Parse("1:2:3:4:5:6:7:8").ToString() == "1:2:3:4:5:6:7:8");
  CHECK(Ipv6::Parse("1:0:3:4:5:6:7:8").ToString() == "1:0:3:4:5:6:7:8");
  CHECK(!Ipv6::TryParse("", v));
  CHECK(!Ipv6::TryParse(":", v));
  CHECK(!Ipv6::TryParse("1::2:3:4:5:6:7:8", v));
  CHECK(!Ipv6::TryParse("1:2:3:4:5:6:7", v));
  CHECK(!Ipv6::TryParse("gggg::1", v));
  CHECK(!Ipv6::TryParse("::192.0.2.1:1", v));
  CHECK(!Ipv6::TryParse("1::192.0.2.1:1", v));
  CHECK(!Ipv6::TryParse(std::string(70, 'a'), v));
  CHECK(!Ipv6::TryParse("1:2:3:4:5:6:7:8:9", v));
  CHECK(!Ipv6("::1").IsAny());
  bool threw = false;
  try {
    (void)Ipv6::Parse("bad::addr");
  } catch (const std::invalid_argument &) {
    threw = true;
  }
  CHECK(threw);
}
static void TestIpv6Packet() {
  Ipv6Subnet sn(Ipv6("2001:db8::1"), 64);
  CHECK(sn.Contains(Ipv6("2001:db8::abcd")));
  CHECK(!sn.Contains(Ipv6("2001:db9::1")));
  CHECK(sn.ToString() == "2001:db8::/64");
  Ipv6Subnet parsed;
  CHECK(Ipv6Subnet::TryParse("2001:db8:1::/48", parsed));
  CHECK(parsed.Contains(Ipv6("2001:db8:1::99")));
  CHECK(!Ipv6Subnet::TryParse("2001:db8::/129", parsed));
  Ipv6 src("2001:db8::1");
  Ipv6 dst("2001:db8::2");
  Ipv6Packet p(src, dst, Icmpv6Message::kNextHeader, {1, 2, 3, 4});
  std::vector<uint8_t> b = p.ToBytes();
  CHECK(b.size() == Ipv6Packet::kHeaderSize + 4);
  Ipv6Packet out;
  CHECK(Ipv6Packet::TryFromBytes(b, out));
  CHECK(out == p);
  CHECK(out.srcIp == src);
  CHECK(out.dstIp == dst);
  CHECK(out.nextHeader == Icmpv6Message::kNextHeader);
  CHECK(!Ipv6Packet::TryFromBytes(std::vector<uint8_t>(20, 0), out));
  Icmpv6Message echo;
  echo.type = Icmpv6Message::kEchoRequest;
  echo.id = 0x1234;
  echo.seq = 9;
  echo.payload = {5, 6, 7};
  std::vector<uint8_t> eb = echo.ToBytes(src, dst);
  Icmpv6Message eo;
  CHECK(Icmpv6Message::TryFromBytes(eb, src, dst, eo));
  CHECK(eo == echo);
  CHECK(!Icmpv6Message::TryFromBytes(
      std::vector<uint8_t>(eb.begin(), eb.end() - 1), src, dst, eo));
  Ipv6 mldGroup("ff3e::1234");
  Ipv6 mldDst = mldGroup;
  Icmpv6Message mld;
  mld.type = 131;
  mld.payload.assign(mldGroup.bytes.begin(), mldGroup.bytes.end());
  std::vector<uint8_t> mb = mld.ToBytes(src, mldDst);
  Icmpv6Message mo;
  CHECK(Icmpv6Message::TryFromBytes(mb, src, mldDst, mo));
  CHECK(mo.type == 131);
  CHECK(mo.payload == mld.payload);
  CHECK(mb.size() == 24);
  Icmpv6Message mld2;
  mld2.type = 143;
  mld2.seq = 1;
  mld2.payload = {1, 0, 0, 0};
  Ipv6 mldGroup2("ff3e::99");
  mld2.payload.insert(mld2.payload.end(), mldGroup2.bytes.begin(),
                      mldGroup2.bytes.end());
  std::vector<uint8_t> m2b = mld2.ToBytes(src, mldDst);
  Icmpv6Message m2o;
  CHECK(Icmpv6Message::TryFromBytes(m2b, src, mldDst, m2o));
  CHECK(m2o.seq == 1 && m2o.payload == mld2.payload);
  Icmpv6Message ns;
  ns.type = Icmpv6Message::kNeighborSolicit;
  ns.target = dst;
  ns.options = NdpLinkLayerOption(1, Mac("aa:bb:cc:dd:ee:ff"));
  std::vector<uint8_t> nb = ns.ToBytes(src, dst);
  Icmpv6Message no;
  CHECK(Icmpv6Message::TryFromBytes(nb, src, dst, no));
  CHECK(no.target == dst);
  Mac mac;
  CHECK(NdpParseLinkLayerOption(no.options, 1, mac));
  CHECK(mac == Mac("aa:bb:cc:dd:ee:ff"));
}
static void TestIpv6PacketExtra() {
  Ipv6 src("2001:db8::1"), dst("2001:db8::2");
  Ipv6Packet p(src, dst, 59, {1, 2, 3});
  p.trafficClass = 0xA5;
  p.flowLabel = 0x12345;
  p.hopLimit = 7;
  std::vector<uint8_t> b = p.ToBytes();
  Ipv6Packet out;
  CHECK(Ipv6Packet::TryFromBytes(b, out));
  CHECK(out.trafficClass == 0xA5);
  CHECK(out.flowLabel == 0x12345);
  CHECK(out.hopLimit == 7);
  CHECK(out == p);
  CHECK(out.ToString().find("->") != std::string::npos);
  b.push_back(0xEE);
  CHECK(Ipv6Packet::TryFromBytes(b, out));
  CHECK(out.payload.size() == 3);
  b[0] = 0x40;
  CHECK(!Ipv6Packet::TryFromBytes(b, out));
  b[0] = 0x60;
  b[4] = 0xFF;
  b[5] = 0xFF;
  CHECK(!Ipv6Packet::TryFromBytes(b, out));
  Ipv6Packet big(src, dst, 59, std::vector<uint8_t>(65536, 0));
  bool threw = false;
  try {
    (void)big.ToBytes();
  } catch (const std::length_error &) {
    threw = true;
  }
  CHECK(threw);
}
static void TestBgpMessage() {
  BgpMessage open;
  open.type = BgpMessage::Open;
  open.version = 4;
  open.myAs = 65001;
  open.holdTime = 90;
  open.bgpId = Ipv4("1.1.1.1");
  std::vector<uint8_t> b = open.ToBytes();
  BgpMessage out;
  CHECK(BgpMessage::TryFromBytes(b, out));
  CHECK(out == open);
  BgpMessage keep;
  keep.type = BgpMessage::Keepalive;
  b = keep.ToBytes();
  CHECK(BgpMessage::TryFromBytes(b, out));
  CHECK(out == keep);
  BgpMessage update;
  update.type = BgpMessage::Update;
  update.withdrawn.push_back(Ipv4Subnet(Ipv4("10.0.0.0"), 8));
  update.nlri.push_back(Ipv4Subnet(Ipv4("192.0.2.0"), 24));
  update.origin = 0;
  update.asPath = {65001, 65002};
  update.nextHop = Ipv4("10.0.0.1");
  update.hasLocalPref = true;
  update.localPref = 100;
  update.hasMed = true;
  update.med = 50;
  update.communities = {(65001u << 16) | 100u};
  update.extCommunities = {(uint64_t(0x0002) << 48) | (uint64_t(65001) << 32) |
                           7u};
  update.hasOriginatorId = true;
  update.originatorId = Ipv4("1.1.1.1");
  update.clusterList = {0x02020202u, 0x03030303u};
  b = update.ToBytes();
  CHECK(BgpMessage::TryFromBytes(b, out));
  CHECK(out == update);
  CHECK(out.nlri.size() == 1);
  CHECK(out.nlri[0].prefix == 24);
  CHECK(out.communities.size() == 1);
  CHECK(out.communities[0] == ((65001u << 16) | 100u));
  CHECK(out.hasOriginatorId);
  CHECK(out.originatorId == Ipv4("1.1.1.1"));
  CHECK(out.clusterList.size() == 2);
  CHECK(out.extCommunities.size() == 1);
  CHECK(out.extCommunities[0] == update.extCommunities[0]);
  BgpMessage note;
  note.type = BgpMessage::Notification;
  note.errorCode = 6;
  note.errorSubcode = 2;
  note.data = {1, 2, 3};
  b = note.ToBytes();
  CHECK(BgpMessage::TryFromBytes(b, out));
  CHECK(out == note);
  b[0] = 0;
  CHECK(!BgpMessage::TryFromBytes(b, out));
}
static void TestBgpExtra() {
  BgpMessage open;
  open.type = BgpMessage::Open;
  CHECK(open.ToString().find("OPEN") != std::string::npos);
  open.version = 3;
  std::vector<uint8_t> b = open.ToBytes();
  BgpMessage out;
  CHECK(!BgpMessage::TryFromBytes(b, out));
  BgpMessage keep;
  keep.type = BgpMessage::Keepalive;
  CHECK(keep.ToString().find("KEEPALIVE") != std::string::npos);
  b = keep.ToBytes();
  b.push_back(0);
  b[16] = 0;
  b[17] = 20;
  CHECK(!BgpMessage::TryFromBytes(b, out));
  BgpMessage note;
  note.type = BgpMessage::Notification;
  note.errorCode = 6;
  note.errorSubcode = 2;
  CHECK(note.ToString().find("NOTIFICATION") != std::string::npos);
  std::vector<uint8_t> shortNote(19, 0xFF);
  shortNote[16] = 0;
  shortNote[17] = 19;
  shortNote[18] = BgpMessage::Notification;
  CHECK(!BgpMessage::TryFromBytes(shortNote, out));
  BgpMessage update;
  update.type = BgpMessage::Update;
  CHECK(update.ToString().find("UPDATE") != std::string::npos);
  b = update.ToBytes();
  CHECK(BgpMessage::TryFromBytes(b, out));
  CHECK(out.type == BgpMessage::Update);
  update.nlri.push_back(Ipv4Subnet(Ipv4("0.0.0.0"), 0));
  update.nlri.push_back(Ipv4Subnet(Ipv4("192.0.2.1"), 32));
  b = update.ToBytes();
  CHECK(BgpMessage::TryFromBytes(b, out));
  CHECK(out.nlri.size() == 2);
  update.communities.clear();
  for (uint32_t i = 0; i < 100; ++i)
    update.communities.push_back((65001u << 16) | i);
  b = update.ToBytes();
  CHECK(BgpMessage::TryFromBytes(b, out));
  CHECK(out.communities.size() == 100);
  update.communities.clear();
  update.asPath.assign(300, 65001);
  b = update.ToBytes();
  CHECK(BgpMessage::TryFromBytes(b, out));
  CHECK(out.asPath.size() == 255);
  std::vector<uint8_t> badPrefix(24, 0xFF);
  badPrefix[16] = 0;
  badPrefix[17] = 24;
  badPrefix[18] = BgpMessage::Update;
  badPrefix[19] = 0;
  badPrefix[20] = 1;
  badPrefix[21] = 33;
  badPrefix[22] = 0;
  badPrefix[23] = 0;
  CHECK(!BgpMessage::TryFromBytes(badPrefix, out));
  std::vector<uint8_t> badAttr(24, 0xFF);
  badAttr[16] = 0;
  badAttr[17] = 24;
  badAttr[18] = BgpMessage::Update;
  badAttr[19] = 0;
  badAttr[20] = 0;
  badAttr[21] = 0;
  badAttr[22] = 1;
  badAttr[23] = 0x40;
  CHECK(!BgpMessage::TryFromBytes(badAttr, out));
  std::vector<uint8_t> badLen = b;
  badLen[16] = 0;
  badLen[17] = 18;
  CHECK(!BgpMessage::TryFromBytes(badLen, out));
  badLen[16] = 0x10;
  badLen[17] = 0x01;
  CHECK(!BgpMessage::TryFromBytes(badLen, out));
  std::vector<uint8_t> badType = b;
  badType[18] = 99;
  CHECK(!BgpMessage::TryFromBytes(badType, out));
}
static void TestBgp6() {
  BgpMessage u;
  u.type = BgpMessage::Update;
  u.origin = 0;
  u.asPath = {65001};
  u.nextHop6 = Ipv6("2001:db8:12::1");
  u.nlri6.push_back(Ipv6Subnet(Ipv6("2001:db8:1::1"), 64));
  u.withdrawn6.push_back(Ipv6Subnet(Ipv6("2001:db8:9::1"), 64));
  std::vector<uint8_t> b = u.ToBytes();
  BgpMessage out;
  CHECK(BgpMessage::TryFromBytes(b, out));
  CHECK(out.nlri6.size() == 1);
  CHECK(out.withdrawn6.size() == 1);
  CHECK(out.nextHop6 == Ipv6("2001:db8:12::1"));
  CHECK(out.nlri6[0] == Ipv6Subnet(Ipv6("2001:db8:1::1"), 64));
  Router r;
  Bgp6Path p;
  p.prefix = Ipv6Subnet(Ipv6("2001:db8:2::1"), 64);
  p.nextHop = Ipv6("2001:db8:12::2");
  p.peer = Ipv4("10.0.12.2");
  p.asPath = {65002};
  p.ebgp = true;
  r.BgpAddPath6(p);
  CHECK(r.bgp6Rib.size() == 1);
  CHECK(r.bgp6Rib[0].prefix == p.prefix);
  r.BgpWithdraw6(p.peer, p.prefix);
  CHECK(r.bgp6Rib.empty());
  r.BgpAddPath6(p);
  r.BgpWithdrawPeer6(p.peer);
  CHECK(r.bgp6Rib.empty());
}
static void TestBgpSelection() {
  Router r;
  BgpPath a;
  a.prefix = Ipv4Subnet(Ipv4("203.0.113.0"), 24);
  a.nextHop = Ipv4("10.0.0.2");
  a.peer = Ipv4("10.0.0.2");
  a.localPref = 100;
  a.asPath = {65002};
  r.BgpAddPath(a);
  CHECK(r.bgpRib.size() == 1);
  CHECK(r.bgpRib[0].peer == a.peer);
  BgpPath b = a;
  b.peer = Ipv4("10.0.0.3");
  b.nextHop = Ipv4("10.0.0.3");
  b.localPref = 200;
  b.asPath = {65002, 65010};
  r.BgpAddPath(b);
  CHECK(r.bgpRib.size() == 1);
  CHECK(r.bgpRib[0].peer == b.peer);
}
static void TestBgpPolicy() {
  Router r;
  Ipv4Subnet p(Ipv4("203.0.113.0"), 24);
  BgpFilter denyPrefix;
  denyPrefix.prefix = p;
  denyPrefix.permit = false;
  std::vector<BgpFilter> prefixes{denyPrefix};
  CHECK(!r.BgpFilterAllows(prefixes, p));
  CHECK(r.BgpFilterAllows(std::vector<BgpFilter>{}, p));
  BgpAsFilter denyAs;
  denyAs.asn = 65010;
  denyAs.permit = false;
  std::vector<BgpAsFilter> ases{denyAs};
  CHECK(!r.BgpAsFilterAllows(ases, {65002, 65010}));
  CHECK(r.BgpAsFilterAllows(ases, {65002}));
  BgpCommunityFilter denyCommunity;
  denyCommunity.community = (65001u << 16) | 100u;
  denyCommunity.permit = false;
  std::vector<BgpCommunityFilter> communities{denyCommunity};
  CHECK(!r.BgpCommunityFilterAllows(communities, {(65001u << 16) | 100u}));
  CHECK(r.BgpCommunityFilterAllows(communities, {(65002u << 16) | 200u}));
  BgpExtFilter denyExt;
  denyExt.value = (uint64_t(0x0002) << 48) | (uint64_t(65001) << 32) | 7u;
  denyExt.permit = false;
  std::vector<BgpExtFilter> extFilters{denyExt};
  CHECK(!r.BgpExtFilterAllows(extFilters, {denyExt.value}));
  CHECK(r.BgpExtFilterAllows(extFilters, {(uint64_t(0x0002) << 48) | 9u}));
  BgpPath path;
  path.prefix = p;
  path.peer = Ipv4("10.0.0.2");
  r.BgpAddPath(path);
  r.bgpInFilters[path.peer].push_back(denyPrefix);
  r.BgpReapplyPolicy();
  CHECK(r.bgpPaths.empty());
  CHECK(r.bgpRib.empty());
}
static void TestLldp() {
  LldpFrame f;
  f.chassis = Mac("aa:bb:cc:dd:ee:ff");
  f.portId = "p3";
  f.ttl = 120;
  f.systemName = "r1";
  std::vector<uint8_t> b = f.ToBytes();
  LldpFrame out;
  CHECK(LldpFrame::TryFromBytes(b, out));
  CHECK(out == f);
  CHECK(out.chassis == f.chassis);
  CHECK(out.portId == "p3");
  CHECK(LldpFrame::Multicast() == Mac("01:80:c2:00:00:0e"));
  CHECK(!LldpFrame::TryFromBytes(std::vector<uint8_t>(3, 0), out));
}
static void TestVrrp6Packet() {
  Vrrp6Packet p;
  p.vrid = 5;
  p.priority = 150;
  p.addresses = {Ipv6("2001:db8:1::254")};
  Ipv6 src("2001:db8:1::1"), dst("ff02::12");
  std::vector<uint8_t> b = p.ToBytes(src, dst);
  Vrrp6Packet out;
  CHECK(Vrrp6Packet::TryFromBytes(b, out, src, dst));
  CHECK(out == p);
  CHECK(out.addresses[0] == Ipv6("2001:db8:1::254"));
  b[6] ^= 0xFF;
  CHECK(!Vrrp6Packet::TryFromBytes(b, out, src, dst));
  b = p.ToBytes(src, dst);
  b[0] = 0x21;
  CHECK(!Vrrp6Packet::TryFromBytes(b, out, src, dst));
  b = p.ToBytes(src, dst);
  b[3] = 0;
  CHECK(!Vrrp6Packet::TryFromBytes(b, out, src, dst));
  b = p.ToBytes(src, dst);
  b.resize(20);
  CHECK(!Vrrp6Packet::TryFromBytes(b, out, src, dst));
}
static void TestVrrpPacket() {
  VrrpPacket p;
  p.vrid = 7;
  p.priority = 150;
  p.addresses = {Ipv4("10.0.0.254")};
  std::vector<uint8_t> b = p.ToBytes();
  VrrpPacket out;
  CHECK(VrrpPacket::TryFromBytes(b, out));
  CHECK(out == p);
  CHECK(out.vrid == 7);
  CHECK(out.addresses.size() == 1);
  CHECK(out.addresses[0] == Ipv4("10.0.0.254"));
  b[6] ^= 0xFF;
  CHECK(!VrrpPacket::TryFromBytes(b, out));
}
static void TestVrrpExtra() {
  VrrpPacket p;
  p.vrid = 3;
  p.priority = 120;
  p.checksum = 0;
  p.advertInterval = 2;
  p.count = 2;
  p.addresses = {Ipv4("10.0.0.254"), Ipv4("10.0.0.253")};
  std::vector<uint8_t> b = p.ToBytes();
  VrrpPacket out;
  CHECK(VrrpPacket::TryFromBytes(b, out));
  CHECK(out.addresses.size() == 2);
  CHECK(out.advertInterval == 2);
  CHECK(out == p);
  VrrpPacket diff = p;
  diff.priority = 1;
  CHECK(!(diff == p));
  std::vector<uint8_t> zeroCount = b;
  zeroCount[3] = 0;
  CHECK(!VrrpPacket::TryFromBytes(zeroCount, out));
  std::vector<uint8_t> badVersion = b;
  badVersion[0] = 0x11;
  CHECK(!VrrpPacket::TryFromBytes(badVersion, out));
  std::vector<uint8_t> badAuth = b;
  badAuth[4] = 1;
  CHECK(!VrrpPacket::TryFromBytes(badAuth, out));
  std::vector<uint8_t> shortAddrs(b.begin(), b.begin() + 10);
  CHECK(!VrrpPacket::TryFromBytes(shortAddrs, out));
}
static void TestLacpPacket() {
  LacpPacket p;
  p.actor.system = Mac("aa:bb:cc:dd:ee:ff");
  p.actor.key = 7;
  p.actor.port = 3;
  p.actor.state = 0x3D;
  p.partner.system = Mac("11:22:33:44:55:66");
  p.partner.key = 7;
  p.partner.port = 9;
  std::vector<uint8_t> b = p.ToBytes();
  LacpPacket out;
  CHECK(LacpPacket::TryFromBytes(b, out));
  CHECK(out == p);
  CHECK(out.actor.key == 7);
  CHECK(out.partner.port == 9);
  CHECK(!LacpPacket::TryFromBytes(std::vector<uint8_t>(4, 0), out));
}
static void TestRouterAdvert() {
  RaPrefixInfo info;
  info.prefix = Ipv6("2001:db8:1::");
  info.prefixLen = 64;
  std::vector<uint8_t> b = BuildRouterAdvert(1800, info);
  uint16_t lifetime = 0;
  RaPrefixInfo out;
  CHECK(ParseRouterAdvert(b, lifetime, out));
  CHECK(lifetime == 1800);
  CHECK(out.prefix == info.prefix);
  CHECK(out.prefixLen == 64);
  CHECK(out.autonomous);
  CHECK(!ParseRouterAdvert(std::vector<uint8_t>(4, 0), lifetime, out));
}
static void TestDhcpSnooping() {
  Switch sw;
  sw.dhcpSnooping = true;
  Port client;
  Port server;
  client.mac = Mac("aa:aa:aa:aa:aa:01");
  server.mac = Mac("aa:aa:aa:aa:aa:02");
  sw.portList.push_back(&client);
  sw.portList.push_back(&server);
  sw.dhcpTrusted[&server] = true;
  sw.arpInspection = true;
  auto frame = [](const DhcpMessage &m, const Mac &src, uint16_t sp,
                  uint16_t dp, Ipv4 sip, Ipv4 dip) {
    UdpDatagram u;
    u.srcPort = sp;
    u.dstPort = dp;
    u.payload = m.ToBytes();
    IpPacket ip(sip, dip, IpPacket::kUdp, u.ToBytes());
    return std::make_shared<const EthernetFrame>(
        Mac::Broadcast(), src, EthernetFrame::kIPv4, ip.ToBytes());
  };
  DhcpMessage req;
  req.op = DhcpMessage::BootRequest;
  req.type = DhcpMessage::Request;
  req.chaddr = client.mac;
  CHECK(sw.ProcessDhcpSnooping(
      &client,
      frame(req, client.mac, 68, 67, Ipv4::Any(), Ipv4("255.255.255.255"))));
  DhcpMessage ack;
  ack.op = DhcpMessage::BootReply;
  ack.type = DhcpMessage::Ack;
  ack.chaddr = client.mac;
  ack.yiaddr = Ipv4("10.0.0.100");
  ack.hasLease = true;
  ack.leaseTime = 300;
  CHECK(sw.ProcessDhcpSnooping(&server,
                               frame(ack, server.mac, 67, 68, Ipv4("10.0.0.1"),
                                     Ipv4("255.255.255.255"))));
  CHECK(sw.dhcpBindings.size() == 1);
  auto bit = sw.dhcpBindings.find(Ipv4("10.0.0.100"));
  CHECK(bit != sw.dhcpBindings.end());
  CHECK(bit->second.port == &client);
  ARP good = ARP::MakeRequest(Ipv4("10.0.0.100"), client.mac, Ipv4("10.0.0.1"));
  CHECK(sw.ArpInspectionAllows(&client, good));
  ARP bad = ARP::MakeRequest(Ipv4("10.0.0.100"), Mac("aa:aa:aa:aa:aa:99"),
                             Ipv4("10.0.0.1"));
  CHECK(!sw.ArpInspectionAllows(&client, bad));
  CHECK(sw.ArpInspectionAllows(&server, bad));
  CHECK(!sw.ProcessDhcpSnooping(&client,
                                frame(ack, server.mac, 67, 68, Ipv4("10.0.0.1"),
                                      Ipv4("255.255.255.255"))));
  DhcpMessage rel;
  rel.op = DhcpMessage::BootRequest;
  rel.type = DhcpMessage::Release;
  rel.chaddr = client.mac;
  CHECK(sw.ProcessDhcpSnooping(
      &client,
      frame(rel, client.mac, 68, 67, Ipv4("10.0.0.100"), Ipv4("10.0.0.1"))));
  CHECK(sw.dhcpBindings.empty());
}
static void TestIgmpMessage() {
  IgmpMessage m;
  m.type = IgmpMessage::kReport;
  m.group = Ipv4("239.1.1.1");
  std::vector<uint8_t> b = m.ToBytes();
  IgmpMessage out;
  CHECK(IgmpMessage::TryFromBytes(b, out));
  CHECK(out == m);
  CHECK(out.group == Ipv4("239.1.1.1"));
  b[2] ^= 0xFF;
  CHECK(!IgmpMessage::TryFromBytes(b, out));
}
static void TestSnmpMessage() {
  SnmpMessage req;
  req.pduType = SnmpMessage::kGetRequest;
  req.community = "public";
  req.requestId = 42;
  CHECK(SnmpMessage::ParseOid("1.3.6.1.2.1.1.5.0", req.oid));
  std::vector<uint8_t> b = req.ToBytes();
  SnmpMessage out;
  CHECK(SnmpMessage::TryFromBytes(b, out));
  CHECK(out == req);
  CHECK(SnmpMessage::OidString(out.oid) == "1.3.6.1.2.1.1.5.0");
  SnmpMessage resp = req;
  resp.pduType = SnmpMessage::kGetResponse;
  resp.valueType = SnmpMessage::kOctetString;
  resp.stringValue = "R1";
  b = resp.ToBytes();
  CHECK(SnmpMessage::TryFromBytes(b, out));
  CHECK(out.valueType == SnmpMessage::kOctetString);
  CHECK(out.stringValue == "R1");
  SnmpMessage set = req;
  set.pduType = SnmpMessage::kSetRequest;
  set.valueType = SnmpMessage::kOctetString;
  set.stringValue = "core1";
  b = set.ToBytes();
  CHECK(SnmpMessage::TryFromBytes(b, out));
  CHECK(out.pduType == SnmpMessage::kSetRequest);
  CHECK(out.stringValue == "core1");
  SnmpMessage trap;
  trap.pduType = SnmpMessage::kTrapV2;
  trap.community = "public";
  trap.requestId = 7;
  SnmpVarbind uptime;
  uptime.oid = {1, 3, 6, 1, 2, 1, 1, 3, 0};
  uptime.valueType = SnmpMessage::kTimeTicks;
  uptime.intValue = 1234;
  SnmpVarbind trapId;
  trapId.oid = {1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0};
  trapId.valueType = SnmpMessage::kOid;
  trapId.oidValue = {1, 3, 6, 1, 6, 3, 1, 1, 5, 1};
  trap.varbinds = {uptime, trapId};
  b = trap.ToBytes();
  CHECK(SnmpMessage::TryFromBytes(b, out));
  CHECK(out.pduType == SnmpMessage::kTrapV2);
  CHECK(out.varbinds.size() == 2);
  CHECK(out.varbinds[0].intValue == 1234);
  CHECK(out.varbinds[1].oidValue == trapId.oidValue);
  CHECK(!SnmpMessage::ParseOid("1.3.x", req.oid));
}
static void TestSnmpExtra() {
  SnmpMessage m;
  m.community = std::string(200, 'a');
  m.pduType = SnmpMessage::kGetResponse;
  m.requestId = -123;
  m.errorStatus = -1;
  m.errorIndex = 7;
  m.valueType = SnmpMessage::kOctetString;
  m.stringValue = std::string(200, 'b');
  CHECK(SnmpMessage::ParseOid("2.100.3", m.oid));
  std::vector<uint8_t> b = m.ToBytes();
  SnmpMessage out;
  CHECK(SnmpMessage::TryFromBytes(b, out));
  CHECK(out.community.size() == 200);
  CHECK(out.stringValue.size() == 200);
  CHECK(out.requestId == -123);
  CHECK(SnmpMessage::OidString(out.oid) == "2.100.3");
  m.valueType = SnmpMessage::kInteger;
  m.intValue = -123456;
  b = m.ToBytes();
  CHECK(SnmpMessage::TryFromBytes(b, out));
  CHECK(out.intValue == -123456);
  std::vector<uint32_t> oid;
  CHECK(SnmpMessage::ParseOid("0.1.2", oid));
  m.oid = oid;
  b = m.ToBytes();
  CHECK(SnmpMessage::TryFromBytes(b, out));
  CHECK(SnmpMessage::OidString(out.oid) == "0.1.2");
  CHECK(SnmpMessage::ParseOid("1.2.3", oid));
  m.oid = oid;
  b = m.ToBytes();
  CHECK(SnmpMessage::TryFromBytes(b, out));
  CHECK(SnmpMessage::OidString(out.oid) == "1.2.3");
  CHECK(!SnmpMessage::ParseOid("", oid));
  CHECK(!SnmpMessage::ParseOid("1", oid));
  CHECK(!SnmpMessage::ParseOid("1..2", oid));
  CHECK(!SnmpMessage::ParseOid("1.2.", oid));
  CHECK(!SnmpMessage::ParseOid("1.3.x", oid));
  CHECK(!SnmpMessage::ParseOid("1.4294967296.1", oid));
  CHECK(SnmpMessage::OidString({}).empty());
  SnmpMessage invalid = m;
  invalid.valueType = 0x7F;
  b = invalid.ToBytes();
  CHECK(SnmpMessage::TryFromBytes(b, out));
  CHECK(out.valueType == SnmpMessage::kNull);
  CHECK(!SnmpMessage::TryFromBytes({}, out));
  CHECK(!SnmpMessage::TryFromBytes(std::vector<uint8_t>(4, 0), out));
  b = m.ToBytes();
  for (std::size_t cut = 1; cut < b.size(); cut += 7) {
    std::vector<uint8_t> bad(b.begin(), b.begin() + std::ptrdiff_t(cut));
    CHECK(!SnmpMessage::TryFromBytes(bad, out));
  }
  SnmpMessage diff = m;
  diff.oid = {1, 3, 6};
  CHECK(!(m == diff));
}
static void TestSnmpV3Message() {
  std::vector<uint8_t> engine = {0x80, 0x00, 0x00, 0x04, 0x52, 0x31};
  std::vector<uint8_t> md5Key =
      SnmpV3Message::LocalizeKey("secret123", engine, true);
  std::vector<uint8_t> shaKey =
      SnmpV3Message::LocalizeKey("secret123", engine, false);
  CHECK(md5Key.size() == 16);
  CHECK(shaKey.size() == 20);
  CHECK(md5Key != shaKey);
  CHECK(SnmpV3Message::LocalizeKey("", engine, true).empty());
  SnmpV3Message msg;
  msg.msgId = 77;
  msg.flags = SnmpV3Message::kAuthFlag;
  msg.security.engineId = engine;
  msg.security.boots = 1;
  msg.security.time = 5;
  msg.security.user = "admin";
  msg.security.authParams.assign(12, 0);
  msg.contextEngineId = engine;
  msg.pdu.pduType = SnmpMessage::kGetRequest;
  msg.pdu.requestId = 77;
  msg.pdu.oid = {1, 3, 6, 1, 2, 1, 1, 5, 0};
  std::vector<uint8_t> bytes = msg.ToBytes(md5Key, true);
  SnmpV3Message out;
  CHECK(SnmpV3Message::TryFromBytes(bytes, out, md5Key, true));
  CHECK(out.msgId == 77);
  CHECK(out.security.user == "admin");
  CHECK(out.security.engineId == engine);
  CHECK(out.pdu.pduType == SnmpMessage::kGetRequest);
  CHECK(out.pdu.oid == msg.pdu.oid);
  CHECK(!SnmpV3Message::TryFromBytes(bytes, out, shaKey, false));
  std::vector<uint8_t> shaBytes = msg.ToBytes(shaKey, false);
  CHECK(SnmpV3Message::TryFromBytes(shaBytes, out, shaKey, false));
  SnmpV3Message discovery;
  discovery.msgId = 1;
  discovery.pdu.pduType = SnmpMessage::kGetRequest;
  discovery.pdu.requestId = 1;
  discovery.pdu.oid = {1, 3, 6, 1, 2, 1, 1, 5, 0};
  std::vector<uint8_t> db = discovery.ToBytes();
  CHECK(SnmpV3Message::TryFromBytes(db, out));
  CHECK(out.security.engineId.empty());
  CHECK(out.security.user.empty());
}
static void TestIpsecAh() {
  Ipv6 src("2001:db8::1");
  Ipv6 dst("2001:db8::2");
  IpsecAh ah;
  ah.nextHeader = 89;
  ah.spi = 100;
  ah.seq = 7;
  ah.payload = {1, 2, 3, 4, 5, 6, 7, 8};
  CHECK(IpsecAh::IcvLength("md5") == 12);
  CHECK(IpsecAh::IcvLength("sha1") == 12);
  CHECK(IpsecAh::IcvLength("sha256") == 16);
  CHECK(IpsecAh::IcvLength("none") == 0);
  std::vector<uint8_t> b = ah.ToBytes(src, dst, "md5", "secret");
  IpsecAh out;
  CHECK(IpsecAh::TryFromBytes(b, src, dst, "md5", "secret", out));
  CHECK(out.nextHeader == 89);
  CHECK(out.spi == 100);
  CHECK(out.seq == 7);
  CHECK(out.payload == ah.payload);
  CHECK(!IpsecAh::TryFromBytes(b, src, dst, "md5", "other", out));
  CHECK(!IpsecAh::TryFromBytes(b, src, dst, "sha1", "secret", out));
  std::vector<uint8_t> tampered = b;
  tampered[15] ^= 0x01;
  CHECK(!IpsecAh::TryFromBytes(tampered, src, dst, "md5", "secret", out));
  std::vector<uint8_t> s1 = ah.ToBytes(src, dst, "sha1", "secret");
  CHECK(IpsecAh::TryFromBytes(s1, src, dst, "sha1", "secret", out));
  CHECK(out.payload == ah.payload);
  std::vector<uint8_t> s256 = ah.ToBytes(src, dst, "sha256", "secret");
  CHECK(IpsecAh::TryFromBytes(s256, src, dst, "sha256", "secret", out));
  CHECK(IpsecAh::TryFromBytes(s256, src, dst, "sha256", "secret", out));
  CHECK(!IpsecAh::TryFromBytes(std::vector<uint8_t>(8, 0), src, dst, "md5",
                               "secret", out));
}
static void TestByteIO() {
  std::vector<uint8_t> b;
  ByteIO::AppendU8(b, 0xAB);
  ByteIO::AppendU16(b, 0x1234);
  ByteIO::AppendU32(b, 0x89ABCDEFu);
  ByteIO::AppendIpv4(b, Ipv4("10.1.2.3"));
  ByteIO::AppendMac(b, Mac(0x00, 0x11, 0x22, 0x33, 0x44, 0x55));
  CHECK(b.size() == 1 + 2 + 4 + 4 + 6);
  CHECK(ByteIO::ReadU8(b, 0) == 0xAB);
  CHECK(ByteIO::ReadU16(b, 1) == 0x1234);
  CHECK(ByteIO::ReadU32(b, 3) == 0x89ABCDEFu);
  CHECK(ByteIO::ReadIpv4(b, 7) == Ipv4("10.1.2.3"));
  CHECK(ByteIO::ReadMac(b, 11) == Mac(0x00, 0x11, 0x22, 0x33, 0x44, 0x55));
  std::vector<uint8_t> z;
  ByteIO::AppendU16(z, 0);
  ByteIO::AppendU32(z, 0);
  CHECK(ByteIO::ReadU16(z, 0) == 0);
  CHECK(ByteIO::ReadU32(z, 2) == 0);
  ByteIO::AppendU32(z, 0xFFFFFFFFu);
  CHECK(ByteIO::ReadU32(z, 6) == 0xFFFFFFFFu);
}
static void TestPimUtil() {
  struct N {
    Ipv4 ip;
    uint8_t priority = 1;
    uint64_t expires = 0;
  };
  std::map<Port *, std::vector<N>> nbrs;
  PimNbrUtil::Hear(nbrs, nullptr, Ipv4("10.0.0.2"), 10, 100);
  PimNbrUtil::Hear(nbrs, nullptr, Ipv4("10.0.0.3"), 20, 100);
  PimNbrUtil::Hear(nbrs, nullptr, Ipv4("10.0.0.2"), 30, 200);
  CHECK(nbrs[nullptr].size() == 2);
  Ipv4 dr = PimNbrUtil::Elect(
      nbrs[nullptr], Ipv4("10.0.0.1"), 1,
      [](const Ipv4 &a, const Ipv4 &b) { return a.value < b.value; });
  CHECK(dr == Ipv4("10.0.0.2"));
  PimNbrUtil::Expire(nbrs, 250);
  CHECK(nbrs[nullptr].size() == 1);
  struct Adv {
    Ipv4 rp, group;
    uint8_t priority = 0, prefixLen = 0;
  };
  std::vector<Adv> set;
  Adv a;
  a.rp = Ipv4("10.0.0.2");
  a.group = Ipv4("224.0.0.0");
  a.priority = 10;
  a.prefixLen = 4;
  Adv b = a;
  b.rp = Ipv4("10.0.0.3");
  b.priority = 20;
  PimRp::Upsert(set, a);
  PimRp::Upsert(set, b);
  CHECK(set.size() == 2);
  auto contains = [](const Ipv4 &g, uint8_t len, const Ipv4 &target) {
    uint32_t mask = len ? (~0u << (32 - len)) : 0;
    return (g.value & mask) == (target.value & mask);
  };
  const Adv *best = PimRp::BestForGroup(
      set, Ipv4("239.1.1.1"), contains,
      [](const Ipv4 &x, const Ipv4 &y) { return x.value < y.value; });
  CHECK(best != nullptr);
  CHECK(best->rp == Ipv4("10.0.0.3"));
  CHECK(PimRp::SameSet(set, set));
  CHECK(PimRp::Hash(Ipv4("239.1.1.1"), Ipv4("10.0.0.2")) ==
        PimRp::Hash(Ipv4("239.1.1.1"), Ipv4("10.0.0.2")));
  std::vector<Adv> empty;
  CHECK(PimRp::BestForGroup(empty, Ipv4("239.1.1.1"), contains,
                            [](const Ipv4 &x, const Ipv4 &y) {
                              return x.value < y.value;
                            }) == nullptr);
  Adv narrow = b;
  narrow.group = Ipv4("239.1.0.0");
  narrow.prefixLen = 16;
  PimRp::Upsert(set, narrow);
  const Adv *longest = PimRp::BestForGroup(
      set, Ipv4("239.1.1.1"), contains,
      [](const Ipv4 &x, const Ipv4 &y) { return x.value < y.value; });
  CHECK(longest != nullptr);
  CHECK(longest->prefixLen == 16);
  Adv update = narrow;
  update.priority = 99;
  PimRp::Upsert(set, update);
  CHECK(set.size() == 3);
  std::vector<Adv> other = set;
  other[0].priority = uint8_t(other[0].priority + 1);
  CHECK(!PimRp::SameSet(set, other));
  CHECK(PimRp::Hash(Ipv6("ff3e::1"), Ipv6("2001:db8::1")) ==
        PimRp::Hash(Ipv6("ff3e::1"), Ipv6("2001:db8::1")));
  auto boot = PimRp::EncodeBootstrap(Ipv4("10.0.0.1"), 7, set);
  Ipv4 bsr;
  uint8_t pri = 0;
  std::vector<Adv> decoded;
  CHECK(PimRp::DecodeBootstrap(boot, bsr, pri, decoded));
  CHECK(bsr == Ipv4("10.0.0.1"));
  CHECK(pri == 7);
  CHECK(PimRp::SameSet(set, decoded));
  CHECK(!PimRp::DecodeBootstrap(std::vector<uint8_t>(3, 0), bsr, pri, decoded));
}
static void TestSwitchSnoop() {
  Engine e;
  Topology t;
  t.SetEngine(&e);
  t.AddSwitch("S");
  Port *p0 = t.AddPort("S", Mac("02:00:00:00:00:01"));
  Port *p1 = t.AddPort("S", Mac("02:00:00:00:00:02"));
  Switch *s = dynamic_cast<Switch *>(t.FindDevice("S"));
  CHECK(s != nullptr);
  Ipv4 g4("239.1.1.1");
  IgmpMessage rep;
  rep.type = IgmpMessage::kReport;
  rep.group = g4;
  IpPacket ip(Ipv4("10.0.0.1"), g4, IpPacket::kIgmp, rep.ToBytes());
  s->HandleIgmp(p0, 7, ip);
  CHECK((s->igmpMembers[{7, g4}].count(p0) == 1));
  IgmpMessage leave;
  leave.type = IgmpMessage::kLeave;
  leave.group = g4;
  IpPacket ip2(Ipv4("10.0.0.1"), g4, IpPacket::kIgmp, leave.ToBytes());
  s->HandleIgmp(p0, 7, ip2);
  CHECK((s->igmpMembers.count({7, g4}) == 0));
  Ipv6 src("fe80::1"), dst("ff02::16");
  Ipv6 g6("ff3e::1234");
  Icmpv6Message m1;
  m1.type = 131;
  m1.payload.assign(g6.bytes.begin(), g6.bytes.end());
  Ipv6Packet p1pkt(src, g6, 58, m1.ToBytes(src, g6));
  s->HandleMld(p1, p1pkt);
  CHECK(s->mldMembers[g6].count(p1) == 1);
  Icmpv6Message m2;
  m2.type = 132;
  m2.payload.assign(g6.bytes.begin(), g6.bytes.end());
  Ipv6Packet p2pkt(src, g6, 58, m2.ToBytes(src, g6));
  s->HandleMld(p1, p2pkt);
  CHECK(s->mldMembers.count(g6) == 0);
  Icmpv6Message v2;
  v2.type = 143;
  v2.seq = 1;
  v2.payload = {2, 0, 0, 0};
  v2.payload.insert(v2.payload.end(), g6.bytes.begin(), g6.bytes.end());
  Ipv6Packet p3pkt(src, dst, 58, v2.ToBytes(src, dst));
  s->HandleMld(p1, p3pkt);
  CHECK(s->mldMembers[g6].count(p1) == 1);
  Icmpv6Message v3;
  v3.type = 143;
  v3.seq = 1;
  v3.payload = {3, 0, 0, 0};
  v3.payload.insert(v3.payload.end(), g6.bytes.begin(), g6.bytes.end());
  Ipv6Packet p4pkt(src, dst, 58, v3.ToBytes(src, dst));
  s->HandleMld(p1, p4pkt);
  CHECK(s->mldMembers.count(g6) == 0);
}
static void TestLineEditorHistory() {
  std::string path = TmpPath("yanas_history_unit.txt");
  std::remove(path.c_str());
  LineEditor::AddHistory("");
  LineEditor::AddHistory("one");
  LineEditor::AddHistory("one");
  LineEditor::AddHistory("two");
  std::vector<std::string> h = LineEditor::History();
  CHECK(h.size() >= 2);
  CHECK(h.back() == "two");
  LineEditor::SaveHistory(path);
  LineEditor::LoadHistory(path);
  h = LineEditor::History();
  CHECK(h.size() >= 2);
  CHECK(h.back() == "two");
  for (int i = 0; i < 520; ++i)
    LineEditor::AddHistory("line" + std::to_string(i));
  CHECK(LineEditor::History().size() == 500);
  std::remove(path.c_str());
}
static void TestScaffold() {
  std::string dir = TmpPath("ysn_scaffold_test");
  std::filesystem::remove_all(dir);
  std::string err;
  std::vector<std::string> created;
  CHECK(Scaffold::Init(dir, "basic", false, err, created));
  CHECK(created.size() == 4);
  CHECK(std::filesystem::exists(dir + "/lab.txt"));
  CHECK(std::filesystem::exists(dir + "/README.md"));
  CHECK(!Scaffold::Init(dir, "basic", false, err, created));
  CHECK(Scaffold::Init(dir, "ospf6", true, err, created));
  std::filesystem::remove_all(dir);
}
static void TestMalformedParsers() {
  std::mt19937 rng(0x5EED1234u);
  std::uniform_int_distribution<int> lenDist(0, 80);
  std::uniform_int_distribution<int> byteDist(0, 255);
  for (int i = 0; i < 100; ++i) {
    std::vector<uint8_t> buf(std::size_t(lenDist(rng)));
    for (uint8_t &b : buf)
      b = uint8_t(byteDist(rng));
    EthernetFrame ef;
    (void)EthernetFrame::TryFromBytes(buf, ef);
    ARP arp;
    (void)ARP::TryFromBytes(buf, arp);
    IpPacket ip;
    (void)IpPacket::TryFromBytes(buf, ip);
    IcmpMessage icmp;
    (void)IcmpMessage::TryFromBytes(buf, icmp);
    Ipv6Packet ip6;
    (void)Ipv6Packet::TryFromBytes(buf, ip6);
    Icmpv6Message icmp6;
    (void)Icmpv6Message::TryFromBytes(buf, Ipv6(), Ipv6(), icmp6);
    BgpMessage bgp;
    (void)BgpMessage::TryFromBytes(buf, bgp);
    VrrpPacket vrrp;
    (void)VrrpPacket::TryFromBytes(buf, vrrp);
    Vrrp6Packet vrrp6;
    (void)Vrrp6Packet::TryFromBytes(buf, vrrp6, Ipv6(), Ipv6());
    LacpPacket lacp;
    (void)LacpPacket::TryFromBytes(buf, lacp);
    IgmpMessage igmp;
    (void)IgmpMessage::TryFromBytes(buf, igmp);
    SnmpMessage snmp;
    (void)SnmpMessage::TryFromBytes(buf, snmp);
    SnmpV3Message snmp3;
    (void)SnmpV3Message::TryFromBytes(buf, snmp3);
    PimMessage pim;
    (void)PimMessage::TryFromBytes(buf, pim);
    Pim6Message pim6;
    (void)Pim6Message::TryFromBytes(buf, pim6);
    IpsecAh ah;
    (void)IpsecAh::TryFromBytes(buf, Ipv6(), Ipv6(), "sha1", "key", ah);
    Dhcp6Message dhcp6;
    (void)Dhcp6Message::TryFromBytes(buf, dhcp6);
    DhcpMessage dhcp;
    (void)DhcpMessage::TryFromBytes(buf, dhcp);
    UdpDatagram udp;
    (void)UdpDatagram::TryFromBytes(buf, udp);
    TcpSegment tcp;
    (void)TcpSegment::TryFromBytes(buf, tcp);
    DnsMessage dns;
    (void)DnsMessage::TryFromBytes(buf, dns);
    OspfPacket ospf;
    (void)OspfPacket::TryFromBytes(buf, ospf);
    Ospf6Packet ospf6;
    (void)Ospf6Packet::TryFromBytes(buf, ospf6);
  }
  CHECK(true);
}
static void TestExperimentSpec() {
  ExperimentSpec spec;
  spec.devices.push_back(DeviceSpec{"PC1", "end"});
  spec.devices.push_back(DeviceSpec{"SW1", "switch"});
  PortSpec p1;
  p1.device = "PC1";
  p1.mac = "aa:aa:aa:aa:aa:01";
  p1.ip = "10.0.0.1";
  p1.prefix = 24;
  spec.ports.push_back(p1);
  PortSpec p2;
  p2.device = "SW1";
  p2.mac = "11:11:11:11:11:01";
  p2.ip6 = "2001:db8::1";
  p2.prefix6 = 64;
  p2.vlan = 10;
  p2.tagged = true;
  spec.ports.push_back(p2);
  spec.links.push_back(LinkSpec{"PC1", 0, "SW1", 0, 3});
  spec.switches.push_back(SwitchSpec{"SW1", 4096, "rstp", true});
  spec.routes.push_back(RouteSpec{"R1", "10.1.0.0/24", "10.0.0.2"});
  spec.routes6.push_back(RouteSpec{"R1", "2001:db8:1::/64", "2001:db8::2"});
  spec.queues.push_back(QueueSpec{"SW1:0", 0, 5, 1000, 200});
  std::vector<std::string> cmds;
  AppendTopologyCommands(spec, cmds);
  CHECK(cmds.size() == 13);
  CHECK(cmds[0] == "add-device PC1 end");
  CHECK(cmds[1] == "add-device SW1 switch");
  CHECK(cmds[2] == "add-port PC1 aa:aa:aa:aa:aa:01 10.0.0.1/24");
  CHECK(cmds[3] == "add-port SW1 11:11:11:11:11:01");
  CHECK(cmds[4] == "set-ip6 SW1:0 2001:db8::1/64");
  CHECK(cmds[5] == "set-trunk SW1:0 10");
  CHECK(cmds[6] == "connect PC1:0 SW1:0 3ns");
  CHECK(cmds[7] == "set-bridge SW1 4096");
  CHECK(cmds[8] == "set-stp-mode SW1 rstp");
  CHECK(cmds[9] == "set-stp SW1 on");
  CHECK(cmds[10] == "add-route R1 10.1.0.0/24 10.0.0.2");
  CHECK(cmds[11] == "add-route6 R1 2001:db8:1::/64 2001:db8::2");
  CHECK(cmds[12] == "port-queue SW1:0 on 1000 5 ecn 200");
}

static void TestCommandCatalog() {
  const std::vector<CommandInfo> &cmds = Commands();
  CHECK(cmds.size() >= 200);
  std::set<std::string> names;
  for (const CommandInfo &c : cmds) {
    CHECK(!c.name.empty());
    CHECK(names.insert(std::string(c.name)).second);
  }
  const CommandInfo *dev = FindCommand("add-device");
  CHECK(dev != nullptr);
  CHECK(std::string(dev->usage).find("add-device") != std::string::npos);
  CHECK(FindCommand("no-such-command") == nullptr);
  std::vector<std::string> bgp = CompleteCommand("bgp");
  CHECK(!bgp.empty());
  for (const std::string &s : bgp)
    CHECK(s.compare(0, 3, "bgp") == 0);
  CHECK(!CompleteCommand("zzzz-no-match").size());
}

static void TestLint() {
  Engine e;
  Topology t;
  t.SetEngine(&e);
  t.AddEndDevice("PC1");
  t.AddEndDevice("PC2");
  t.AddRouter("R1");
  t.AddPort("PC1", Mac("02:00:00:00:00:01"), Ipv4("10.0.0.1"), 24);
  t.AddPort("PC2", Mac("02:00:00:00:00:01"), Ipv4("10.0.0.1"), 24);
  t.AddPort("R1", Mac("02:00:00:00:00:02"), Ipv4("10.0.0.254"), 24);
  EndDevice *pc1 = dynamic_cast<EndDevice *>(t.FindDevice("PC1"));
  pc1->SetGateway(Ipv4("10.9.9.9"));
  Router *r = dynamic_cast<Router *>(t.FindDevice("R1"));
  r->ospfEnabled = true;
  Route bad;
  bad.dst = Ipv4Subnet("192.168.0.0/24");
  bad.nextHop = Ipv4("10.9.9.9");
  bad.direct = false;
  bad.metric = 1;
  r->routeTable.push_back(bad);
  std::ostringstream out;
  CHECK(LintTopology(t, false, out) != 0);
  CHECK(out.str().find("duplicate") != std::string::npos);
  CHECK(out.str().find("unreachable") != std::string::npos);
  out.str("");
  CHECK(LintTopology(t, true, out) != 0);
  CHECK(out.str().find("warn:") != std::string::npos);
  Topology clean;
  clean.SetEngine(&e);
  clean.AddEndDevice("A");
  clean.AddEndDevice("B");
  clean.AddPort("A", Mac("02:00:00:00:00:11"), Ipv4("10.1.0.1"), 24);
  clean.AddPort("B", Mac("02:00:00:00:00:12"), Ipv4("10.1.0.2"), 24);
  clean.Connect("A", 0, "B", 0);
  out.str("");
  CHECK(LintTopology(clean, true, out) == 0);
}
static void TestDropReasonNames() {
  std::vector<DropReason> reasons = {
      DropReason::LinkDown, DropReason::Loss,       DropReason::Mtu,
      DropReason::Acl,      DropReason::Ttl,        DropReason::NoRoute,
      DropReason::NoEgress, DropReason::ArpPending, DropReason::Fragment,
      DropReason::Stp,      DropReason::Vlan,       DropReason::Parse,
      DropReason::Resource, DropReason::Security,   DropReason::Storm,
      DropReason::Lacp,     DropReason::BpduGuard,  DropReason::DhcpSnooping,
      DropReason::Qos,      DropReason::None};
  for (DropReason r : reasons)
    CHECK(DropReasonName(r) != nullptr);
}
static void TestLinkImpair() {
  Engine e;
  Topology t;
  t.SetEngine(&e);
  t.AddEndDevice("A");
  t.AddEndDevice("B");
  t.AddPort("A", Mac("02:00:00:00:30:01"), Ipv4("10.30.0.1"), 24);
  t.AddPort("B", Mac("02:00:00:00:30:02"), Ipv4("10.30.0.2"), 24);
  Link *l = t.Connect("A", 0, "B", 0, 5);
  CHECK(l != nullptr);
  CHECK(l->IsConnected());
  CHECK(l->Other(t.FindPort("A", 0)) == t.FindPort("B", 0));
  l->SetDelay(10);
  CHECK(l->delay == 10);
  l->SetLoss(10);
  CHECK(l->lossPct == 10);
  l->SetDup(5);
  CHECK(l->dupPct == 5);
  l->SetJitter(3);
  CHECK(l->jitter == 3);
  l->SetMtu(900);
  CHECK(l->mtu == 900);
  l->SetUp(false);
  CHECK(!l->enabled);
  l->SetUp(true);
  CHECK(l->enabled);
  l->ClearImpair();
  CHECK(l->lossPct == 0 && l->dupPct == 0 && l->jitter == 0);
  l->SetLoss(100);
  Capture([&]() {
    t.FindPort("A", 0)->Send(std::make_shared<const EthernetFrame>(
        Mac("02:00:00:00:30:02"), Mac("02:00:00:00:30:01"),
        EthernetFrame::kIPv4, std::vector<uint8_t>(20, 0)));
  });
  e.RunUntil(Seconds(100));
  l->ClearImpair();
  l->SetLoss(0);
  l->SetDup(100);
  l->SetJitter(5);
  Capture([&]() {
    t.FindPort("A", 0)->Send(std::make_shared<const EthernetFrame>(
        Mac("02:00:00:00:30:02"), Mac("02:00:00:00:30:01"),
        EthernetFrame::kIPv4, std::vector<uint8_t>(20, 0)));
  });
  e.RunUntil(Seconds(200));
  l->ClearImpair();
}
static void TestLinkRate() {
  Engine e;
  Topology t;
  t.AddEndDevice("A");
  t.AddEndDevice("B");
  t.AddPort("A", Mac("02:00:00:00:31:01"), Ipv4("10.31.0.1"), 24);
  t.AddPort("B", Mac("02:00:00:00:31:02"), Ipv4("10.31.0.2"), 24);
  Link *l = t.Connect("A", 0, "B", 0, Seconds(1));
  t.SetEngine(&e);
  CHECK(l != nullptr);
  CHECK(l->rateBps == 10000000000ull);
  auto frame = std::make_shared<const EthernetFrame>(
      Mac("02:00:00:00:31:02"), Mac("02:00:00:00:31:01"),
      EthernetFrame::kIPv4, std::vector<uint8_t>(1500, 0));
  CHECK(l->SerializationTicks(*frame) == 1220);
  l->SetRate(100000000000ull);
  CHECK(l->SerializationTicks(*frame) == 122);
  l->SetRate(400000000000ull);
  CHECK(l->SerializationTicks(*frame) == 30);
  l->SetRate(0);
  CHECK(l->SerializationTicks(*frame) == 0);
  l->SetRate(10000000000ull);
  EthernetFrame tagged = frame->WithVlan(10, 0, false);
  CHECK(l->SerializationTicks(tagged) == 1224);
  l->SetDelay(0);
  Port *pa = t.FindPort("A", 0);
  Port *pb = t.FindPort("B", 0);
  pa->Send(frame);
  e.RunUntil(10000);
  CHECK(e.Now() == 1220);
  e.Reset();
  l->busyUntil[0] = 0;
  l->busyUntil[1] = 0;
  pa->Send(frame);
  pa->Send(frame);
  e.RunUntil(10000);
  CHECK(e.Now() == 2440);
  e.Reset();
  l->busyUntil[0] = 0;
  l->busyUntil[1] = 0;
  pa->Send(frame);
  pb->Send(frame);
  e.RunUntil(10000);
  CHECK(e.Now() == 1220);
  l->SetRate(0);
  e.Reset();
  l->busyUntil[0] = 0;
  l->busyUntil[1] = 0;
  pa->Send(frame);
  pa->Send(frame);
  e.RunUntil(10000);
  CHECK(e.Now() == 0);
}
static void TestAes() {
  std::array<uint8_t, 16> key{}, plain{}, expected{};
  for (int i = 0; i < 16; ++i)
    key[i] = uint8_t(i);
  for (int i = 0; i < 16; ++i)
    plain[i] = uint8_t(i * 0x11);
  const uint8_t exp[16] = {0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
                           0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a};
  for (int i = 0; i < 16; ++i)
    expected[i] = exp[i];
  CHECK(AesEncryptBlock(key, plain) == expected);
  std::array<uint8_t, 16> iv{};
  for (int i = 0; i < 16; ++i)
    iv[i] = uint8_t(0x10 + i);
  std::vector<uint8_t> data = {1,  2,  3,  4,  5,  6,  7,  8,  9,  10,
                               11, 12, 13, 14, 15, 16, 17, 18, 19, 20};
  std::vector<uint8_t> cipher = AesCfbEncrypt(key, iv, data);
  CHECK(cipher.size() == data.size());
  CHECK(cipher != data);
  CHECK(AesCfbDecrypt(key, iv, cipher) == data);
}
static void TestSnmpV3Privacy() {
  std::vector<uint8_t> engine = {0x80, 0x00, 0x00, 0x04, 0x52, 0x32};
  std::vector<uint8_t> auth =
      SnmpV3Message::LocalizeKey("secret123", engine, true);
  std::vector<uint8_t> priv =
      SnmpV3Message::LocalizePrivacyKey("secret123", engine, true);
  CHECK(priv.size() == 16);
  SnmpV3Message msg;
  msg.msgId = 99;
  msg.flags = SnmpV3Message::kAuthFlag | SnmpV3Message::kPrivFlag;
  msg.security.engineId = engine;
  msg.security.boots = 1;
  msg.security.time = 9;
  msg.security.user = "admin";
  msg.security.authParams.assign(12, 0);
  msg.security.privParams = {0, 0, 0, 0, 0, 0, 0, 5};
  msg.contextEngineId = engine;
  msg.pdu.pduType = SnmpMessage::kGetRequest;
  msg.pdu.requestId = 99;
  msg.pdu.oid = {1, 3, 6, 1, 2, 1, 1, 5, 0};
  std::vector<uint8_t> bytes = msg.ToBytes(auth, true, priv);
  SnmpV3Message out;
  CHECK(SnmpV3Message::TryFromBytes(bytes, out, auth, true, priv));
  CHECK(out.flags == msg.flags);
  CHECK(out.pdu.oid == msg.pdu.oid);
  std::vector<uint8_t> bad = priv;
  bad[0] ^= 0xff;
  CHECK(!SnmpV3Message::TryFromBytes(bytes, out, auth, true, bad));
}
static void TestPimMessage() {
  PimMessage hello;
  hello.type = PimMessage::kHello;
  PimMessage out;
  CHECK(PimMessage::TryFromBytes(hello.ToBytes(), out));
  PimMessage join;
  join.type = PimMessage::kJoinPrune;
  join.action = 1;
  join.group = Ipv4("239.1.1.1");
  join.upstream = Ipv4("10.0.0.1");
  join.source = Ipv4::Any();
  CHECK(PimMessage::TryFromBytes(join.ToBytes(), out));
  CHECK(out == join);
  PimMessage reg;
  reg.type = PimMessage::kRegister;
  reg.group = Ipv4("239.2.2.2");
  reg.source = Ipv4("10.0.1.1");
  reg.payload = {1, 2, 3, 4, 5};
  std::vector<uint8_t> rb = reg.ToBytes();
  CHECK(PimMessage::TryFromBytes(rb, out));
  CHECK(out == reg);
  rb[5] ^= 0xFF;
  CHECK(!PimMessage::TryFromBytes(rb, out));
  PimMessage stop;
  stop.type = PimMessage::kRegisterStop;
  stop.group = Ipv4("239.3.3.3");
  stop.source = Ipv4("10.0.0.9");
  CHECK(PimMessage::TryFromBytes(stop.ToBytes(), out));
  CHECK(out == stop);
  PimMessage asrt;
  asrt.type = PimMessage::kAssert;
  asrt.group = Ipv4("239.4.4.4");
  asrt.source = Ipv4("10.0.0.10");
  asrt.payload = {0, 0, 0, 7};
  CHECK(PimMessage::TryFromBytes(asrt.ToBytes(), out));
  CHECK(out == asrt);
  PimMessage boot;
  boot.type = 4;
  boot.payload = {1, 2, 3, 4, 5, 6};
  CHECK(PimMessage::TryFromBytes(boot.ToBytes(), out));
  CHECK(out == boot);
}
static void TestPim6Message() {
  Pim6Message join;
  join.type = Pim6Message::kJoinPrune;
  join.action = 1;
  join.group = Ipv6("ff3e::1234");
  join.upstream = Ipv6("2001:db8::1");
  join.source = Ipv6();
  Pim6Message out;
  CHECK(Pim6Message::TryFromBytes(join.ToBytes(), out));
  CHECK(out == join);
  Pim6Message reg;
  reg.type = Pim6Message::kRegister;
  reg.group = Ipv6("ff3e::99");
  reg.source = Ipv6("2001:db8::2");
  reg.payload = {9, 8, 7};
  std::vector<uint8_t> rb = reg.ToBytes();
  CHECK(Pim6Message::TryFromBytes(rb, out));
  CHECK(out == reg);
  rb[10] ^= 0x01;
  CHECK(!Pim6Message::TryFromBytes(rb, out));
  Pim6Message stop;
  stop.type = Pim6Message::kRegisterStop;
  stop.group = Ipv6("ff3e::7");
  stop.source = Ipv6("2001:db8::7");
  CHECK(Pim6Message::TryFromBytes(stop.ToBytes(), out));
  CHECK(out == stop);
  Pim6Message asrt;
  asrt.type = Pim6Message::kAssert;
  asrt.group = Ipv6("ff3e::8");
  asrt.source = Ipv6("2001:db8::8");
  asrt.payload = {9, 9, 9, 9};
  CHECK(Pim6Message::TryFromBytes(asrt.ToBytes(), out));
  CHECK(out == asrt);
  Pim6Message boot;
  boot.type = 4;
  boot.payload = {7, 7, 7, 7};
  CHECK(Pim6Message::TryFromBytes(boot.ToBytes(), out));
  CHECK(out == boot);
}
static void TestPimAssertGranularity() {
  Engine e;
  Topology t;
  t.SetEngine(&e);
  t.AddRouter("R");
  t.AddPort("R", Mac("22:22:22:22:22:01"), Ipv4("10.0.0.1"), 24);
  t.AddPort("R", Mac("22:22:22:22:22:02"), Ipv4("10.0.0.2"), 24);
  Router *r = dynamic_cast<Router *>(t.FindDevice("R"));
  CHECK(r != nullptr);
  r->SetPim(true, Ipv4::Any());
  Port *p0 = r->portList[0];
  Port *p1 = r->portList[1];
  Ipv4 group("239.1.1.1");
  PimMessage msg;
  msg.type = PimMessage::kAssert;
  msg.group = group;
  msg.source = Ipv4("10.0.1.1");
  msg.payload = {0, 0, 0, 0};
  IpPacket ip0(Ipv4("10.0.0.9"), group, IpPacket::kPim, msg.ToBytes());
  r->HandlePim(p0, ip0, Mac("aa:aa:aa:aa:aa:09"));
  IpPacket ip1(Ipv4("10.0.0.0"), group, IpPacket::kPim, msg.ToBytes());
  r->HandlePim(p1, ip1, Mac("aa:aa:aa:aa:aa:00"));
  CHECK(r->pimAssertLoser.size() == 2);
  CHECK(r->pimAssertLoser[std::make_pair(group, p0)]);
  CHECK(!r->pimAssertLoser[std::make_pair(group, p1)]);
  p0->hasIp6 = true;
  p0->ip6 = Ipv6("2001:db8::1");
  p1->hasIp6 = true;
  p1->ip6 = Ipv6("2001:db8::2");
  r->SetPim6(true, Ipv6());
  Ipv6 group6("ff3e::9");
  Ipv6 dst6("ff02::d");
  Pim6Message msg6;
  msg6.type = Pim6Message::kAssert;
  msg6.group = group6;
  msg6.source = Ipv6("2001:db8:1::1");
  msg6.payload = {0, 0, 0, 0};
  Ipv6 src60("2001:db8::9");
  Ipv6Packet ip60(src60, dst6, IpPacket::kPim, msg6.ToBytes(&src60, &dst6));
  r->HandlePim6(p0, ip60, Mac("aa:aa:aa:aa:aa:09"));
  Ipv6 src61("2001:db8::");
  Ipv6Packet ip61(src61, dst6, IpPacket::kPim, msg6.ToBytes(&src61, &dst6));
  r->HandlePim6(p1, ip61, Mac("aa:aa:aa:aa:aa:00"));
  CHECK(r->pim6AssertLoser.size() == 2);
  CHECK(r->pim6AssertLoser[std::make_pair(group6, p0)]);
  CHECK(!r->pim6AssertLoser[std::make_pair(group6, p1)]);
}

struct FragmentSink : Device {
  FramePtr last;
  void OnFrame(Port *, const FramePtr &frame) override { last = frame; }
  bool ReassembleIpv6() const override { return true; }
};

static void TestIpv6Fragments() {
  Ipv6Packet full(Ipv6("2001:db8::1"), Ipv6("2001:db8::2"),
                  IpPacket::kUdp, std::vector<uint8_t>(3000, 0x5a));
  full.hopLimit = 32;
  full.trafficClass = 0x2e;
  full.flowLabel = 0x12345;

  std::vector<Ipv6Packet> fragments = Ipv6FragmentPacket(full, 1280);
  CHECK(fragments.size() == 3);
  CHECK(fragments.front().nextHeader == 44);
  CHECK(fragments.back().nextHeader == 44);

  uint32_t expectedOffset = 0;
  for (const Ipv6Packet &f : fragments) {
    Ipv6FragmentInfo info;
    CHECK(Ipv6ParseFragment(f, info));
    CHECK(info.nextHeader == IpPacket::kUdp);
    CHECK(info.offset == expectedOffset);
    expectedOffset += uint32_t(f.payload.size() - 8);
    CHECK(info.more == (&f != &fragments.back()));
  }

  FragmentSink sink;
  Port port;
  port.owner = &sink;
  for (const Ipv6Packet &f : fragments) {
    EthernetFrame frame(Mac("02:00:00:00:01:02"), Mac("02:00:00:00:01:01"),
                        EthernetFrame::kIPv6, f.ToBytes());
    port.Receive(std::make_shared<const EthernetFrame>(frame));
    if (&f != &fragments.back())
      CHECK(sink.last == nullptr);
  }
  CHECK(sink.last != nullptr);
  Ipv6Packet reassembled;
  CHECK(Ipv6Packet::TryFromBytes(sink.last->payload, reassembled));
  CHECK(reassembled.nextHeader == IpPacket::kUdp);
  CHECK(reassembled.payload == full.payload);
  CHECK(reassembled.hopLimit == full.hopLimit);
  CHECK(reassembled.trafficClass == full.trafficClass);
  CHECK(reassembled.flowLabel == full.flowLabel);

  CHECK(Ipv6FragmentPacket(full, 1500).size() == 3);
  Ipv6Packet small(Ipv6("2001:db8::1"), Ipv6("2001:db8::2"),
                   IpPacket::kUdp, std::vector<uint8_t>(10, 1));
  CHECK(Ipv6FragmentPacket(small, 1280).size() == 1);
  CHECK(Ipv6FragmentPacket(full, 40).empty());
}

static void TestDhcp6RelayMessage() {
  Dhcp6RelayMessage m;
  m.type = Dhcp6RelayMessage::kRelayForward;
  m.hopCount = 2;
  m.linkAddress = Ipv6("2001:db8:1::1");
  m.peerAddress = Ipv6("fe80::2");
  m.options.push_back(Dhcp6Option{ 9, { 1, 2, 3, 4 } });
  m.options.push_back(Dhcp6Option{ 79, { 0, 1, 2, 3, 4, 5, 6, 7 } });
  Dhcp6RelayMessage out;
  CHECK(Dhcp6RelayMessage::TryFromBytes(m.ToBytes(), out));
  CHECK(out.type == m.type && out.hopCount == m.hopCount);
  CHECK(out.linkAddress == m.linkAddress && out.peerAddress == m.peerAddress);
  CHECK(out.Find(9) != nullptr && out.Find(9)->data == m.options[0].data);
  CHECK(out.Find(79) != nullptr);
  CHECK(Dhcp6RelayMessage::TryFromBytes(std::vector<uint8_t>(33, 0), out) ==
        false);
  std::vector<uint8_t> bad = m.ToBytes();
  bad[0] = 11;
  CHECK(Dhcp6RelayMessage::TryFromBytes(bad, out) == false);
  bad = m.ToBytes();
  bad[34] = 0;
  bad[35] = 9;
  bad[36] = 0xff;
  bad[37] = 0xff;
  CHECK(Dhcp6RelayMessage::TryFromBytes(bad, out) == false);
}

static void TestDhcp6Message() {
  Dhcp6Message m;
  m.type = Dhcp6Message::Solicit;
  m.transactionId = 0x123456;
  m.options.push_back(Dhcp6Option{1, {0, 3, 0, 1, 1, 2, 3, 4, 5, 6}});
  m.options.push_back(Dhcp6Option{3, {0, 0, 0, 1, 0, 0, 0, 0}});
  std::vector<uint8_t> b = m.ToBytes();
  Dhcp6Message out;
  CHECK(Dhcp6Message::TryFromBytes(b, out));
  CHECK(out == m);
  CHECK(out.transactionId == 0x123456);
  CHECK(out.Find(1) != nullptr);
  CHECK(out.Find(2) == nullptr);
  CHECK(!Dhcp6Message::TryFromBytes(std::vector<uint8_t>(3, 0), out));
}
static void TestHmacTsig() {
  auto hex = [](const std::vector<uint8_t> &v) {
    static const char *digits = "0123456789abcdef";
    std::string out;
    for (uint8_t b : v) {
      out.push_back(digits[b >> 4]);
      out.push_back(digits[b & 0x0F]);
    }
    return out;
  };
  std::vector<uint8_t> key{'J', 'e', 'f', 'e'};
  std::string text = "what do ya want for nothing?";
  std::vector<uint8_t> data(text.begin(), text.end());
  CHECK(hex(HmacMd5(key, data)) == "750c783e6ab0b503eaa86e310a5db738");
  CHECK(hex(HmacSha256(key, data)) ==
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
  CHECK(hex(HmacSha1(key, data)) == "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
  std::vector<uint8_t> longKey(131, 0xAA);
  std::string longText =
      "Test Using Larger Than Block-Size Key - Hash Key First";
  std::vector<uint8_t> longData(longText.begin(), longText.end());
  CHECK(hex(HmacSha256(longKey, longData)) ==
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
  std::vector<uint8_t> empty;
  CHECK(HmacMd5(empty, empty).size() == 16);
  DnsMessage q;
  q.id = 42;
  q.flags = 0x0100;
  q.questions.push_back(DnsQuestion{"example.com", DnsMessage::kTypeAxfr, 1});
  q.tsig.present = true;
  q.tsig.keyName = "key1";
  q.tsig.algorithm = "hmac-sha256";
  q.tsig.timeSigned = 100;
  q.tsig.fudge = 300;
  q.tsig.originalId = 42;
  CHECK(q.SignTsig("s3cret"));
  std::vector<uint8_t> bytes = q.ToBytes();
  DnsMessage parsed;
  CHECK(DnsMessage::TryFromBytes(bytes, parsed));
  CHECK(parsed.tsig.present);
  CHECK(parsed.tsig.algorithm == "hmac-sha256");
  CHECK(parsed.VerifyTsig("s3cret"));
  CHECK(!parsed.VerifyTsig("wrong"));
}
static void TestOspfPacket() {
  OspfLsa r;
  r.header.type = OspfPacket::RouterLsa;
  r.header.id = Ipv4("1.1.1.1");
  r.header.advRouter = Ipv4("1.1.1.1");
  r.header.seq = 0x80000001u;
  r.flags = 0x01;
  r.links.push_back(OspfRouterLink{Ipv4("10.0.0.2"), Ipv4("10.0.0.1"), 1, 10});
  r.links.push_back(
      OspfRouterLink{Ipv4("192.168.1.0"), Ipv4("255.255.255.0"), 3, 1});
  std::vector<uint8_t> rb = OspfPacket::EncodeLsa(r);
  CHECK(rb.size() == 20 + 4 + 24);
  std::size_t off = 0;
  OspfLsa rd;
  CHECK(OspfPacket::DecodeLsa(rb, off, rb.size(), rd));
  CHECK(off == rb.size());
  CHECK(rd.header.type == OspfPacket::RouterLsa);
  CHECK(rd.header.id == Ipv4("1.1.1.1"));
  CHECK(rd.links.size() == 2);
  CHECK(rd.links[0].type == 1);
  CHECK(rd.links[0].metric == 10);
  CHECK(rd.links[1].type == 3);
  CHECK(rd.links[1].id == Ipv4("192.168.1.0"));
  std::vector<uint8_t> badLsa = rb;
  badLsa[24] ^= 0x01;
  off = 0;
  CHECK(!OspfPacket::DecodeLsa(badLsa, off, badLsa.size(), rd));
  OspfLsa n;
  n.header.type = OspfPacket::NetworkLsa;
  n.header.id = Ipv4("10.0.0.1");
  n.header.advRouter = Ipv4("1.1.1.1");
  n.mask = Ipv4("255.255.255.0");
  n.attached.push_back(Ipv4("1.1.1.1"));
  n.attached.push_back(Ipv4("2.2.2.2"));
  std::vector<uint8_t> nb = OspfPacket::EncodeLsa(n);
  off = 0;
  CHECK(OspfPacket::DecodeLsa(nb, off, nb.size(), rd));
  CHECK(rd.header.type == OspfPacket::NetworkLsa);
  CHECK(rd.mask == Ipv4("255.255.255.0"));
  CHECK(rd.attached.size() == 2);
  CHECK(rd.attached[1] == Ipv4("2.2.2.2"));
  OspfLsa sm;
  sm.header.type = OspfPacket::SummaryLsa;
  sm.header.id = Ipv4("192.168.3.0");
  sm.header.advRouter = Ipv4("1.1.1.1");
  sm.mask = Ipv4("255.255.255.0");
  sm.metric = 7;
  std::vector<uint8_t> sb = OspfPacket::EncodeLsa(sm);
  off = 0;
  CHECK(OspfPacket::DecodeLsa(sb, off, sb.size(), rd));
  CHECK(rd.header.type == OspfPacket::SummaryLsa);
  CHECK(rd.mask == Ipv4("255.255.255.0"));
  CHECK(rd.metric == 7);
  OspfLsa asbr;
  asbr.header.type = OspfPacket::SummaryAsbrLsa;
  asbr.header.id = Ipv4("3.3.3.3");
  asbr.header.advRouter = Ipv4("1.1.1.1");
  asbr.metric = 9;
  std::vector<uint8_t> asbrb = OspfPacket::EncodeLsa(asbr);
  off = 0;
  CHECK(OspfPacket::DecodeLsa(asbrb, off, asbrb.size(), rd));
  CHECK(rd.header.type == OspfPacket::SummaryAsbrLsa);
  CHECK(rd.metric == 9);
  OspfLsa ext;
  ext.header.type = OspfPacket::ExternalLsa;
  ext.header.id = Ipv4("172.16.0.0");
  ext.header.advRouter = Ipv4("3.3.3.3");
  ext.mask = Ipv4("255.255.0.0");
  ext.forwarding = Ipv4("10.0.0.9");
  ext.metric = 0x80000014u;
  std::vector<uint8_t> extb = OspfPacket::EncodeLsa(ext);
  off = 0;
  CHECK(OspfPacket::DecodeLsa(extb, off, extb.size(), rd));
  CHECK(rd.header.type == OspfPacket::ExternalLsa);
  CHECK(rd.mask == Ipv4("255.255.0.0"));
  CHECK(rd.forwarding == Ipv4("10.0.0.9"));
  CHECK((rd.metric & 0x00FFFFFFu) == 20);
  CHECK((rd.metric & 0x80000000u) != 0);
  OspfLsa n7;
  n7.header.type = OspfPacket::NssaExternalLsa;
  n7.header.id = Ipv4("172.16.0.0");
  n7.header.advRouter = Ipv4("4.4.4.4");
  n7.mask = Ipv4("255.255.0.0");
  n7.forwarding = Ipv4("10.0.0.7");
  n7.metric = 20;
  std::vector<uint8_t> n7b = OspfPacket::EncodeLsa(n7);
  off = 0;
  CHECK(OspfPacket::DecodeLsa(n7b, off, n7b.size(), rd));
  CHECK(rd.header.type == OspfPacket::NssaExternalLsa);
  CHECK(rd.mask == Ipv4("255.255.0.0"));
  CHECK(rd.forwarding == Ipv4("10.0.0.7"));
  CHECK(rd.metric == 20);
  OspfPacket hello;
  hello.type = OspfPacket::Hello;
  hello.routerId = Ipv4("1.1.1.1");
  hello.areaId = Ipv4::Any();
  hello.helloMask = Ipv4("255.255.255.0");
  hello.helloInterval = 10;
  hello.deadInterval = 40;
  hello.dr = Ipv4("10.0.0.1");
  hello.bdr = Ipv4::Any();
  hello.neighbors.push_back(Ipv4("2.2.2.2"));
  hello.authType = OspfPacket::AuthSimple;
  const char *pw = "secret";
  for (int i = 0; i < 6; ++i)
    hello.auth[i] = uint8_t(pw[i]);
  std::vector<uint8_t> hb = hello.ToBytes();
  OspfPacket out;
  CHECK(OspfPacket::TryFromBytes(hb, out));
  CHECK(out.type == OspfPacket::Hello);
  CHECK(out.routerId == Ipv4("1.1.1.1"));
  CHECK(out.helloMask == Ipv4("255.255.255.0"));
  CHECK(out.deadInterval == 40);
  CHECK(out.neighbors.size() == 1);
  CHECK(out.neighbors[0] == Ipv4("2.2.2.2"));
  CHECK(out.authType == OspfPacket::AuthSimple);
  CHECK(out.auth[0] == 's' && out.auth[5] == 't');
  std::vector<uint8_t> badPkt = hb;
  badPkt[30] ^= 0x01;
  CHECK(!OspfPacket::TryFromBytes(badPkt, out));
  OspfPacket dd;
  dd.type = OspfPacket::DatabaseDescription;
  dd.routerId = Ipv4("1.1.1.1");
  dd.areaId = Ipv4::Any();
  dd.ddFlags = 0x02;
  dd.ddSeq = 1234;
  dd.ddHeaders.push_back(r.header);
  std::vector<uint8_t> db = dd.ToBytes();
  CHECK(OspfPacket::TryFromBytes(db, out));
  CHECK(out.type == OspfPacket::DatabaseDescription);
  CHECK(out.ddSeq == 1234);
  CHECK(out.ddHeaders.size() == 1);
  CHECK(out.ddHeaders[0].id == Ipv4("1.1.1.1"));
  OspfPacket lsr;
  lsr.type = OspfPacket::LinkStateRequest;
  lsr.routerId = Ipv4("1.1.1.1");
  lsr.areaId = Ipv4::Any();
  lsr.requests.push_back(OspfLsrItem{1, Ipv4("2.2.2.2"), Ipv4("2.2.2.2")});
  std::vector<uint8_t> lb = lsr.ToBytes();
  CHECK(OspfPacket::TryFromBytes(lb, out));
  CHECK(out.type == OspfPacket::LinkStateRequest);
  CHECK(out.requests.size() == 1);
  CHECK(out.requests[0].id == Ipv4("2.2.2.2"));
  OspfPacket lsu;
  lsu.type = OspfPacket::LinkStateUpdate;
  lsu.routerId = Ipv4("1.1.1.1");
  lsu.areaId = Ipv4::Any();
  lsu.lsas.push_back(r);
  lsu.lsas.push_back(n);
  std::vector<uint8_t> ub = lsu.ToBytes();
  CHECK(OspfPacket::TryFromBytes(ub, out));
  CHECK(out.type == OspfPacket::LinkStateUpdate);
  CHECK(out.lsas.size() == 2);
  CHECK(out.lsas[0].header.type == OspfPacket::RouterLsa);
  CHECK(out.lsas[0].links.size() == 2);
  CHECK(out.lsas[1].header.type == OspfPacket::NetworkLsa);
  CHECK(out.lsas[1].attached.size() == 2);
  std::vector<uint8_t> badLsu = ub;
  badLsu.back() ^= 0x01;
  CHECK(!OspfPacket::TryFromBytes(badLsu, out));
  OspfPacket ack;
  ack.type = OspfPacket::LinkStateAck;
  ack.routerId = Ipv4("1.1.1.1");
  ack.areaId = Ipv4::Any();
  ack.acks.push_back(r.header);
  std::vector<uint8_t> ab = ack.ToBytes();
  CHECK(OspfPacket::TryFromBytes(ab, out));
  CHECK(out.type == OspfPacket::LinkStateAck);
  CHECK(out.acks.size() == 1);
  CHECK(out.acks[0].advRouter == Ipv4("1.1.1.1"));
  CHECK(!OspfPacket::TryFromBytes(std::vector<uint8_t>(23, 0), out));
}
static void TestOspfExtra() {
  auto fixChecksum = [](std::vector<uint8_t> &b) {
    b[12] = 0;
    b[13] = 0;
    uint16_t c = OspfPacket::PacketChecksum(b);
    b[12] = uint8_t(c >> 8);
    b[13] = uint8_t(c);
  };
  OspfPacket h;
  h.type = OspfPacket::Hello;
  h.helloMask = Ipv4("255.255.255.0");
  h.helloInterval = 10;
  h.deadInterval = 40;
  std::vector<uint8_t> hb = h.ToBytes();
  OspfPacket out;
  CHECK(OspfPacket::TryFromBytes(hb, out));
  std::vector<uint8_t> bad = hb;
  bad[0] = 1;
  CHECK(!OspfPacket::TryFromBytes(bad, out));
  bad = hb;
  bad[14] = 3;
  CHECK(!OspfPacket::TryFromBytes(bad, out));
  bad = hb;
  bad.resize(40);
  bad[2] = 0;
  bad[3] = 40;
  fixChecksum(bad);
  CHECK(!OspfPacket::TryFromBytes(bad, out));
  OspfPacket dd;
  dd.type = OspfPacket::DatabaseDescription;
  std::vector<uint8_t> db = dd.ToBytes();
  db.resize(31);
  db[2] = 0;
  db[3] = 31;
  fixChecksum(db);
  CHECK(!OspfPacket::TryFromBytes(db, out));
  OspfPacket lsr;
  lsr.type = OspfPacket::LinkStateRequest;
  std::vector<uint8_t> lb = lsr.ToBytes();
  lb.resize(25);
  lb[2] = 0;
  lb[3] = 25;
  fixChecksum(lb);
  CHECK(!OspfPacket::TryFromBytes(lb, out));
  OspfLsa l;
  l.header.type = OspfPacket::RouterLsa;
  l.header.id = Ipv4("1.1.1.1");
  l.header.advRouter = Ipv4("1.1.1.1");
  l.links.push_back(OspfRouterLink{Ipv4("2.2.2.2"), Ipv4("2.2.2.2"), 1, 1});
  std::vector<uint8_t> lb2 = OspfPacket::EncodeLsa(l);
  std::size_t off = 0;
  OspfLsa rd;
  CHECK(OspfPacket::DecodeLsa(lb2, off, lb2.size(), rd));
  lb2[18] = 0;
  lb2[19] = 20;
  off = 0;
  CHECK(!OspfPacket::DecodeLsa(lb2, off, lb2.size(), rd));
  lb2 = OspfPacket::EncodeLsa(l);
  lb2[3] = 99;
  off = 0;
  CHECK(!OspfPacket::DecodeLsa(lb2, off, lb2.size(), rd));
  OspfPacket lsu;
  lsu.type = OspfPacket::LinkStateUpdate;
  lsu.lsas.push_back(l);
  std::vector<uint8_t> ub = lsu.ToBytes();
  ub.resize(28);
  ub[2] = 0;
  ub[3] = 28;
  ub[24] = 0;
  ub[25] = 0;
  ub[26] = 0;
  ub[27] = 2;
  fixChecksum(ub);
  CHECK(!OspfPacket::TryFromBytes(ub, out));
  OspfPacket ack;
  ack.type = OspfPacket::LinkStateAck;
  ack.acks.push_back(l.header);
  std::vector<uint8_t> ab = ack.ToBytes();
  ab.resize(30);
  ab[2] = 0;
  ab[3] = 30;
  fixChecksum(ab);
  CHECK(!OspfPacket::TryFromBytes(ab, out));
}
static std::string Md5Hex(const std::vector<uint8_t> &data) {
  std::array<uint8_t, 16> d = Md5(data);
  static const char *hex = "0123456789abcdef";
  std::string out;
  for (uint8_t b : d) {
    out.push_back(hex[b >> 4]);
    out.push_back(hex[b & 0x0f]);
  }
  return out;
}
static void TestOspf6Packet() {
  Ospf6Packet h;
  h.type = Ospf6Packet::Hello;
  h.routerId = Ipv4("1.1.1.1");
  h.areaId = Ipv4::Any();
  h.helloInterfaceId = 7;
  h.helloPriority = 1;
  h.dr = Ipv4("1.1.1.1");
  h.bdr = Ipv4::Any();
  h.neighbors.push_back(Ipv4("2.2.2.2"));
  std::vector<uint8_t> hb = h.ToBytes();
  Ospf6Packet ho;
  CHECK(Ospf6Packet::TryFromBytes(hb, ho));
  CHECK(ho.type == Ospf6Packet::Hello);
  CHECK(ho.routerId == Ipv4("1.1.1.1"));
  CHECK(ho.helloInterfaceId == 7);
  CHECK(ho.dr == Ipv4("1.1.1.1"));
  CHECK(ho.neighbors.size() == 1);
  CHECK(ho.neighbors[0] == Ipv4("2.2.2.2"));
  Ipv6 src("2001:db8:12::1"), dst("ff02::5");
  std::vector<uint8_t> phb = h.ToBytes(src, dst);
  CHECK(Ospf6Packet::TryFromBytes(phb, ho, src, dst));
  CHECK(ho.type == Ospf6Packet::Hello);
  CHECK(!Ospf6Packet::TryFromBytes(phb, ho, src, Ipv6("ff02::6")));
  Ospf6Lsa r;
  r.header.type = Ospf6Packet::RouterLsa;
  r.header.linkStateId = Ipv4::Any();
  r.header.advRouter = Ipv4("1.1.1.1");
  r.flags = 0x01;
  r.links.push_back(Ospf6RouterLink{7, Ipv4("2.2.2.2"), 8, 1, 10});
  std::vector<uint8_t> rb = Ospf6Packet::EncodeLsa(r);
  CHECK(rb.size() == 20 + 4 + 16);
  std::size_t off = 0;
  Ospf6Lsa rd;
  CHECK(Ospf6Packet::DecodeLsa(rb, off, rb.size(), rd));
  CHECK(off == rb.size());
  CHECK(rd.links.size() == 1);
  CHECK(rd.links[0].interfaceId == 7);
  CHECK(rd.links[0].neighborRouter == Ipv4("2.2.2.2"));
  CHECK(rd.links[0].metric == 10);
  std::vector<uint8_t> badLsa = rb;
  badLsa[12] ^= 0x01;
  off = 0;
  CHECK(!Ospf6Packet::DecodeLsa(badLsa, off, badLsa.size(), rd));
  std::vector<uint8_t> shortLsa = rb;
  shortLsa[18] = 0;
  shortLsa[19] = 21;
  off = 0;
  CHECK(!Ospf6Packet::DecodeLsa(shortLsa, off, shortLsa.size(), rd));
  Ospf6Lsa p;
  p.header.type = Ospf6Packet::IntraAreaPrefixLsa;
  p.header.linkStateId = Ipv4("1.1.1.1");
  p.header.advRouter = Ipv4("1.1.1.1");
  p.refType = Ospf6Packet::RouterLsa;
  p.refId = Ipv4("1.1.1.1");
  p.refAdv = Ipv4("1.1.1.1");
  Ospf6Prefix pref;
  pref.subnet = Ipv6Subnet(Ipv6("2001:db8:1::1"), 64);
  p.prefixes.push_back(pref);
  std::vector<uint8_t> pb = Ospf6Packet::EncodeLsa(p);
  off = 0;
  CHECK(Ospf6Packet::DecodeLsa(pb, off, pb.size(), rd));
  CHECK(rd.prefixes.size() == 1);
  CHECK(rd.refType == Ospf6Packet::RouterLsa);
  CHECK(rd.prefixes[0].subnet == Ipv6Subnet(Ipv6("2001:db8:1::1"), 64));
  Ospf6Lsa s;
  s.header.type = Ospf6Packet::InterAreaPrefixLsa;
  s.header.advRouter = Ipv4("1.1.1.1");
  s.metric = 25;
  Ospf6Prefix sp;
  sp.subnet = Ipv6Subnet(Ipv6("2001:db8:9::1"), 64);
  s.prefixes.push_back(sp);
  std::vector<uint8_t> sb = Ospf6Packet::EncodeLsa(s);
  off = 0;
  CHECK(Ospf6Packet::DecodeLsa(sb, off, sb.size(), rd));
  CHECK(rd.header.type == Ospf6Packet::InterAreaPrefixLsa);
  CHECK(rd.metric == 25);
  CHECK(rd.prefixes.size() == 1);
  Ospf6Lsa ext;
  ext.header.type = Ospf6Packet::AsExternalLsa;
  ext.header.linkStateId = Ipv4("9.9.9.9");
  ext.header.advRouter = Ipv4("2.2.2.2");
  ext.metric = 0x80000014u;
  ext.forwarding = Ipv6("2001:db8:12::1");
  ext.tag = 77;
  ext.refLsType = Ospf6Packet::AsExternalLsa;
  ext.refLsId = 123;
  Ospf6Prefix ep;
  ep.subnet = Ipv6Subnet(Ipv6("2001:db8:99::1"), 64);
  ext.prefixes.push_back(ep);
  std::vector<uint8_t> eb = Ospf6Packet::EncodeLsa(ext);
  off = 0;
  CHECK(Ospf6Packet::DecodeLsa(eb, off, eb.size(), rd));
  CHECK(rd.header.type == Ospf6Packet::AsExternalLsa);
  CHECK(rd.metric == 0x80000014u);
  CHECK(rd.forwarding == Ipv6("2001:db8:12::1"));
  CHECK(rd.tag == 77);
  CHECK(rd.refLsId == 123);
  CHECK(rd.prefixes.size() == 1);
  Ospf6Lsa nssa = ext;
  nssa.header.type = Ospf6Packet::NssaExternalLsa;
  std::vector<uint8_t> n7b = Ospf6Packet::EncodeLsa(nssa);
  off = 0;
  CHECK(Ospf6Packet::DecodeLsa(n7b, off, n7b.size(), rd));
  CHECK(rd.header.type == Ospf6Packet::NssaExternalLsa);
  CHECK(rd.prefixes.size() == 1);
  Ospf6Lsa iar;
  iar.header.type = Ospf6Packet::InterAreaRouterLsa;
  iar.header.linkStateId = Ipv4("2.2.2.2");
  iar.header.advRouter = Ipv4("1.1.1.1");
  iar.metric = 5;
  std::vector<uint8_t> iarb = Ospf6Packet::EncodeLsa(iar);
  off = 0;
  CHECK(Ospf6Packet::DecodeLsa(iarb, off, iarb.size(), rd));
  CHECK(rd.header.type == Ospf6Packet::InterAreaRouterLsa);
  CHECK(rd.header.linkStateId == Ipv4("2.2.2.2"));
  CHECK(rd.metric == 5);
  Ospf6Lsa net;
  net.header.type = Ospf6Packet::NetworkLsa;
  net.header.linkStateId = Ipv4(7);
  net.header.advRouter = Ipv4("2.2.2.2");
  net.options = 0x13;
  net.attached.push_back(Ipv4("2.2.2.2"));
  net.attached.push_back(Ipv4("1.1.1.1"));
  std::vector<uint8_t> nb = Ospf6Packet::EncodeLsa(net);
  off = 0;
  CHECK(Ospf6Packet::DecodeLsa(nb, off, nb.size(), rd));
  CHECK(rd.header.type == Ospf6Packet::NetworkLsa);
  CHECK(rd.options == 0x13);
  CHECK(rd.attached.size() == 2);
  CHECK(rd.attached[1] == Ipv4("1.1.1.1"));
  Ospf6Lsa link;
  link.header.type = Ospf6Packet::LinkLsa;
  link.header.linkStateId = Ipv4(8);
  link.header.advRouter = Ipv4("1.1.1.1");
  link.rtrPriority = 1;
  link.options = 0x13;
  link.linkLocal = Ipv6("fe80::1");
  Ospf6Prefix lp;
  lp.subnet = Ipv6Subnet(Ipv6("2001:db8:1::1"), 64);
  link.prefixes.push_back(lp);
  std::vector<uint8_t> lb = Ospf6Packet::EncodeLsa(link);
  off = 0;
  CHECK(Ospf6Packet::DecodeLsa(lb, off, lb.size(), rd));
  CHECK(rd.header.type == Ospf6Packet::LinkLsa);
  CHECK(rd.rtrPriority == 1);
  CHECK(rd.linkLocal == Ipv6("fe80::1"));
  CHECK(rd.prefixes.size() == 1);
  Ospf6Packet u;
  u.type = Ospf6Packet::LinkStateUpdate;
  u.routerId = Ipv4("1.1.1.1");
  u.lsas.push_back(r);
  u.lsas.push_back(p);
  std::vector<uint8_t> ub = u.ToBytes();
  Ospf6Packet uo;
  CHECK(Ospf6Packet::TryFromBytes(ub, uo));
  CHECK(uo.lsas.size() == 2);
  CHECK(uo.lsas[1].prefixes.size() == 1);
  Ospf6Packet d;
  d.type = Ospf6Packet::DatabaseDescription;
  d.routerId = Ipv4("2.2.2.2");
  d.ddFlags = 0x07;
  d.ddSeq = 1234;
  d.ddHeaders.push_back(r.header);
  std::vector<uint8_t> db = d.ToBytes();
  Ospf6Packet dobj;
  CHECK(Ospf6Packet::TryFromBytes(db, dobj));
  CHECK(dobj.ddFlags == 0x07);
  CHECK(dobj.ddSeq == 1234);
  CHECK(dobj.ddHeaders.size() == 1);
  Ospf6Packet bad = u;
  std::vector<uint8_t> badb = bad.ToBytes();
  badb[12] ^= 0xFF;
  CHECK(!Ospf6Packet::TryFromBytes(badb, uo));
  CHECK(!Ospf6Packet::TryFromBytes(std::vector<uint8_t>(15, 0), uo));
}
static void TestOspf6Extra() {
  Ospf6Packet lsr;
  lsr.type = Ospf6Packet::LinkStateRequest;
  lsr.routerId = Ipv4("1.1.1.1");
  lsr.requests.push_back(
      Ospf6LsrItem{Ospf6Packet::RouterLsa, Ipv4::Any(), Ipv4("2.2.2.2")});
  std::vector<uint8_t> b = lsr.ToBytes();
  Ospf6Packet out;
  CHECK(Ospf6Packet::TryFromBytes(b, out));
  CHECK(out.requests.size() == 1);
  CHECK(out.requests[0].advRouter == Ipv4("2.2.2.2"));
  Ospf6Packet ack;
  ack.type = Ospf6Packet::LinkStateAck;
  ack.routerId = Ipv4("1.1.1.1");
  Ospf6LsaHeader h;
  h.type = Ospf6Packet::RouterLsa;
  h.advRouter = Ipv4("2.2.2.2");
  ack.acks.push_back(h);
  b = ack.ToBytes();
  CHECK(Ospf6Packet::TryFromBytes(b, out));
  CHECK(out.acks.size() == 1);
  Ospf6Lsa r;
  r.header.type = Ospf6Packet::RouterLsa;
  r.header.advRouter = Ipv4("1.1.1.1");
  r.links.push_back(Ospf6RouterLink{1, Ipv4("2.2.2.2"), 2, 1, 10});
  std::vector<uint8_t> rb = Ospf6Packet::EncodeLsa(r);
  Ospf6Lsa rd;
  std::size_t off = 0;
  CHECK(Ospf6Packet::DecodeLsa(rb, off, rb.size(), rd));
  CHECK(rd.header.type == Ospf6Packet::RouterLsa);
  Ospf6Lsa maxAge = r;
  maxAge.header.age = 3600;
  rb = Ospf6Packet::EncodeLsa(maxAge);
  off = 0;
  CHECK(Ospf6Packet::DecodeLsa(rb, off, rb.size(), rd));
  CHECK(rd.header.age == 3600);
  rb = Ospf6Packet::EncodeLsa(r);
  rb[14] ^= 1;
  off = 0;
  CHECK(!Ospf6Packet::DecodeLsa(rb, off, rb.size(), rd));
  rb = Ospf6Packet::EncodeLsa(r);
  rb[18] = 0;
  rb[19] = 21;
  off = 0;
  CHECK(!Ospf6Packet::DecodeLsa(rb, off, rb.size(), rd));
  Ospf6Lsa unknown;
  unknown.header.type = 0x9999;
  unknown.header.advRouter = Ipv4("1.1.1.1");
  rb = Ospf6Packet::EncodeLsa(unknown);
  off = 0;
  CHECK(Ospf6Packet::DecodeLsa(rb, off, rb.size(), rd));
  CHECK(rd.header.type == 0x9999);
  Ospf6Packet bad;
  bad.type = 9;
  b = bad.ToBytes();
  CHECK(!Ospf6Packet::TryFromBytes(b, out));
  b = lsr.ToBytes();
  b[0] = 2;
  CHECK(!Ospf6Packet::TryFromBytes(b, out));
  b = lsr.ToBytes();
  b[2] = 0;
  b[3] = 15;
  CHECK(!Ospf6Packet::TryFromBytes(b, out));
  b = lsr.ToBytes();
  b[2] = 0xFF;
  b[3] = 0xFF;
  CHECK(!Ospf6Packet::TryFromBytes(b, out));
}
static void TestMd5() {
  CHECK(Md5Hex({}) == "d41d8cd98f00b204e9800998ecf8427e");
  CHECK(Md5Hex({'a', 'b', 'c'}) == "900150983cd24fb0d6963f7d28e17f72");
  CHECK(Md5Hex({'m', 'e', 's', 's', 'a', 'g', 'e', ' ', 'd', 'i', 'g', 'e', 's',
                't'}) == "f96b697d7cb7938d525a2f31aaf161d0");
}
static void TestOspfMd5() {
  std::string key = "0123456789abcdef";
  OspfPacket p;
  p.type = OspfPacket::Hello;
  p.routerId = Ipv4("10.0.0.1");
  p.areaId = Ipv4::Any();
  p.authType = OspfPacket::AuthMd5;
  p.authKeyId = 7;
  p.cryptoSeq = 42;
  p.md5Key = key;
  p.helloMask = Ipv4("255.255.255.0");
  p.helloInterval = 10;
  p.deadInterval = 40;
  std::vector<uint8_t> b = p.ToBytes();
  CHECK(b.size() == 60);
  OspfPacket out;
  CHECK(OspfPacket::TryFromBytes(b, out, key));
  CHECK(out.authType == OspfPacket::AuthMd5);
  CHECK(out.authKeyId == 7);
  CHECK(out.cryptoSeq == 42);
  CHECK(out.type == OspfPacket::Hello);
  CHECK(!OspfPacket::TryFromBytes(b, out, "ffffffffffffffff"));
  std::vector<uint8_t> bad = b;
  bad.back() ^= 0x01;
  CHECK(!OspfPacket::TryFromBytes(bad, out, key));
  OspfPacket badKey;
  badKey.type = OspfPacket::Hello;
  badKey.md5Key = "short";
  badKey.authType = OspfPacket::AuthMd5;
  CHECK(badKey.ToBytes().empty());
}
static void TestSha() {
  auto hex = [](const uint8_t *d, std::size_t n) {
    static const char *h = "0123456789abcdef";
    std::string o;
    for (std::size_t i = 0; i < n; ++i) {
      o.push_back(h[d[i] >> 4]);
      o.push_back(h[d[i] & 0x0f]);
    }
    return o;
  };
  std::vector<uint8_t> abc{'a', 'b', 'c'};
  std::array<uint8_t, 20> s1 = Sha1(abc);
  CHECK(hex(s1.data(), 20) == "a9993e364706816aba3e25717850c26c9cd0d89d");
  std::array<uint8_t, 32> s2 = Sha256(abc);
  CHECK(hex(s2.data(), 32) ==
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}
static void TestOspfSha() {
  OspfPacket p;
  p.type = OspfPacket::Hello;
  p.routerId = Ipv4("10.0.0.1");
  p.areaId = Ipv4::Any();
  p.authType = OspfPacket::AuthMd5;
  p.digestAlg = 2;
  p.authKeyId = 9;
  p.cryptoSeq = 3;
  p.md5Key = "secret";
  p.helloMask = Ipv4("255.255.255.0");
  p.helloInterval = 10;
  p.deadInterval = 40;
  std::vector<uint8_t> b = p.ToBytes();
  CHECK(b.size() == 24 + 20 + 32);
  OspfPacket out;
  CHECK(OspfPacket::TryFromBytes(b, out, "secret", 2));
  CHECK(out.authType == OspfPacket::AuthMd5);
  CHECK(out.digestAlg == 2);
  CHECK(out.authKeyId == 9);
  CHECK(out.cryptoSeq == 3);
  CHECK(!OspfPacket::TryFromBytes(b, out, "wrong", 2));
  CHECK(!OspfPacket::TryFromBytes(b, out, "secret", 1));
  std::vector<uint8_t> sha1b = p.ToBytes();
  OspfPacket p1 = p;
  p1.digestAlg = 1;
  sha1b = p1.ToBytes();
  CHECK(sha1b.size() == 24 + 20 + 20);
  CHECK(OspfPacket::TryFromBytes(sha1b, out, "secret", 1));
}
static void TestTcpEcho() {
  Engine e;
  Topology t;
  t.SetEngine(&e);
  t.AddEndDevice("A");
  t.AddEndDevice("B");
  t.AddPort("A", Mac("aa:aa:aa:aa:aa:01"), Ipv4("10.0.0.1"), 24);
  t.AddPort("B", Mac("aa:aa:aa:aa:aa:02"), Ipv4("10.0.0.2"), 24);
  t.Connect("A", 0, "B", 0);
  EndDevice *a = dynamic_cast<EndDevice *>(t.FindDevice("A"));
  EndDevice *b = dynamic_cast<EndDevice *>(t.FindDevice("B"));
  CHECK(a != nullptr && b != nullptr);
  b->SetTcpEcho(true, 80);
  std::string out = Capture([&]() {
    a->TcpEchoClient(Ipv4("10.0.0.2"), 80, "hello");
    e.RunUntil(Seconds(2000));
  });
  CHECK(out.find("tcp-lite echo from 10.0.0.2:80 \"hello\"") !=
        std::string::npos);
}
static void TestAcl() {
  Engine e;
  Topology t;
  t.SetEngine(&e);
  t.AddEndDevice("A");
  t.AddEndDevice("B");
  t.AddRouter("R");
  t.AddPort("A", Mac("aa:aa:aa:aa:aa:01"), Ipv4("10.0.0.2"), 24);
  t.AddPort("R", Mac("22:22:22:22:22:01"), Ipv4("10.0.0.254"), 24);
  t.AddPort("B", Mac("bb:bb:bb:bb:bb:02"), Ipv4("10.0.1.2"), 24);
  t.AddPort("R", Mac("22:22:22:22:22:02"), Ipv4("10.0.1.254"), 24);
  t.Connect("A", 0, "R", 0);
  t.Connect("R", 1, "B", 0);
  EndDevice *a = dynamic_cast<EndDevice *>(t.FindDevice("A"));
  Router *r = dynamic_cast<Router *>(t.FindDevice("R"));
  CHECK(a != nullptr && r != nullptr);
  a->SetGateway(Ipv4("10.0.0.254"));
  r->AddAcl(true, false, Ipv4Subnet("10.0.0.0/24"), Ipv4Subnet("10.0.1.0/24"),
            IpPacket::kIcmp);
  std::string out = Capture([&]() {
    a->SendPing(Ipv4("10.0.1.2"));
    e.RunUntil(Seconds(500));
  });
  CHECK(out.find("ping timeout") != std::string::npos);
}
static void TestTcpCore() {
  Engine e;
  TcpConnection a, b;
  a.SetScheduler(&e);
  b.SetScheduler(&e);
  Wire w(&e, &a, &b);
  b.Listen(Ipv4("10.0.0.2"), 80);
  a.OpenActive(Ipv4("10.0.0.1"), 40000, Ipv4("10.0.0.2"), 80, 1000);
  std::string got;
  b.onData = [&](const std::vector<uint8_t> &d) {
    got.append(reinterpret_cast<const char *>(d.data()), d.size());
  };
  e.RunUntil(Seconds(1000));
  CHECK(a.state == TcpConnection::Established);
  CHECK(b.state == TcpConnection::Established);
  CHECK(a.wsEnabled);
  CHECK(b.wsEnabled);
  CHECK(a.peerWscale == 7);
  CHECK(b.peerWscale == 7);
  CHECK(a.mss == 1000);
  CHECK(b.mss == 1000);
  CHECK(a.tsEnabled);
  CHECK(b.tsEnabled);
  a.SendData({'h', 'e', 'l', 'l', 'o'});
  e.RunUntil(Seconds(2000));
  CHECK(got == "hello");
  a.Close();
  e.RunUntil(Seconds(3000));
  b.Close();
  e.RunUntil(Seconds(20000));
  CHECK(a.state == TcpConnection::Closed);
  CHECK(b.state == TcpConnection::Closed);
}
static void TestTcpPathMtu() {
  Engine e;
  TcpConnection a, b;
  a.SetScheduler(&e);
  b.SetScheduler(&e);
  Wire w(&e, &a, &b);
  b.Listen(Ipv4("10.0.0.2"), 80);
  a.OpenActive(Ipv4("10.0.0.1"), 40000, Ipv4("10.0.0.2"), 80, 0);
  e.RunUntil(Seconds(1000));
  CHECK(a.state == TcpConnection::Established);
  CHECK(a.tsEnabled);
  a.mssLimit = 1460;
  a.mss = 1460;
  a.pathMtu = 1500;
  CHECK(a.SegmentMss() == 1448);
  a.OnPathMtu(576);
  CHECK(a.pathMtu == 576);
  CHECK(a.mssLimit == 536);
  CHECK(a.mss == 536);
  CHECK(a.SegmentMss() == 524);
  std::size_t got = 0;
  b.onData = [&](const std::vector<uint8_t> &d) { got += d.size(); };
  a.SendData(std::vector<uint8_t>(1200, 0x31));
  e.RunUntil(Seconds(20000));
  CHECK(got == 1200);
  a.peerMss = 1460;
  a.pmtuCeiling = 1500;
  a.pmtuNextProbe = 0;
  a.SendData(std::vector<uint8_t>(100, 0x32));
  e.RunUntil(Seconds(40000));
  CHECK(got == 1300);
  CHECK(a.pathMtu == 1500);
  CHECK(a.mss == 1460);
  CHECK(a.SegmentMss() == 1448);
}
static void TestTcpSack() {
  Engine e;
  TcpConnection a, b;
  a.SetScheduler(&e);
  b.SetScheduler(&e);
  Wire w(&e, &a, &b);
  b.Listen(Ipv4("10.0.0.2"), 80);
  a.OpenActive(Ipv4("10.0.0.1"), 40000, Ipv4("10.0.0.2"), 80, 1000);
  std::string got;
  b.onData = [&](const std::vector<uint8_t> &d) {
    got.append(reinterpret_cast<const char *>(d.data()), d.size());
  };
  e.RunUntil(Seconds(1000));
  CHECK(a.state == TcpConnection::Established);
  CHECK(a.sackEnabled);
  CHECK(b.sackEnabled);
  a.mss = 5;
  b.mss = 5;
  w.dropA = true;
  a.SendData({'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j',
              'k', 'l', 'm', 'n', 'o', 'p', 'q', 'r', 's', 't'});
  e.RunUntil(Seconds(5000));
  CHECK(got == "abcdefghijklmnopqrst");
  CHECK(a.totalRetransmits > 0);
  CHECK(!a.inRecovery);
}
static void TestTcpSimultaneous() {
  Engine e;
  TcpConnection a, b;
  a.SetScheduler(&e);
  b.SetScheduler(&e);
  Wire w(&e, &a, &b);
  a.OpenActive(Ipv4("10.0.0.1"), 40000, Ipv4("10.0.0.2"), 40001, 1000);
  b.OpenActive(Ipv4("10.0.0.2"), 40001, Ipv4("10.0.0.1"), 40000, 2000);
  e.RunUntil(Seconds(2000));
  CHECK(a.state == TcpConnection::Established);
  CHECK(b.state == TcpConnection::Established);
  a.Close();
  b.Close();
  e.RunUntil(Seconds(20000));
  CHECK(a.state == TcpConnection::Closed);
  CHECK(b.state == TcpConnection::Closed);
}
static void TestTcpPersist() {
  Engine e;
  TcpConnection a, b;
  a.SetScheduler(&e);
  b.SetScheduler(&e);
  Wire w(&e, &a, &b);
  b.Listen(Ipv4("10.0.0.2"), 80);
  a.OpenActive(Ipv4("10.0.0.1"), 40000, Ipv4("10.0.0.2"), 80, 1000);
  std::string got;
  b.onData = [&](const std::vector<uint8_t> &d) {
    got.append(reinterpret_cast<const char *>(d.data()), d.size());
  };
  e.RunUntil(Seconds(1000));
  CHECK(a.state == TcpConnection::Established);
  b.rcvWnd = 0;
  b.SendSeg(TcpSegment::kAck, b.sndNxt, b.rcvNxt, std::vector<uint8_t>(),
            false);
  e.RunUntil(Seconds(1100));
  CHECK(a.sndWnd == 0);
  a.SendData({'z'});
  e.RunUntil(Seconds(2000));
  b.rcvWnd = 65535;
  b.SendSeg(TcpSegment::kAck, b.sndNxt, b.rcvNxt, std::vector<uint8_t>(),
            false);
  e.RunUntil(Seconds(6000));
  CHECK(got == "z");
}
static void TestTcpLimit() {
  Engine e;
  Topology t;
  t.SetEngine(&e);
  t.AddEndDevice("A");
  t.AddEndDevice("B");
  t.AddPort("A", Mac("aa:aa:aa:aa:aa:01"), Ipv4("10.0.0.1"), 24);
  t.AddPort("B", Mac("aa:aa:aa:aa:aa:02"), Ipv4("10.0.0.2"), 24);
  t.Connect("A", 0, "B", 0);
  EndDevice *a = dynamic_cast<EndDevice *>(t.FindDevice("A"));
  CHECK(a != nullptr);
  for (std::size_t i = 0; i < EndDevice::kMaxTcpConns; ++i) {
    TcpConnection c;
    c.state = TcpConnection::Established;
    a->tcpConns.push_back(c);
  }
  std::string out =
      Capture([&]() { a->TcpConnect(Ipv4("10.0.0.2"), 80, "x"); });
  CHECK(out.find("tcp: connection limit") != std::string::npos);
  CHECK(a->tcpConns.size() == EndDevice::kMaxTcpConns);
}
static void TestTcpDelayedAck() {
  Engine e;
  TcpConnection a, b;
  a.SetScheduler(&e);
  b.SetScheduler(&e);
  Wire w(&e, &a, &b);
  b.Listen(Ipv4("10.0.0.2"), 80);
  a.OpenActive(Ipv4("10.0.0.1"), 40000, Ipv4("10.0.0.2"), 80, 0);
  std::string got;
  b.onData = [&](const std::vector<uint8_t> &d) {
    got.append(reinterpret_cast<const char *>(d.data()), d.size());
  };
  e.RunUntil(Seconds(1000));
  uint64_t t = e.now;
  a.SendData({'x'});
  e.RunUntil(t + Seconds(2));
  CHECK(a.sndUna != a.sndNxt);
  e.RunUntil(t + Seconds(50));
  CHECK(a.sndUna == a.sndNxt);
  CHECK(got == "x");
}
static void TestTcpNagle() {
  Engine e;
  TcpConnection a, b;
  a.SetScheduler(&e);
  b.SetScheduler(&e);
  Wire w(&e, &a, &b);
  b.Listen(Ipv4("10.0.0.2"), 80);
  a.OpenActive(Ipv4("10.0.0.1"), 40000, Ipv4("10.0.0.2"), 80, 0);
  std::string got;
  b.onData = [&](const std::vector<uint8_t> &d) {
    got.append(reinterpret_cast<const char *>(d.data()), d.size());
  };
  e.RunUntil(Seconds(1000));
  uint64_t t = e.now;
  a.SendData({'a'});
  a.SendData({'b'});
  CHECK(a.sndNxt - a.sndUna == 1);
  e.RunUntil(t + Seconds(100));
  CHECK(got == "ab");
}
static void TestTcpDsack() {
  Engine e;
  TcpConnection a, b;
  a.SetScheduler(&e);
  b.SetScheduler(&e);
  Wire w(&e, &a, &b);
  b.Listen(Ipv4("10.0.0.2"), 80);
  a.OpenActive(Ipv4("10.0.0.1"), 40000, Ipv4("10.0.0.2"), 80, 0);
  std::string got;
  b.onData = [&](const std::vector<uint8_t> &d) {
    got.append(reinterpret_cast<const char *>(d.data()), d.size());
  };
  e.RunUntil(Seconds(1000));
  uint32_t dseq = a.sndNxt;
  a.SendData({'x'});
  e.RunUntil(Seconds(1500));
  CHECK(got == "x");
  CHECK(a.dsacks == 0);
  TcpSegment dup;
  dup.srcPort = a.localPort;
  dup.dstPort = 80;
  dup.seq = dseq;
  dup.ack = b.sndNxt;
  dup.flags = TcpSegment::kAck | TcpSegment::kPsh;
  dup.window = 65535;
  dup.payload = {'x'};
  b.OnSegment(dup, a.localIp);
  e.RunUntil(Seconds(2000));
  CHECK(a.dsacks > 0);
}
static void TestTcpLargeTransfer() {
  Engine e;
  TcpConnection a, b;
  a.SetScheduler(&e);
  b.SetScheduler(&e);
  Wire w(&e, &a, &b);
  b.Listen(Ipv4("10.0.0.2"), 80);
  a.OpenActive(Ipv4("10.0.0.1"), 40000, Ipv4("10.0.0.2"), 80, 0);
  std::vector<uint8_t> big(65536, 0x5a);
  std::size_t got = 0;
  b.onData = [&](const std::vector<uint8_t> &d) { got += d.size(); };
  e.RunUntil(Seconds(1000));
  CHECK(a.state == TcpConnection::Established);
  a.SendData(big);
  e.RunUntil(Seconds(200000));
  CHECK(got == big.size());
}
static void TestTcpPaws() {
  Engine e;
  TcpConnection a, b;
  a.SetScheduler(&e);
  b.SetScheduler(&e);
  Wire w(&e, &a, &b);
  int warm = 0;
  e.ScheduleAfter(Millis(10), std::make_unique<CountEvent>(&warm));
  e.RunUntil(Millis(10));
  b.Listen(Ipv4("10.0.0.2"), 80);
  a.OpenActive(Ipv4("10.0.0.1"), 40000, Ipv4("10.0.0.2"), 80, 0);
  std::string got;
  b.onData = [&](const std::vector<uint8_t> &d) {
    got.append(reinterpret_cast<const char *>(d.data()), d.size());
  };
  e.RunUntil(Seconds(1000));
  CHECK(a.state == TcpConnection::Established);
  CHECK(b.tsEnabled);
  CHECK(b.tsRecent > 0);
  auto tsopt = [](uint32_t val, uint32_t ecr) {
    std::vector<uint8_t> o{8, 10};
    for (int i = 3; i >= 0; --i)
      o.push_back(uint8_t(val >> (8 * i)));
    for (int i = 3; i >= 0; --i)
      o.push_back(uint8_t(ecr >> (8 * i)));
    return o;
  };
  TcpSegment old;
  old.srcPort = a.localPort;
  old.dstPort = 80;
  old.seq = a.sndNxt;
  old.ack = b.sndNxt;
  old.flags = TcpSegment::kAck | TcpSegment::kPsh;
  old.options = tsopt(b.tsRecent - 1, 0);
  old.payload = {'z'};
  b.OnSegment(old, a.localIp);
  CHECK(got.empty());
  TcpSegment fresh = old;
  fresh.options = tsopt(b.tsRecent + 1, 0);
  b.OnSegment(fresh, a.localIp);
  CHECK(got == "z");
}
static std::vector<uint8_t> TcpTsOpt(uint32_t val, uint32_t ecr) {
  std::vector<uint8_t> o{8, 10};
  for (int i = 3; i >= 0; --i)
    o.push_back(uint8_t(val >> (8 * i)));
  for (int i = 3; i >= 0; --i)
    o.push_back(uint8_t(ecr >> (8 * i)));
  return o;
}
static void TestTcpRstSynSent() {
  Engine e;
  TcpConnection a, b;
  a.SetScheduler(&e);
  b.SetScheduler(&e);
  Wire w(&e, &a, &b);
  b.Listen(Ipv4("10.0.0.2"), 80);
  a.OpenActive(Ipv4("10.0.0.1"), 40000, Ipv4("10.0.0.2"), 80, 1000);
  CHECK(a.state == TcpConnection::SynSent);
  TcpSegment rst;
  rst.srcPort = 80;
  rst.dstPort = 40000;
  rst.flags = TcpSegment::kRst | TcpSegment::kAck;
  rst.seq = 777;
  rst.ack = a.sndNxt + 1;
  a.OnSegment(rst, b.localIp);
  CHECK(a.state == TcpConnection::SynSent);
  rst.ack = a.sndNxt;
  a.OnSegment(rst, b.localIp);
  CHECK(a.state == TcpConnection::Closed);
}
static void TestTcpPawsRst() {
  Engine e;
  TcpConnection a, b;
  a.SetScheduler(&e);
  b.SetScheduler(&e);
  Wire w(&e, &a, &b);
  int warm = 0;
  e.ScheduleAfter(Millis(10), std::make_unique<CountEvent>(&warm));
  e.RunUntil(Millis(10));
  b.Listen(Ipv4("10.0.0.2"), 80);
  a.OpenActive(Ipv4("10.0.0.1"), 40000, Ipv4("10.0.0.2"), 80, 0);
  e.RunUntil(Seconds(1000));
  CHECK(a.state == TcpConnection::Established);
  CHECK(a.tsEnabled);
  CHECK(a.tsRecent > 0);
  TcpSegment rst;
  rst.srcPort = 80;
  rst.dstPort = 40000;
  rst.flags = TcpSegment::kRst | TcpSegment::kAck;
  rst.seq = a.rcvNxt;
  rst.ack = a.sndNxt;
  rst.options = TcpTsOpt(a.tsRecent - 1, 0);
  a.OnSegment(rst, b.localIp);
  CHECK(a.state == TcpConnection::Closed);
}
static void TestTcpZeroWindowGate() {
  Engine e;
  TcpConnection a, b;
  a.SetScheduler(&e);
  b.SetScheduler(&e);
  Wire w(&e, &a, &b);
  b.Listen(Ipv4("10.0.0.2"), 80);
  a.OpenActive(Ipv4("10.0.0.1"), 40000, Ipv4("10.0.0.2"), 80, 1000);
  std::string got;
  b.onData = [&](const std::vector<uint8_t> &d) {
    got.append(reinterpret_cast<const char *>(d.data()), d.size());
  };
  e.RunUntil(Seconds(1000));
  CHECK(a.state == TcpConnection::Established);
  b.rcvWnd = 0;
  b.SendSeg(TcpSegment::kAck, b.sndNxt, b.rcvNxt, std::vector<uint8_t>(),
            false);
  e.RunUntil(Seconds(1100));
  CHECK(a.sndWnd == 0);
  uint32_t before = a.sndNxt;
  a.SendData({'z'});
  e.RunUntil(Seconds(3000));
  CHECK(a.sndNxt == before);
  CHECK(got.empty());
  b.rcvWnd = 65535;
  b.SendSeg(TcpSegment::kAck, b.sndNxt, b.rcvNxt, std::vector<uint8_t>(),
            false);
  e.RunUntil(Seconds(8000));
  CHECK(got == "z");
  CHECK(a.sndNxt > before);
}
static void TestTcpRstValidation() {
  Engine e;
  TcpConnection a, b;
  a.SetScheduler(&e);
  b.SetScheduler(&e);
  Wire w(&e, &a, &b);
  b.Listen(Ipv4("10.0.0.2"), 80);
  a.OpenActive(Ipv4("10.0.0.1"), 40000, Ipv4("10.0.0.2"), 80, 0);
  e.RunUntil(Seconds(1000));
  CHECK(a.state == TcpConnection::Established);
  TcpSegment rst;
  rst.srcPort = 80;
  rst.dstPort = 40000;
  rst.flags = TcpSegment::kRst | TcpSegment::kAck;
  rst.seq = a.rcvNxt + 70000;
  rst.ack = a.sndNxt;
  a.OnSegment(rst, b.localIp);
  CHECK(a.state == TcpConnection::Established);
  rst.seq = a.rcvNxt;
  a.OnSegment(rst, b.localIp);
  CHECK(a.state == TcpConnection::Closed);
}
static void TestTcpRttReset() {
  Engine e;
  TcpConnection a, b;
  a.SetScheduler(&e);
  b.SetScheduler(&e);
  Wire w(&e, &a, &b);
  b.Listen(Ipv4("10.0.0.2"), 80);
  a.OpenActive(Ipv4("10.0.0.1"), 40000, Ipv4("10.0.0.2"), 80, 1000);
  e.RunUntil(Seconds(1000));
  CHECK(a.state == TcpConnection::Established);
  CHECK(!a.rttValid);
  a.SendData({'a', 'b'});
  e.RunUntil(Seconds(2000));
  CHECK(a.rttValid);
  CHECK(a.rto >= a.rtoMin);
  CHECK(a.rto <= a.rtoMax);
  TcpSegment rst;
  rst.srcPort = 80;
  rst.dstPort = 40000;
  rst.seq = b.sndNxt;
  rst.ack = a.sndNxt;
  rst.flags = TcpSegment::kRst | TcpSegment::kAck;
  a.OnSegment(rst, b.localIp);
  CHECK(a.state == TcpConnection::Closed);
}
static void TestTcpRetransmit() {
  Engine e;
  TcpConnection a, b;
  a.SetScheduler(&e);
  b.SetScheduler(&e);
  Wire w(&e, &a, &b);
  b.Listen(Ipv4("10.0.0.2"), 80);
  a.OpenActive(Ipv4("10.0.0.1"), 40000, Ipv4("10.0.0.2"), 80, 1000);
  std::string got;
  b.onData = [&](const std::vector<uint8_t> &d) {
    got.append(reinterpret_cast<const char *>(d.data()), d.size());
  };
  e.RunUntil(Seconds(1000));
  CHECK(a.state == TcpConnection::Established);
  w.dropA = true;
  a.SendData({'x'});
  e.RunUntil(Seconds(5000));
  CHECK(got == "x");
  CHECK(a.totalRetransmits > 0);
}
static void TestTcpCubic() {
  Engine e;
  TcpConnection a, b;
  a.SetScheduler(&e);
  b.SetScheduler(&e);
  Wire w(&e, &a, &b);
  b.Listen(Ipv4("10.0.0.2"), 80);
  a.congestion = TcpConnection::Cubic;
  a.OpenActive(Ipv4("10.0.0.1"), 40000, Ipv4("10.0.0.2"), 80, 1000);
  std::string got;
  b.onData = [&](const std::vector<uint8_t> &d) {
    got.append(reinterpret_cast<const char *>(d.data()), d.size());
  };
  e.RunUntil(Seconds(1000));
  CHECK(a.state == TcpConnection::Established);
  w.dropA = true;
  a.SendData({'c', 'u', 'b', 'i', 'c'});
  e.RunUntil(Seconds(10000));
  CHECK(got == "cubic");
  CHECK(a.totalRetransmits > 0);
  CHECK(a.cubicWMax > 0.0);
}
static void TestTcpTlp() {
  Engine e;
  TcpConnection a, b;
  a.SetScheduler(&e);
  b.SetScheduler(&e);
  Wire w(&e, &a, &b);
  b.Listen(Ipv4("10.0.0.2"), 80);
  a.tlpEnabled = true;
  a.OpenActive(Ipv4("10.0.0.1"), 40000, Ipv4("10.0.0.2"), 80, 1000);
  std::string got;
  b.onData = [&](const std::vector<uint8_t> &d) {
    got.append(reinterpret_cast<const char *>(d.data()), d.size());
  };
  e.RunUntil(Seconds(1000));
  CHECK(a.state == TcpConnection::Established);
  w.dropA = true;
  a.SendData({'t', 'l', 'p'});
  e.RunUntil(Seconds(10000));
  CHECK(got == "tlp");
  CHECK(a.tlpProbes > 0);
}
static void TestTcpPrr() {
  Engine e;
  TcpConnection a, b;
  a.SetScheduler(&e);
  b.SetScheduler(&e);
  Wire w(&e, &a, &b);
  b.Listen(Ipv4("10.0.0.2"), 80);
  a.prrEnabled = true;
  a.OpenActive(Ipv4("10.0.0.1"), 40000, Ipv4("10.0.0.2"), 80, 1000);
  std::string got;
  b.onData = [&](const std::vector<uint8_t> &d) {
    got.append(reinterpret_cast<const char *>(d.data()), d.size());
  };
  e.RunUntil(Seconds(1000));
  CHECK(a.state == TcpConnection::Established);
  std::vector<uint8_t> data(5000, 'p');
  a.cwnd = 6000;
  w.dropA = true;
  a.SendData(data);
  e.RunUntil(Seconds(20000));
  CHECK(got.size() == data.size());
  CHECK(a.prrAcked > 0);
}
static void TestTcpRack() {
  Engine e;
  TcpConnection a, b;
  a.SetScheduler(&e);
  b.SetScheduler(&e);
  Wire w(&e, &a, &b);
  b.Listen(Ipv4("10.0.0.2"), 80);
  a.rackEnabled = true;
  a.OpenActive(Ipv4("10.0.0.1"), 40000, Ipv4("10.0.0.2"), 80, 1000);
  std::string got;
  b.onData = [&](const std::vector<uint8_t> &d) {
    got.append(reinterpret_cast<const char *>(d.data()), d.size());
  };
  e.RunUntil(Seconds(1000));
  CHECK(a.state == TcpConnection::Established);
  std::vector<uint8_t> data(5000, 'r');
  a.cwnd = 6000;
  a.rackRtt = 1;
  w.dropA = true;
  a.SendData(data);
  e.RunUntil(Seconds(20000));
  CHECK(got.size() == data.size());
  CHECK(a.rackRetransmits > 0);
}
static void TestTcpPacing() {
  Engine e;
  TcpConnection a, b;
  a.SetScheduler(&e);
  b.SetScheduler(&e);
  Wire w(&e, &a, &b);
  b.Listen(Ipv4("10.0.0.2"), 80);
  a.pacingEnabled = true;
  a.OpenActive(Ipv4("10.0.0.1"), 40000, Ipv4("10.0.0.2"), 80, 1000);
  std::size_t got = 0;
  b.onData = [&](const std::vector<uint8_t> &d) { got += d.size(); };
  e.RunUntil(Seconds(1000));
  CHECK(a.state == TcpConnection::Established);
  std::vector<uint8_t> data(5000, 'p');
  a.SendData(data);
  e.RunUntil(Seconds(200000));
  CHECK(got == data.size());
}
static void TestTcpEcn() {
  Engine e;
  TcpConnection a, b;
  a.SetScheduler(&e);
  b.SetScheduler(&e);
  Wire w(&e, &a, &b);
  b.Listen(Ipv4("10.0.0.2"), 80);
  a.OpenActive(Ipv4("10.0.0.1"), 40000, Ipv4("10.0.0.2"), 80, 1000);
  e.RunUntil(Seconds(1000));
  CHECK(a.state == TcpConnection::Established);
  CHECK(a.ecnEnabled);
  CHECK(b.ecnEnabled);
}
static void TestChecksum() {
  CHECK(Checksum::Compute(std::vector<uint8_t>{}) == 0xFFFF);
  CHECK(Checksum::Compute(std::vector<uint8_t>{0x00}) == 0xFFFF);
  CHECK(Checksum::Compute(std::vector<uint8_t>{0xFF}) == 0x00FF);
  CHECK(Checksum::Compute(std::vector<uint8_t>{0xFF, 0xFF}) == 0x0000);
  CHECK(Checksum::Compute(std::vector<uint8_t>{0x12, 0x34, 0x56}) == 0x97CB);
  CHECK(Checksum::Finish(0) == 0xFFFF);
  CHECK(Checksum::Finish(0xFFFF) == 0x0000);
  CHECK(Checksum::Finish(0x12345) == 0xDCB9);
  std::vector<uint8_t> data{0x00, 0x01, 0xF2, 0x03, 0xF4, 0xF5, 0xF6, 0xF7};
  uint16_t c = Checksum::Compute(data);
  std::vector<uint8_t> full = data;
  full.push_back(uint8_t(c >> 8));
  full.push_back(uint8_t(c));
  CHECK(Checksum::Compute(full) == 0x0000);
  std::vector<uint8_t> skip{0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
  std::vector<uint8_t> zero = skip;
  zero[2] = 0;
  zero[3] = 0;
  CHECK(Checksum::ComputeSkipping(skip, 2, 2) == Checksum::Compute(zero));
  CHECK(Checksum::Sum(skip) == (0x1122u + 0x3344u + 0x5566u));
  CHECK(Checksum::Sum(0x0001u, skip.data(), skip.size()) ==
        0x0001u + 0x1122u + 0x3344u + 0x5566u);
  std::vector<uint8_t> odd{0xAB, 0xCD, 0xEF};
  CHECK(Checksum::Sum(odd) == (0xABCDu + 0xEF00u));
  Ipv4 s4("192.0.2.1");
  Ipv4 d4("198.51.100.7");
  CHECK(Checksum::PseudoHeader4(s4, d4, 6, 20) ==
        (0xC000u + 0x0201u + 0xC633u + 0x6407u + 6u + 20u));
  std::vector<uint8_t> body{0x00, 0x01, 0x00, 0x02};
  uint32_t acc4 = Checksum::PseudoHeader4(s4, d4, 6, uint16_t(body.size()));
  acc4 = Checksum::Sum(acc4, body.data(), body.size());
  CHECK(Checksum::Compute4(body, s4, d4, 6) == Checksum::Finish(acc4));
  Ipv6 s6("2001:db8::1");
  Ipv6 d6("2001:db8::2");
  uint32_t expect6 = 0;
  for (std::size_t i = 0; i < 16; i += 2)
    expect6 += (uint32_t(s6.bytes[i]) << 8) | s6.bytes[i + 1];
  for (std::size_t i = 0; i < 16; i += 2)
    expect6 += (uint32_t(d6.bytes[i]) << 8) | d6.bytes[i + 1];
  expect6 += 8u + 58u;
  CHECK(Checksum::PseudoHeader6(s6, d6, 8, 58) == expect6);
  std::vector<uint8_t> b6{0x80, 0x00, 0xAA, 0xBB};
  uint32_t acc6 = Checksum::PseudoHeader6(s6, d6, uint32_t(b6.size()), 58);
  acc6 = Checksum::Sum(acc6, b6.data(), b6.size());
  CHECK(Checksum::Compute6(b6, s6, d6, 58) == Checksum::Finish(acc6));
  std::vector<uint8_t> zero6{0x00, 0x00, 0xAA, 0xBB};
  CHECK(Checksum::Compute6Skipping(b6, s6, d6, 58, 0, 2) ==
        Checksum::Compute6(zero6, s6, d6, 58));
  CHECK(Checksum::Fletcher(std::vector<uint8_t>{}, 2) == 0xFFFF);
  CHECK(Checksum::Fletcher(std::vector<uint8_t>{0, 0, 1, 0}, 2) == 0xF00E);
}
static void TestBer() {
  std::vector<uint8_t> out;
  Ber::AppendLength(out, 0);
  Ber::AppendLength(out, 127);
  Ber::AppendLength(out, 128);
  Ber::AppendLength(out, 300);
  Ber::AppendLength(out, 0x123456);
  CHECK(out == std::vector<uint8_t>({0x00, 0x7F, 0x81, 0x80, 0x82, 0x01, 0x2C,
                                     0x83, 0x12, 0x34, 0x56}));
  std::vector<uint8_t> tlv;
  Ber::AppendTLV(tlv, 0x04, {1, 2, 3});
  CHECK(tlv == std::vector<uint8_t>({0x04, 0x03, 1, 2, 3}));
  std::size_t off = 0, start = 0, len = 0;
  CHECK(Ber::ReadTLV(tlv, off, 0x04, start, len));
  CHECK(start == 2 && len == 3 && off == 5);
  off = 0;
  CHECK(!Ber::ReadTLV(tlv, off, 0x05, start, len));
  off = 0;
  CHECK(!Ber::ReadTLV(std::vector<uint8_t>{0x04}, off, 0x04, start, len));
  off = 0;
  CHECK(!Ber::ReadTLV(std::vector<uint8_t>{0x04, 0x05, 1}, off, 0x04, start,
                      len));
  std::size_t o = 0, l = 0;
  CHECK(Ber::ReadLength(std::vector<uint8_t>{0x82, 0x01, 0x2C}, o, l));
  CHECK(l == 300 && o == 3);
  o = 0;
  CHECK(!Ber::ReadLength(std::vector<uint8_t>{0x80}, o, l));
  o = 0;
  CHECK(!Ber::ReadLength(std::vector<uint8_t>{0x85, 1, 2, 3, 4, 5}, o, l));
  o = 0;
  CHECK(!Ber::ReadLength(std::vector<uint8_t>{0x82, 0x01}, o, l));
  o = 5;
  CHECK(!Ber::ReadLength(std::vector<uint8_t>{0x00, 0, 0, 0, 0}, o, l));
  std::vector<uint8_t> i0;
  Ber::AppendInt(i0, 0);
  CHECK(i0 == std::vector<uint8_t>({0x02, 0x01, 0x00}));
  std::vector<uint8_t> i127;
  Ber::AppendInt(i127, 127);
  CHECK(i127 == std::vector<uint8_t>({0x02, 0x01, 0x7F}));
  std::vector<uint8_t> i128;
  Ber::AppendInt(i128, 128);
  CHECK(i128 == std::vector<uint8_t>({0x02, 0x02, 0x00, 0x80}));
  std::vector<uint8_t> i256;
  Ber::AppendInt(i256, 256);
  CHECK(i256 == std::vector<uint8_t>({0x02, 0x02, 0x01, 0x00}));
  std::vector<uint8_t> iNeg;
  Ber::AppendInt(iNeg, -1);
  CHECK(iNeg == std::vector<uint8_t>({0x02, 0x04, 0xFF, 0xFF, 0xFF, 0xFF}));
  std::vector<uint8_t> iMin;
  Ber::AppendInt(iMin, -2147483647);
  CHECK(iMin == std::vector<uint8_t>({0x02, 0x04, 0x80, 0x00, 0x00, 0x01}));
  std::vector<uint8_t> tagged;
  Ber::AppendIntTag(tagged, 0x41, 5);
  CHECK(tagged == std::vector<uint8_t>({0x41, 0x01, 0x05}));
  int32_t v = 0;
  CHECK(Ber::ReadInt(std::vector<uint8_t>{0x00, 0x80}, 0, 2, v));
  CHECK(v == 128);
  CHECK(Ber::ReadInt(std::vector<uint8_t>{0x7F}, 0, 1, v));
  CHECK(v == 127);
  CHECK(Ber::ReadInt(std::vector<uint8_t>{0xFF}, 0, 1, v));
  CHECK(v == int32_t(0x808080FFu));
  CHECK(Ber::ReadInt(std::vector<uint8_t>{0xFF}, 0, 1, v, false));
  CHECK(v == 255);
  CHECK(Ber::ReadInt(std::vector<uint8_t>{0x80}, 0, 1, v));
  CHECK(v == int32_t(0x80808080u));
  CHECK(Ber::ReadInt(std::vector<uint8_t>{0xFF, 0xFF}, 0, 2, v));
  CHECK(v == int32_t(0x8080FFFFu));
  CHECK(Ber::ReadInt(std::vector<uint8_t>{0xFF, 0xFF}, 0, 2, v, false));
  CHECK(v == 65535);
  CHECK(!Ber::ReadInt(std::vector<uint8_t>{0x00}, 0, 0, v));
  CHECK(!Ber::ReadInt(std::vector<uint8_t>(5, 0), 0, 5, v));
}
static void TestPimParsingEdges() {
  auto fix = [](std::vector<uint8_t> b) {
    b[2] = 0;
    b[3] = 0;
    uint16_t c = Checksum::Compute(b);
    b[2] = uint8_t(c >> 8);
    b[3] = uint8_t(c);
    return b;
  };
  PimMessage out;
  PimMessage rs;
  rs.type = PimMessage::kRegisterStop;
  rs.group = Ipv4("239.5.5.5");
  rs.source = Ipv4("10.9.9.9");
  CHECK(PimMessage::TryFromBytes(rs.ToBytes(), out));
  CHECK(out == rs);
  PimMessage as;
  as.type = PimMessage::kAssert;
  as.group = Ipv4("239.6.6.6");
  as.source = Ipv4("10.6.6.6");
  as.payload = {0, 0, 0, 7};
  CHECK(PimMessage::TryFromBytes(as.ToBytes(), out));
  CHECK(out == as);
  PimMessage crp;
  crp.type = PimMessage::kCandidateRp;
  crp.upstream = Ipv4("10.1.1.1");
  crp.action = 42;
  crp.group = Ipv4("239.7.0.0");
  crp.payload = {16};
  CHECK(PimMessage::TryFromBytes(crp.ToBytes(), out));
  CHECK(out == crp);
  PimMessage crpDefault;
  crpDefault.type = PimMessage::kCandidateRp;
  crpDefault.upstream = Ipv4("10.1.1.2");
  crpDefault.group = Ipv4("239.8.0.0");
  std::vector<uint8_t> crpb = crpDefault.ToBytes();
  CHECK(crpb.back() == 4);
  CHECK(PimMessage::TryFromBytes(crpb, out));
  CHECK(out.payload == std::vector<uint8_t>({4}));
  PimMessage boot;
  boot.type = 4;
  boot.payload = {1, 2, 3, 4, 5, 6, 7};
  CHECK(PimMessage::TryFromBytes(boot.ToBytes(), out));
  CHECK(out.payload == boot.payload);
  PimMessage hello;
  hello.type = PimMessage::kHello;
  hello.payload = {9, 8, 7};
  CHECK(PimMessage::TryFromBytes(hello.ToBytes(), out));
  CHECK(out.payload == hello.payload);
  PimMessage jp;
  jp.type = PimMessage::kJoinPrune;
  jp.action = 0;
  jp.upstream = Ipv4("10.2.2.2");
  jp.group = Ipv4("239.9.9.9");
  jp.source = Ipv4("10.3.3.3");
  CHECK(PimMessage::TryFromBytes(jp.ToBytes(), out));
  CHECK(out == jp);
  std::vector<uint8_t> bad = hello.ToBytes();
  bad[0] = 0x10;
  CHECK(!PimMessage::TryFromBytes(bad, out));
  CHECK(!PimMessage::TryFromBytes(std::vector<uint8_t>{0x20, 0, 0, 0}, out));
  CHECK(!PimMessage::TryFromBytes(std::vector<uint8_t>{0x20, 0, 0}, out));
  std::vector<uint8_t> regShort(8, 0);
  regShort[0] = 0x21;
  CHECK(!PimMessage::TryFromBytes(fix(regShort), out));
  std::vector<uint8_t> stopShort(8, 0);
  stopShort[0] = 0x22;
  CHECK(!PimMessage::TryFromBytes(fix(stopShort), out));
  std::vector<uint8_t> assertShort(8, 0);
  assertShort[0] = 0x25;
  CHECK(!PimMessage::TryFromBytes(fix(assertShort), out));
  std::vector<uint8_t> jpShort(16, 0);
  jpShort[0] = 0x23;
  CHECK(!PimMessage::TryFromBytes(fix(jpShort), out));
  std::vector<uint8_t> crpShort(13, 0);
  crpShort[0] = 0x28;
  CHECK(!PimMessage::TryFromBytes(fix(crpShort), out));
}
static void TestPim6ParsingEdges() {
  auto fix = [](std::vector<uint8_t> b) {
    b[2] = 0;
    b[3] = 0;
    uint16_t c = Checksum::Compute(b);
    b[2] = uint8_t(c >> 8);
    b[3] = uint8_t(c);
    return b;
  };
  Pim6Message out;
  Pim6Message rs;
  rs.type = Pim6Message::kRegisterStop;
  rs.group = Ipv6("ff3e::55");
  rs.source = Ipv6("2001:db8::55");
  CHECK(Pim6Message::TryFromBytes(rs.ToBytes(), out));
  CHECK(out == rs);
  Pim6Message as;
  as.type = Pim6Message::kAssert;
  as.group = Ipv6("ff3e::66");
  as.source = Ipv6("2001:db8::66");
  as.payload = {0, 0, 0, 9};
  CHECK(Pim6Message::TryFromBytes(as.ToBytes(), out));
  CHECK(out == as);
  Pim6Message crp;
  crp.type = Pim6Message::kCandidateRp;
  crp.upstream = Ipv6("2001:db8::1");
  crp.action = 7;
  crp.group = Ipv6("ff3e::700");
  crp.payload = {32};
  CHECK(Pim6Message::TryFromBytes(crp.ToBytes(), out));
  CHECK(out == crp);
  Pim6Message boot;
  boot.type = 4;
  boot.payload = {1, 2, 3, 4};
  CHECK(Pim6Message::TryFromBytes(boot.ToBytes(), out));
  CHECK(out.payload == boot.payload);
  Pim6Message jp;
  jp.type = Pim6Message::kJoinPrune;
  jp.action = 1;
  jp.upstream = Ipv6("2001:db8::2");
  jp.group = Ipv6("ff3e::99");
  jp.source = Ipv6("2001:db8::3");
  CHECK(Pim6Message::TryFromBytes(jp.ToBytes(), out));
  CHECK(out == jp);
  Ipv6 s("2001:db8::10");
  Ipv6 d("ff02::d");
  Pim6Message hello;
  hello.type = Pim6Message::kHello;
  hello.payload = {5, 6, 7};
  std::vector<uint8_t> hb = hello.ToBytes(&s, &d);
  CHECK(Pim6Message::TryFromBytes(hb, out, &s, &d));
  CHECK(out.payload == hello.payload);
  hb[5] ^= 0x01;
  CHECK(!Pim6Message::TryFromBytes(hb, out, &s, &d));
  std::vector<uint8_t> bad = hello.ToBytes();
  bad[0] = 0x10;
  CHECK(!Pim6Message::TryFromBytes(bad, out));
  CHECK(!Pim6Message::TryFromBytes(std::vector<uint8_t>{0x20, 0, 0}, out));
  std::vector<uint8_t> regShort(35, 0);
  regShort[0] = 0x21;
  CHECK(!Pim6Message::TryFromBytes(fix(regShort), out));
  std::vector<uint8_t> stopShort(35, 0);
  stopShort[0] = 0x22;
  CHECK(!Pim6Message::TryFromBytes(fix(stopShort), out));
  std::vector<uint8_t> assertShort(35, 0);
  assertShort[0] = 0x25;
  CHECK(!Pim6Message::TryFromBytes(fix(assertShort), out));
  std::vector<uint8_t> jpShort(52, 0);
  jpShort[0] = 0x23;
  CHECK(!Pim6Message::TryFromBytes(fix(jpShort), out));
  std::vector<uint8_t> crpShort(37, 0);
  crpShort[0] = 0x28;
  CHECK(!Pim6Message::TryFromBytes(fix(crpShort), out));
}
static void TestSnmpBerEdges() {
  SnmpMessage m;
  m.version = 1;
  m.community = std::string(130, 'c');
  m.pduType = SnmpMessage::kGetResponse;
  m.requestId = -12345;
  m.errorStatus = 2;
  m.errorIndex = 1;
  SnmpVarbind vb0;
  vb0.oid = {1, 3, 6, 1, 2, 1, 1, 1, 0};
  vb0.valueType = SnmpMessage::kNull;
  SnmpVarbind vb1;
  vb1.oid = {1, 3, 6, 1, 2, 1, 1, 5, 0};
  vb1.valueType = SnmpMessage::kInteger;
  vb1.intValue = -5;
  SnmpVarbind vb2;
  vb2.oid = {1, 3, 6, 1, 4, 1, 9, 1, 0};
  vb2.valueType = SnmpMessage::kOctetString;
  vb2.stringValue = std::string(200, 'x');
  SnmpVarbind vb3;
  vb3.oid = {1, 3, 6, 1, 4, 1, 9, 2, 0};
  vb3.valueType = SnmpMessage::kOid;
  vb3.oidValue = {1, 3, 6, 1, 4, 1, 9, 2, 1};
  m.varbinds = {vb0, vb1, vb2, vb3};
  std::vector<uint8_t> b = m.ToBytes();
  SnmpMessage out;
  CHECK(SnmpMessage::TryFromBytes(b, out));
  CHECK(out.community == m.community);
  CHECK(out.requestId == -12345);
  CHECK(out.varbinds.size() == 4);
  CHECK(out.varbinds[0].valueType == SnmpMessage::kNull);
  CHECK(out.varbinds[1].intValue == -5);
  CHECK(out.varbinds[2].stringValue == vb2.stringValue);
  CHECK(out.varbinds[3].oidValue == vb3.oidValue);
  std::vector<uint8_t> pdu = m.PduToBytes();
  SnmpMessage po;
  CHECK(SnmpMessage::PduFromBytes(pdu, po));
  CHECK(po.varbinds.size() == 4);
  CHECK(po.varbinds[1].intValue == -5);
  CHECK(!SnmpMessage::TryFromBytes(std::vector<uint8_t>{0x31, 0x00}, out));
  CHECK(!SnmpMessage::TryFromBytes(std::vector<uint8_t>{0x30}, out));
  CHECK(!SnmpMessage::PduFromBytes(std::vector<uint8_t>{}, po));
  CHECK(!SnmpMessage::PduFromBytes(std::vector<uint8_t>{0xA2, 0x05}, po));
  CHECK(
      !SnmpMessage::TryFromBytes(std::vector<uint8_t>{0x30, 0x80, 0x00}, out));
  CHECK(!SnmpMessage::TryFromBytes(
      std::vector<uint8_t>{0x30, 0x85, 0, 0, 0, 0, 0}, out));
  CHECK(!SnmpV3Message::LooksLike(
      std::vector<uint8_t>{0x30, 0x03, 0x02, 0x01, 0x01}));
  SnmpV3Message v3;
  CHECK(!SnmpV3Message::TryFromBytes(std::vector<uint8_t>{}, v3));
  CHECK(!SnmpV3Message::TryFromBytes(std::vector<uint8_t>{0x30, 0x00}, v3));
}
static void TestOspfChecksumEdges() {
  CHECK(OspfPacket::LsaChecksum(std::vector<uint8_t>(5, 0)) == 0);
  CHECK(Ospf6Packet::LsaChecksum(std::vector<uint8_t>(5, 0)) == 0);
  CHECK(OspfPacket::PacketChecksum(std::vector<uint8_t>(30, 0)) == 0xFFFF);
  CHECK(Ospf6Packet::PacketChecksum(std::vector<uint8_t>(20, 0)) == 0xFFFF);
  std::vector<uint8_t> fl(24, 1);
  CHECK(OspfPacket::LsaChecksum(fl) == Ospf6Packet::LsaChecksum(fl));
  Ipv6 s("2001:db8::1");
  Ipv6 d("2001:db8::2");
  std::vector<uint8_t> pkt(24, 0);
  uint16_t c6 = Ospf6Packet::PacketChecksum(pkt, s, d);
  uint32_t acc = Checksum::PseudoHeader6(s, d, uint32_t(pkt.size()), 89);
  acc = Checksum::Sum(acc, pkt.data(), pkt.size(), 12, 2);
  CHECK(c6 == Checksum::Finish(acc));
}
static void TestPimRouterCoverage() {
  Engine e;
  Topology t;
  t.SetEngine(&e);
  t.AddRouter("R");
  t.AddPort("R", Mac("22:22:22:22:22:01"), Ipv4("10.0.0.1"), 24);
  t.AddPort("R", Mac("22:22:22:22:22:02"), Ipv4("10.0.1.1"), 24);
  Router *r = dynamic_cast<Router *>(t.FindDevice("R"));
  CHECK(r != nullptr);
  Port *p0 = r->portList[0];
  Port *p1 = r->portList[1];
  CHECK(!r->PimIsRp());
  CHECK(!r->PimIsRpForGroup(Ipv4("239.1.1.1")));
  r->SetPim(true, Ipv4::Any());
  CHECK(r->pimEnabled);
  CHECK(!r->PimIsRp());
  CHECK(r->PimActiveRp().value == 0);
  CHECK(r->PimRpForGroup(Ipv4("239.1.1.1")).value == 0);
  CHECK(!r->PimIsRpForGroup(Ipv4("239.1.1.1")));
  Router::PimRpAdv a1;
  a1.rp = Ipv4("10.0.0.1");
  a1.priority = 10;
  a1.group = Ipv4("239.0.0.0");
  a1.prefixLen = 8;
  Router::PimRpAdv a2;
  a2.rp = Ipv4("10.0.1.1");
  a2.priority = 20;
  a2.group = Ipv4("239.1.0.0");
  a2.prefixLen = 16;
  Router::PimRpAdv a3;
  a3.rp = Ipv4("10.0.1.2");
  a3.priority = 20;
  a3.group = Ipv4("239.1.0.0");
  a3.prefixLen = 16;
  r->pimRpSet = {a1, a2, a3};
  CHECK(r->PimActiveRp() == Ipv4("10.0.1.2"));
  Ipv4 rp = r->PimRpForGroup(Ipv4("239.1.2.3"));
  CHECK(rp == Ipv4("10.0.1.1") || rp == Ipv4("10.0.1.2"));
  CHECK(r->PimRpForGroup(Ipv4("239.5.5.5")) == Ipv4("10.0.0.1"));
  CHECK(r->PimIsRpForGroup(Ipv4("239.5.5.5")));
  CHECK(r->PimIsRp());
  r->pimBsr = Ipv4::Any();
  r->pimLocalRp.clear();
  r->PimAddCrp(a1);
  CHECK(r->pimLocalRp.size() == 1);
  Router::PimRpAdv a1b = a1;
  a1b.priority = 99;
  r->PimAddCrp(a1b);
  CHECK(r->pimLocalRp.size() == 1);
  CHECK(r->pimLocalRp[0].priority == 99);
  r->pimBsr = Ipv4("10.0.0.1");
  r->PimAddCrp(a1b);
  r->pimBsrCandidate = true;
  r->pimLocalRp = {a1, a2};
  r->SendPimBootstrap();
  CHECK(r->pimBootstraps == 1);
  CHECK(r->pimBsr == Ipv4("10.0.0.1"));
  r->AddRoute(Ipv4Subnet("192.0.2.0/24"), Ipv4("10.0.0.2"), false);
  r->pimBsr = Ipv4("192.0.2.1");
  r->pimRpSet.clear();
  r->pimLocalRp = {a1};
  r->SendPimLocalCrps();
  Router::PimRpAdv remote;
  remote.rp = Ipv4("192.0.2.1");
  remote.priority = 1;
  remote.group = Ipv4("239.0.0.0");
  remote.prefixLen = 8;
  r->pimRpSet = {remote};
  r->SendPimJoinUpstream(Ipv4("239.9.9.9"));
  r->SendPimJoinUpstream(Ipv4("239.9.9.9"));
  r->SendPimPruneUpstream(Ipv4("239.9.9.9"));
  r->SendPimSourceJoin(Ipv4("239.9.9.9"), Ipv4("10.0.1.50"));
  r->SendPimSourceJoin(Ipv4("239.9.9.9"), Ipv4("10.0.1.50"));
  r->SendPimSourcePrune(Ipv4("239.9.9.9"), Ipv4("10.0.1.50"));
  r->SendPimAssert(p1, Ipv4("239.9.9.9"), Ipv4("10.0.1.50"));
  r->SendPimAssert(nullptr, Ipv4("239.9.9.9"), Ipv4("10.0.1.50"));
  PimMessage arbitrary;
  arbitrary.type = PimMessage::kHello;
  r->SendPim(Ipv4("203.0.113.1"), arbitrary, 1);
  IpPacket inner(Ipv4("10.0.1.50"), Ipv4("239.9.9.9"), 17, {1, 2, 3});
  r->pimRegStopped.clear();
  r->SendPimRegister(inner);
  CHECK(r->pimRegisters == 1);
  r->pimRegStopped.insert({inner.srcIp, inner.dstIp});
  r->SendPimRegister(inner);
  r->pimRegStopped.clear();
  r->SendPimNullRegister(Ipv4("239.9.9.9"), Ipv4("10.0.1.50"));
  r->pimOutPorts[Ipv4("239.9.9.9")].insert(p1);
  r->pimExpiry[{Ipv4("239.9.9.9"), p1}] = 0;
  r->pimSgExpiry[{Ipv4("239.9.9.9"), p1}] = 0;
  r->pimRegStopped.insert({Ipv4("239.9.9.9"), Ipv4("10.0.1.50")});
  r->pimLocalRp = {a1};
  r->pimBsr = Ipv4("192.0.2.1");
  r->PimTick(r->pimGen);
  r->pimBsr = Ipv4::Any();
  r->pimRpSet.clear();
  r->pimNeighbors.clear();
  PimMessage hello;
  hello.type = PimMessage::kHello;
  hello.payload = {1};
  IpPacket hip(Ipv4("10.0.1.9"), Ipv4("224.0.0.13"), IpPacket::kPim,
               hello.ToBytes());
  r->HandlePim(p1, hip, Mac());
  CHECK(r->pimNeighbors.count(Ipv4("10.0.1.9")) == 1);
  std::vector<uint8_t> boot;
  Ipv4 bsr("192.0.2.1");
  for (int i = 0; i < 4; ++i)
    boot.push_back(uint8_t(bsr.value >> (24 - 8 * i)));
  boot.push_back(5);
  boot.push_back(1);
  for (int i = 0; i < 4; ++i)
    boot.push_back(uint8_t(remote.rp.value >> (24 - 8 * i)));
  boot.push_back(remote.priority);
  for (int i = 0; i < 4; ++i)
    boot.push_back(uint8_t(remote.group.value >> (24 - 8 * i)));
  boot.push_back(remote.prefixLen);
  PimMessage bm;
  bm.type = 4;
  bm.payload = boot;
  IpPacket bip(Ipv4("10.0.1.9"), Ipv4("224.0.0.13"), IpPacket::kPim,
               bm.ToBytes());
  r->pimBsr = Ipv4::Any();
  r->pimRpSet.clear();
  r->HandlePim(p1, bip, Mac());
  CHECK(r->pimBootstrapRx == 1);
  CHECK(r->pimBsr == bsr);
  CHECK(r->pimRpSet.size() == 1);
  r->pimBsrCandidate = true;
  r->pimBsr = Ipv4("10.0.0.1");
  r->pimLocalRp.clear();
  PimMessage crp;
  crp.type = PimMessage::kCandidateRp;
  crp.upstream = Ipv4("10.0.1.2");
  crp.action = 7;
  crp.group = Ipv4("239.4.0.0");
  crp.payload = {16};
  IpPacket cip(Ipv4("10.0.1.9"), Ipv4("224.0.0.13"), IpPacket::kPim,
               crp.ToBytes());
  r->HandlePim(p1, cip, Mac());
  CHECK(r->pimLocalRp.size() == 1);
  PimMessage smallBoot;
  smallBoot.type = 4;
  smallBoot.payload = {1, 2};
  IpPacket sbip(Ipv4("10.0.1.9"), Ipv4("224.0.0.13"), IpPacket::kPim,
                smallBoot.ToBytes());
  r->HandlePim(p1, sbip, Mac());
  PimMessage as;
  as.type = PimMessage::kAssert;
  as.group = Ipv4("239.9.9.9");
  as.source = Ipv4("10.0.1.50");
  IpPacket aip(Ipv4("10.0.1.9"), Ipv4("224.0.0.13"), IpPacket::kPim,
               as.ToBytes());
  r->HandlePim(p1, aip, Mac());
  PimMessage reg;
  reg.type = PimMessage::kRegister;
  reg.group = Ipv4("239.9.9.9");
  reg.source = Ipv4("10.0.1.50");
  reg.payload = {1, 2, 3};
  IpPacket rip(Ipv4("10.0.1.9"), Ipv4("192.0.2.1"), IpPacket::kPim,
               reg.ToBytes());
  r->HandlePim(p1, rip, Mac());
  r->pimRp = Ipv4("10.0.0.1");
  IpPacket innerValid(Ipv4("10.0.1.50"), Ipv4("239.9.9.9"), 17, {9, 9});
  innerValid.ttl = 1;
  reg.payload = innerValid.ToBytes();
  PimMessage regOk = reg;
  IpPacket rip2(Ipv4("10.0.1.9"), Ipv4("192.0.2.1"), IpPacket::kPim,
                regOk.ToBytes());
  r->pimRegStopped.clear();
  r->HandlePim(p1, rip2, Mac());
  CHECK(r->pimRegisterRx == 1);
  innerValid.ttl = 5;
  reg.payload = innerValid.ToBytes();
  r->pimOutPorts[Ipv4("239.9.9.9")].insert(p0);
  PimMessage regFwd = reg;
  IpPacket rip3(Ipv4("10.0.1.9"), Ipv4("192.0.2.1"), IpPacket::kPim,
                regFwd.ToBytes());
  r->HandlePim(p1, rip3, Mac());
  PimMessage stop;
  stop.type = PimMessage::kRegisterStop;
  stop.group = Ipv4("239.9.9.9");
  stop.source = Ipv4("10.0.1.50");
  IpPacket stip(Ipv4("10.0.1.9"), Ipv4("192.0.2.1"), IpPacket::kPim,
                stop.ToBytes());
  r->HandlePim(p1, stip, Mac());
  CHECK(r->pimRegStops == 1);
  r->pimRp = Ipv4::Any();
  r->pimRpSet = {remote};
  PimMessage join;
  join.type = PimMessage::kJoinPrune;
  join.action = 1;
  join.group = Ipv4("239.9.8.8");
  join.upstream = Ipv4("10.0.0.2");
  IpPacket jip(Ipv4("10.0.1.9"), Ipv4("192.0.2.1"), IpPacket::kPim,
               join.ToBytes());
  r->HandlePim(p1, jip, Mac());
  CHECK(r->pimJoins == 1);
  PimMessage joinSrc = join;
  joinSrc.source = Ipv4("10.0.1.50");
  IpPacket jsip(Ipv4("10.0.1.9"), Ipv4("192.0.2.1"), IpPacket::kPim,
                joinSrc.ToBytes());
  r->HandlePim(p1, jsip, Mac());
  PimMessage prune = join;
  prune.action = 0;
  IpPacket prip(Ipv4("10.0.1.9"), Ipv4("192.0.2.1"), IpPacket::kPim,
                prune.ToBytes());
  r->HandlePim(p1, prip, Mac());
  CHECK(r->pimPrunes == 1);
  PimMessage pruneSrc = joinSrc;
  pruneSrc.action = 0;
  IpPacket psip(Ipv4("10.0.1.9"), Ipv4("192.0.2.1"), IpPacket::kPim,
                pruneSrc.ToBytes());
  r->HandlePim(p1, psip, Mac());
  IgmpMessage igmp;
  igmp.type = IgmpMessage::kReport;
  igmp.group = Ipv4("239.9.7.7");
  IpPacket iip(Ipv4("10.0.1.9"), Ipv4("239.9.7.7"), 2, igmp.ToBytes());
  r->HandlePimIgmp(p1, iip);
  CHECK(r->pimOutPorts.count(Ipv4("239.9.7.7")) == 1);
  IgmpMessage igmpBad;
  igmpBad.type = IgmpMessage::kReport;
  igmpBad.group = Ipv4("10.1.1.1");
  IpPacket ibip(Ipv4("10.0.1.9"), Ipv4("10.1.1.1"), 2, igmpBad.ToBytes());
  r->HandlePimIgmp(p1, ibip);
  IgmpMessage leave;
  leave.type = IgmpMessage::kLeave;
  leave.group = Ipv4("239.9.7.7");
  IpPacket lip(Ipv4("10.0.1.9"), Ipv4("239.9.7.7"), 2, leave.ToBytes());
  r->HandlePimIgmp(p1, lip);
  CHECK(r->pimOutPorts.count(Ipv4("239.9.7.7")) == 0);
  r->SetPim(false, Ipv4::Any());
  CHECK(!r->pimEnabled);
}
static void TestPim6RouterCoverage() {
  Engine e;
  Topology t;
  t.SetEngine(&e);
  t.AddRouter("R");
  t.AddPort("R", Mac("22:22:22:22:23:01"), Ipv4("10.0.0.1"), 24);
  t.AddPort("R", Mac("22:22:22:22:23:02"), Ipv4("10.0.1.1"), 24);
  Router *r = dynamic_cast<Router *>(t.FindDevice("R"));
  CHECK(r != nullptr);
  Port *p0 = r->portList[0];
  Port *p1 = r->portList[1];
  p0->hasIp6 = true;
  p0->ip6 = Ipv6("2001:db8:1::1");
  p0->prefix6 = 64;
  p1->hasIp6 = true;
  p1->ip6 = Ipv6("2001:db8:2::1");
  p1->prefix6 = 64;
  r->RebuildConnected6();
  CHECK(!r->Pim6IsRp());
  CHECK(!r->Pim6IsRpForGroup(Ipv6("ff3e::1")));
  r->SetPim6(true, Ipv6());
  CHECK(r->pim6Enabled);
  CHECK(!r->Pim6IsRp());
  CHECK(r->Pim6ActiveRp().IsAny());
  CHECK(r->Pim6RpForGroup(Ipv6("ff3e::1")).IsAny());
  Router::Pim6RpAdv a1;
  a1.rp = Ipv6("2001:db8:1::1");
  a1.priority = 10;
  a1.group = Ipv6("ff00::");
  a1.prefixLen = 8;
  Router::Pim6RpAdv a2;
  a2.rp = Ipv6("2001:db8:2::1");
  a2.priority = 20;
  a2.group = Ipv6("ff3e::");
  a2.prefixLen = 16;
  r->pim6RpSet = {a1, a2};
  CHECK(r->Pim6ActiveRp() == Ipv6("2001:db8:2::1"));
  CHECK(r->Pim6RpForGroup(Ipv6("ff3e::9")) == Ipv6("2001:db8:2::1"));
  CHECK(r->Pim6IsRpForGroup(Ipv6("ff3e::9")));
  CHECK(r->Pim6IsRp());
  r->pim6Bsr = Ipv6();
  r->pim6LocalRp.clear();
  r->Pim6AddCrp(a1);
  CHECK(r->pim6LocalRp.size() == 1);
  Router::Pim6RpAdv a1b = a1;
  a1b.priority = 77;
  r->Pim6AddCrp(a1b);
  CHECK(r->pim6LocalRp.size() == 1);
  CHECK(r->pim6LocalRp[0].priority == 77);
  r->pim6Bsr = Ipv6("2001:db8:1::1");
  r->Pim6AddCrp(a1b);
  r->pim6BsrCandidate = true;
  r->pim6LocalRp = {a1, a2};
  r->SendPim6Bootstrap();
  CHECK(r->pim6Bootstraps == 1);
  CHECK(r->pim6Bsr == Ipv6("2001:db8:1::1"));
  r->AddRoute6(Ipv6Subnet(Ipv6("2001:db8:aaaa::"), 64), Ipv6("2001:db8:1::99"),
               false, nullptr);
  r->pim6Bsr = Ipv6("2001:db8:aaaa::1");
  r->pim6RpSet.clear();
  r->pim6LocalRp = {a1};
  r->SendPim6LocalCrps();
  Router::Pim6RpAdv remote;
  remote.rp = Ipv6("2001:db8:aaaa::1");
  remote.priority = 1;
  remote.group = Ipv6("ff00::");
  remote.prefixLen = 8;
  r->pim6RpSet = {remote};
  r->SendPim6JoinUpstream(Ipv6("ff3e::9"));
  r->SendPim6JoinUpstream(Ipv6("ff3e::9"));
  r->SendPim6PruneUpstream(Ipv6("ff3e::9"));
  r->SendPim6SourceJoin(Ipv6("ff3e::9"), Ipv6("2001:db8:2::50"));
  r->SendPim6SourceJoin(Ipv6("ff3e::9"), Ipv6("2001:db8:2::50"));
  r->SendPim6SourcePrune(Ipv6("ff3e::9"), Ipv6("2001:db8:2::50"));
  r->SendPim6Assert(p1, Ipv6("ff3e::9"), Ipv6("2001:db8:2::50"));
  r->SendPim6Assert(nullptr, Ipv6("ff3e::9"), Ipv6("2001:db8:2::50"));
  Pim6Message arbitrary;
  arbitrary.type = Pim6Message::kHello;
  r->SendPim6(Ipv6("2001:db8:bbbb::1"), arbitrary, 1);
  Ipv6Packet inner(Ipv6("2001:db8:2::50"), Ipv6("ff3e::9"), 17, {1, 2, 3});
  r->pim6RegStopped.clear();
  r->SendPim6Register(inner);
  CHECK(r->pim6Registers == 1);
  r->pim6RegStopped.insert({inner.srcIp, inner.dstIp});
  r->SendPim6Register(inner);
  r->pim6RegStopped.clear();
  r->SendPim6NullRegister(Ipv6("ff3e::9"), Ipv6("2001:db8:2::50"));
  r->pim6Nbrs[p0].push_back(Router::Pim6Nbr{Ipv6("2001:db8:1::9"), 5, 0});
  r->pim6Nbrs[p0].push_back(Router::Pim6Nbr{Ipv6("2001:db8:1::8"), 5, 100});
  r->pim6OutPorts[Ipv6("ff3e::9")].insert(p1);
  r->pim6Expiry[{Ipv6("ff3e::9"), p1}] = 0;
  r->pim6SgExpiry[{Ipv6("ff3e::9"), p1}] = 0;
  r->pim6RegStopped.insert({Ipv6("ff3e::9"), Ipv6("2001:db8:2::50")});
  r->pim6LocalRp = {a1};
  r->pim6Bsr = Ipv6("2001:db8:aaaa::1");
  r->Pim6Tick(r->pim6Gen);
  CHECK(r->pim6Dr.count(p0) == 1);
  r->pim6Bsr = Ipv6();
  r->pim6RpSet.clear();
  r->pim6Neighbors.clear();
  Ipv6 ps("2001:db8:2::9");
  Ipv6 pd("ff02::d");
  Pim6Message hello;
  hello.type = Pim6Message::kHello;
  hello.payload = {1};
  Ipv6Packet hip(ps, pd, IpPacket::kPim, hello.ToBytes(&ps, &pd));
  r->HandlePim6(p1, hip, Mac());
  CHECK(r->pim6Neighbors.count(ps) == 1);
  std::vector<uint8_t> boot;
  for (uint8_t x : remote.rp.bytes)
    boot.push_back(x);
  boot.push_back(5);
  boot.push_back(1);
  for (uint8_t x : remote.rp.bytes)
    boot.push_back(x);
  boot.push_back(remote.priority);
  for (uint8_t x : remote.group.bytes)
    boot.push_back(x);
  boot.push_back(remote.prefixLen);
  Pim6Message bm;
  bm.type = 4;
  bm.payload = boot;
  Ipv6Packet bip(ps, pd, IpPacket::kPim, bm.ToBytes(&ps, &pd));
  r->pim6Bsr = Ipv6();
  r->pim6RpSet.clear();
  r->HandlePim6(p1, bip, Mac());
  CHECK(r->pim6BootstrapRx == 1);
  CHECK(r->pim6RpSet.size() == 1);
  r->pim6BsrCandidate = true;
  r->pim6Bsr = Ipv6("2001:db8:1::1");
  r->pim6LocalRp.clear();
  Pim6Message crp;
  crp.type = Pim6Message::kCandidateRp;
  crp.upstream = Ipv6("2001:db8:2::1");
  crp.action = 7;
  crp.group = Ipv6("ff3e::");
  crp.payload = {16};
  Ipv6Packet cip(ps, pd, IpPacket::kPim, crp.ToBytes(&ps, &pd));
  r->HandlePim6(p1, cip, Mac());
  CHECK(r->pim6LocalRp.size() == 1);
  Pim6Message smallBoot;
  smallBoot.type = 4;
  smallBoot.payload = {1, 2};
  Ipv6Packet sbip(ps, pd, IpPacket::kPim, smallBoot.ToBytes(&ps, &pd));
  r->HandlePim6(p1, sbip, Mac());
  Pim6Message as;
  as.type = Pim6Message::kAssert;
  as.group = Ipv6("ff3e::9");
  as.source = Ipv6("2001:db8:2::50");
  Ipv6Packet aip(ps, pd, IpPacket::kPim, as.ToBytes(&ps, &pd));
  r->HandlePim6(p1, aip, Mac());
  Pim6Message reg;
  reg.type = Pim6Message::kRegister;
  reg.group = Ipv6("ff3e::9");
  reg.source = Ipv6("2001:db8:2::50");
  reg.payload = {1, 2, 3};
  Ipv6Packet rip(ps, Ipv6("2001:db8:aaaa::1"), IpPacket::kPim,
                 reg.ToBytes(&ps, &pd));
  r->HandlePim6(p1, rip, Mac());
  r->pim6Rp = Ipv6("2001:db8:1::1");
  Ipv6Packet innerValid(Ipv6("2001:db8:2::50"), Ipv6("ff3e::9"), 17, {9, 9});
  innerValid.hopLimit = 1;
  reg.payload = innerValid.ToBytes();
  Pim6Message regOk = reg;
  Ipv6Packet rip2(ps, pd, IpPacket::kPim, regOk.ToBytes(&ps, &pd));
  r->pim6RegStopped.clear();
  r->HandlePim6(p1, rip2, Mac());
  CHECK(r->pim6RegisterRx == 1);
  innerValid.hopLimit = 5;
  reg.payload = innerValid.ToBytes();
  r->pim6OutPorts[Ipv6("ff3e::9")].insert(p0);
  Pim6Message regFwd = reg;
  Ipv6Packet rip3(ps, pd, IpPacket::kPim, regFwd.ToBytes(&ps, &pd));
  r->HandlePim6(p1, rip3, Mac());
  Pim6Message stop;
  stop.type = Pim6Message::kRegisterStop;
  stop.group = Ipv6("ff3e::9");
  stop.source = Ipv6("2001:db8:2::50");
  Ipv6Packet stip(ps, pd, IpPacket::kPim, stop.ToBytes(&ps, &pd));
  r->HandlePim6(p1, stip, Mac());
  CHECK(r->pim6RegStops == 1);
  r->pim6Rp = Ipv6();
  r->pim6RpSet = {remote};
  Pim6Message join;
  join.type = Pim6Message::kJoinPrune;
  join.action = 1;
  join.group = Ipv6("ff3e::8");
  join.upstream = Ipv6("2001:db8:1::99");
  Ipv6Packet jip(ps, pd, IpPacket::kPim, join.ToBytes(&ps, &pd));
  r->HandlePim6(p1, jip, Mac());
  CHECK(r->pim6Joins == 1);
  Pim6Message joinSrc = join;
  joinSrc.source = Ipv6("2001:db8:2::50");
  Ipv6Packet jsip(ps, pd, IpPacket::kPim, joinSrc.ToBytes(&ps, &pd));
  r->HandlePim6(p1, jsip, Mac());
  Pim6Message prune = join;
  prune.action = 0;
  Ipv6Packet prip(ps, pd, IpPacket::kPim, prune.ToBytes(&ps, &pd));
  r->HandlePim6(p1, prip, Mac());
  CHECK(r->pim6Prunes == 1);
  Pim6Message pruneSrc = joinSrc;
  pruneSrc.action = 0;
  Ipv6Packet psip(ps, pd, IpPacket::kPim, pruneSrc.ToBytes(&ps, &pd));
  r->HandlePim6(p1, psip, Mac());
  Ipv6 group131("ff3e::131");
  Icmpv6Message mld;
  mld.type = 131;
  mld.payload.assign(group131.bytes.begin(), group131.bytes.end());
  Ipv6Packet mip(ps, pd, 58, mld.ToBytes(ps, pd));
  r->HandlePim6Mld(p1, mip, mld);
  CHECK(r->pim6OutPorts.count(group131) == 1);
  Ipv6 group132 = group131;
  Icmpv6Message mldLeave;
  mldLeave.type = 132;
  mldLeave.payload.assign(group132.bytes.begin(), group132.bytes.end());
  Ipv6Packet mip2(ps, pd, 58, mldLeave.ToBytes(ps, pd));
  r->HandlePim6Mld(p1, mip2, mldLeave);
  CHECK(r->pim6OutPorts.count(group132) == 0);
  Ipv6 group143("ff3e::143");
  std::vector<uint8_t> rec;
  rec.push_back(1);
  rec.push_back(0);
  rec.push_back(0);
  rec.push_back(0);
  for (uint8_t x : group143.bytes)
    rec.push_back(x);
  Icmpv6Message mldReport;
  mldReport.type = 143;
  mldReport.payload = rec;
  Ipv6Packet mip3(ps, pd, 58, mldReport.ToBytes(ps, pd));
  r->HandlePim6Mld(p1, mip3, mldReport);
  CHECK(r->pim6OutPorts.count(group143) == 1);
  rec[0] = 3;
  Icmpv6Message mldDone;
  mldDone.type = 143;
  mldDone.payload = rec;
  Ipv6Packet mip4(ps, pd, 58, mldDone.ToBytes(ps, pd));
  r->HandlePim6Mld(p1, mip4, mldDone);
  CHECK(r->pim6OutPorts.count(group143) == 0);
  r->SetPim6(false, Ipv6());
  CHECK(!r->pim6Enabled);
}
static void TestTimeUnits() {
  CHECK(kNano == 1);
  CHECK(kMicro == 1000);
  CHECK(kMilli == 1000000);
  CHECK(kSecond == 1000000000ull);
  CHECK(Seconds(1) == kSecond);
  CHECK(Seconds(30) == 30000000000ull);
  CHECK(Millis(2) == 2000000ull);
  uint64_t ns = 0;
  CHECK(ParseDuration("500ns", ns) && ns == 500);
  CHECK(ParseDuration("10us", ns) && ns == 10000);
  CHECK(ParseDuration("2ms", ns) && ns == 2000000);
  CHECK(ParseDuration("30s", ns) && ns == 30000000000ull);
  CHECK(ParseDuration("123", ns) && ns == 123);
  CHECK(!ParseDuration("", ns));
  CHECK(!ParseDuration("abc", ns));
  CHECK(!ParseDuration("10xs", ns));
  CHECK(!ParseDuration("-5s", ns));
  CHECK(!ParseDuration("10 s", ns));
  CHECK(!ParseDuration("s", ns));
  CHECK(ParseSecondsOrSuffixed("20", ns) && ns == 20000000000ull);
  CHECK(ParseSecondsOrSuffixed("5ms", ns) && ns == 5000000);
  CHECK(!ParseSecondsOrSuffixed("5x", ns));
  CHECK(!ParseSecondsOrSuffixed("", ns));
  CHECK(FormatDuration(0) == "0ns");
  CHECK(FormatDuration(500) == "500ns");
  CHECK(FormatDuration(1000) == "1us");
  CHECK(FormatDuration(1200) == "1.2us");
  CHECK(FormatDuration(1250) == "1.25us");
  CHECK(FormatDuration(1005) == "1.005us");
  CHECK(FormatDuration(1000000) == "1ms");
  CHECK(FormatDuration(1500000) == "1.5ms");
  CHECK(FormatDuration(2000000000ull) == "2s");
  CHECK(FormatDuration(1500000000ull) == "1.5s");
}

int main() {
  TestIpv4();
  TestSubnet();
  TestMac();
  TestArp();
  TestArpExtra();
  TestIpPacket();
  TestIcmp();
  TestEthernet();
  TestStpBpdu();
  TestTopologyCaps();
  TestEngineEventCap();
  TestIpExtra();
  TestMessagesExtra();
  TestEngineBasics();
  TestTopologyBuilder();
  TestDropReasons();
TestPortQueue();
TestUdpFlow();
  TestPingEndToEnd();
  TestRouteEndToEnd();
  TestIcmpErrors();
  TestPcapCaps();
  TestJsonRoundTrip();
  TestCommandRunner();
  TestCommandSmoke();
  TestUxCommands();
  TestStateIpv6();
  TestExport();
  TestTraceroute();
  TestUdp();
  TestUdpEcho();
  TestCommands();
  TestTcpSegment();
  TestDhcpMessage();
  TestDnsMessage();
  TestDnsExtra();
  TestIpv6();
  TestIpv6Extra();
  TestIpv6SubnetExtra();
  TestIpv6Packet();
  TestIpv6PacketExtra();
  TestBgpMessage();
  TestBgpExtra();
  TestBgp6();
  TestBgpSelection();
  TestBgpPolicy();
  TestLldp();
  TestVrrp6Packet();
  TestVrrpPacket();
  TestVrrpExtra();
  TestLacpPacket();
  TestRouterAdvert();
  TestDhcpSnooping();
  TestIgmpMessage();
  TestSnmpMessage();
  TestSnmpExtra();
  TestSnmpV3Message();
  TestIpsecAh();
  TestAes();
  TestSnmpV3Privacy();
  TestPimMessage();
  TestPim6Message();
  TestByteIO();
  TestPimUtil();
  TestSwitchSnoop();
  TestLineEditorHistory();
  TestScaffold();
  TestMalformedParsers();
  TestLint();
TestCommandCatalog();
TestExperimentSpec();
  TestLinkImpair();
  TestLinkRate();
  TestQueueAqm();
  TestQueueSched();
  TestSwitchFabric();
  TestFaultModel();
  TestDropReasons();
TestPortQueue();
TestUdpFlow();
  TestDropReasonNames();
  TestChecksum();
  TestBer();
  TestPimParsingEdges();
  TestPim6ParsingEdges();
  TestSnmpBerEdges();
  TestOspfChecksumEdges();
  TestPimRouterCoverage();
  TestPim6RouterCoverage();
  TestPimAssertGranularity();
  TestDhcp6Message();
  TestDhcp6RelayMessage();
  TestIpv6Fragments();
  TestHmacTsig();
  TestRipMessage();
  TestOspfPacket();
  TestOspfExtra();
  TestOspf6Packet();
  TestOspf6Extra();
  TestMd5();
  TestOspfMd5();
  TestSha();
  TestOspfSha();
  TestTcpEcho();
  TestAcl();
  TestTcpCore();
  TestTcpPathMtu();
  TestTcpRetransmit();
  TestTcpCubic();
  TestTcpTlp();
  TestTcpPrr();
  TestTcpRack();
  TestTcpPacing();
  TestTcpEcn();
  TestTcpSack();
  TestTcpRttReset();
  TestTcpDsack();
  TestTcpRstValidation();
  TestTcpRstSynSent();
  TestTcpPawsRst();
  TestTcpZeroWindowGate();
  TestTcpSimultaneous();
  TestTcpPersist();
  TestTcpLimit();
  TestTcpDelayedAck();
  TestTcpNagle();
  TestTcpLargeTransfer();
  TestTcpPaws();
  TestTimeUnits();
  std::printf("%d passed, %d failed\n", g_pass, g_fail);
  return g_fail == 0 ? 0 : 1;
}