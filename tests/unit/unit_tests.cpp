#include "core/Ipv4.hpp"
#include "core/Ipv4Subnet.hpp"
#include "core/Ipv6.hpp"
#include "core/Ipv6Subnet.hpp"
#include "core/Ipv6Packet.hpp"
#include "core/Icmpv6Message.hpp"
#include "core/BgpMessage.hpp"
#include "core/Lldp.hpp"
#include "core/VrrpPacket.hpp"
#include "core/Vrrp6Packet.hpp"
#include "core/LacpPacket.hpp"
#include "core/RouterAdvert.hpp"
#include "core/IgmpMessage.hpp"
#include "core/SnmpMessage.hpp"
#include "core/SnmpV3Message.hpp"
#include "core/IpsecAh.hpp"
#include "core/Aes.hpp"
#include "core/PimMessage.hpp"
#include "core/Pim6Message.hpp"
#include "core/Dhcp6Message.hpp"
#include "core/Mac.hpp"
#include "core/ARP.hpp"
#include "core/IpPacket.hpp"
#include "core/IcmpMessage.hpp"
#include "core/EthernetFrame.hpp"
#include "core/UdpDatagram.hpp"
#include "core/TcpSegment.hpp"
#include "core/DhcpMessage.hpp"
#include "core/DnsMessage.hpp"
#include "core/RipMessage.hpp"
#include "core/OspfPacket.hpp"
#include "core/Ospf6Packet.hpp"
#include "core/Md5.hpp"
#include "core/Sha.hpp"
#include "core/Hmac.hpp"
#include "device/StpBpdu.hpp"
#include "device/EndDevice.hpp"
#include "device/Router.hpp"
#include "device/Switch.hpp"
#include "device/Port.hpp"
#include "topo/Topology.hpp"
#include "topo/JsonConfig.hpp"
#include "topo/CommandRunner.hpp"
#include "topo/Export.hpp"
#include "netstack/TcpConnection.hpp"
#include "engine/Engine.hpp"
#include "engine/Event.hpp"
#include "engine/Pcap.hpp"

#include <cstdio>
#include <cstdint>
#include <string>
#include <vector>
#include <memory>
#include <stdexcept>
#include <sstream>
#include <iostream>
#include <functional>
#include <utility>
#include <fstream>

static int g_pass = 0;
static int g_fail = 0;

static void check(bool cond, const char *expr, const char *file, int line)
{
    if (cond)
    {
        ++g_pass;
    }
    else
    {
        ++g_fail;
        std::fprintf(stderr, "FAIL %s:%d  %s\n", file, line, expr);
    }
}

#define CHECK(x) check((x), #x, __FILE__, __LINE__)

namespace
{
    struct ChainEvent : Event
    {
        void Execute(Engine &en) override
        {
            en.ScheduleAfter(1, std::make_unique<ChainEvent>());
            en.ScheduleAfter(1, std::make_unique<ChainEvent>());
        }
        const char *Name() const override { return "chain"; }
    };

    struct CountEvent : Event
    {
        int *counter;
        explicit CountEvent(int *c) : counter(c) {}
        void Execute(Engine &) override { ++*counter; }
        const char *Name() const override { return "count"; }
    };

    std::string Capture(const std::function<void()> &fn)
    {
        std::ostringstream ss;
        std::streambuf *old = std::cout.rdbuf(ss.rdbuf());
        fn();
        std::cout.rdbuf(old);
        return ss.str();
    }
}

struct SegEvent : Event
{
    TcpConnection *dst;
    TcpSegment seg;
    Ipv4 src;

    SegEvent(TcpConnection *d, const TcpSegment &s, const Ipv4 &ip)
        : dst(d), seg(s), src(ip) {}

    void Execute(Engine &) override { dst->OnSegment(seg, src); }
    const char *Name() const override { return "tcp-wire"; }
};

struct Wire
{
    Engine *engine;
    TcpConnection *a;
    TcpConnection *b;
    bool dropA = false;

    Wire(Engine *e, TcpConnection *A, TcpConnection *B) : engine(e), a(A), b(B)
    {
        a->out = [this](const TcpSegment &s) {
            if(dropA) { dropA = false; return; }
            engine->ScheduleAfter(1, std::make_unique<SegEvent>(b, s, a->localIp));
        };
        b->out = [this](const TcpSegment &s) {
            engine->ScheduleAfter(1, std::make_unique<SegEvent>(a, s, b->localIp));
        };
    }
};

static void TestIpv4()
{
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

static void TestSubnet()
{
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

static void TestMac()
{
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

static void TestArp()
{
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

static void TestArpExtra()
{
    ARP req = ARP::MakeRequest(Ipv4("10.0.0.1"), Mac("aa:aa:aa:aa:aa:01"),
                               Ipv4("10.0.0.2"));
    CHECK(req.ToString().find("request") != std::string::npos);

    ARP rep = ARP::MakeReply(Ipv4("10.0.0.2"), Mac("aa:aa:aa:aa:aa:02"),
                             Ipv4("10.0.0.1"), Mac("aa:aa:aa:aa:aa:01"));
    CHECK(rep.IsReply());
    CHECK(!rep.IsRequest());
    CHECK(rep.ToString().find("reply") != std::string::npos);

    ARP unknown(9, Mac("aa:aa:aa:aa:aa:03"), Ipv4("10.0.0.3"),
                Mac::Zero(), Ipv4("10.0.0.4"));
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

static void TestIpPacket()
{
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

static void TestIcmp()
{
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

static void TestEthernet()
{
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

static void TestStpBpdu()
{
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

static void TestTopologyCaps()
{
    Topology t;
    for(std::size_t i = 0; i < Topology::kMaxDevices; ++i)
        t.AddEndDevice("D" + std::to_string(i));

    bool threw = false;
    try { t.AddEndDevice("overflow"); }
    catch(const std::length_error &) { threw = true; }
    CHECK(threw);
}

static void TestEngineEventCap()
{
    Engine e;
    e.maxEvents = 100;
    e.ScheduleAfter(0, std::make_unique<ChainEvent>());
    e.Run();
    CHECK(e.halted);
    CHECK(e.queue.Size() <= 100);
    CHECK(!e.queue.Empty());
}

static void TestIpExtra()
{
    Ipv4 a;
    CHECK(Ipv4::TryParse("0.0.0.0", a));
    CHECK(a == Ipv4::Any());
    CHECK(Ipv4::TryParse("255.255.255.255", a));
    CHECK(a == Ipv4::Broadcast());
    CHECK(!Ipv4::TryParse("1.2.3.256", a));
    CHECK(!Ipv4::TryParse("1..2.3", a));
    CHECK(!Ipv4::TryParse("1.2.3.", a));

    bool threw = false;
    try { Ipv4Subnet bad(Ipv4("10.0.0.0"), 33); }
    catch(const std::invalid_argument &) { threw = true; }
    CHECK(threw);

    Ipv4Subnet s;
    CHECK(!Ipv4Subnet::TryParse("10.0.0.0/", s));
    CHECK(!Ipv4Subnet::TryParse("10.0.0.0/abc", s));

    Mac m("aa:bb:cc:dd:ee:ff");
    CHECK(m.ToString() == "aa:bb:cc:dd:ee:ff");
    CHECK(!(m == Mac::Broadcast()));
    CHECK(Mac::Zero() < m);
}

static void TestMessagesExtra()
{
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
    try { IpPacket huge(Ipv4::Any(), Ipv4::Any(), 1, std::vector<uint8_t>(65600, 0)); (void)huge.ToBytes(); }
    catch(const std::length_error &) { threw = true; }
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

static void TestEngineBasics()
{
    Engine e;
    int count = 0;
    e.ScheduleAt(10, std::make_unique<CountEvent>(&count));
    e.ScheduleAt(5, std::make_unique<CountEvent>(&count));
    e.RunUntil(5);
    CHECK(count == 1);
    CHECK(e.Now() == 5);
    e.RunUntil(10);
    CHECK(count == 2);

    e.Reset();
    CHECK(e.Now() == 0);
    CHECK(e.queue.Empty());

    int traced = 0;
    e.trace = [&](uint64_t, const char *) { ++traced; };
    e.ScheduleAfter(1, std::make_unique<CountEvent>(&count));
    e.Run();
    CHECK(traced == 1);

    Engine ce;
    int ran = 0;
    ce.ScheduleAt(10, std::make_unique<CountEvent>(&ran));
    std::unique_ptr<CountEvent> cancelledEv =
        std::make_unique<CountEvent>(&ran);
    CountEvent *cancelled = cancelledEv.get();
    ce.ScheduleAt(50, std::move(cancelledEv));
    cancelled->cancelled = true;
    ce.RunUntil(100);
    CHECK(ran == 1);
    CHECK(ce.Now() == 10);
    CHECK(ce.queue.Empty());
}

static void TestTopologyBuilder()
{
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
    try { t.FindDevice("nope"); } catch(const std::invalid_argument &) { threw = true; }
    CHECK(threw);
    threw = false;
    try { t.FindPort("A", 9); } catch(const std::out_of_range &) { threw = true; }
    CHECK(threw);
    threw = false;
    try { t.AddEndDevice("A"); } catch(const std::invalid_argument &) { threw = true; }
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

    t.Clear();
    CHECK(t.devices.empty());
    CHECK(t.ports.empty());
    CHECK(t.links.empty());
}

static void TestDropReasons()
{
    Port p;
    p.CountDrop(DropReason::Mtu);
    p.CountDrop(DropReason::Mtu);
    p.CountDrop(DropReason::Acl);
    CHECK(p.drop == 3);
    CHECK(p.dropByReason[static_cast<std::size_t>(DropReason::Mtu)] == 2);
    CHECK(p.dropByReason[static_cast<std::size_t>(DropReason::Acl)] == 1);
    CHECK(std::string(DropReasonName(DropReason::Mtu)) == "mtu");
    CHECK(std::string(DropReasonName(DropReason::NoRoute)) == "no-route");
}

static void TestPingEndToEnd()
{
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
        e.RunUntil(1000);
    });
    CHECK(out.find("ping reply") != std::string::npos);
}

static void TestRouteEndToEnd()
{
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
        e.RunUntil(1000);
    });
    CHECK(out.find("ping reply") != std::string::npos);
}

static void TestIcmpErrors()
{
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
        e.RunUntil(1000);
    });
    CHECK(out.find("icmp unreachable") != std::string::npos);

    std::string out2 = Capture([&]() {
        a->SendPing(Ipv4("10.0.1.2"), 0, 1);
        e.RunUntil(2000);
    });
    CHECK(out2.find("icmp time exceeded") != std::string::npos);
}

static void TestPcapCaps()
{
    PcapWriter w;
    w.maxFrames = 2;
    w.maxBytes = 1024;
    CHECK(w.Open("/tmp/yanas_unit.pcap"));
    std::vector<uint8_t> frame(10, 0);
    w.Write(0, frame);
    w.Write(1, frame);
    w.Write(2, frame);
    CHECK(w.overflow);
    CHECK(w.Count() == 2);
    w.Close();
    std::remove("/tmp/yanas_unit.pcap");
}

static void TestJsonRoundTrip()
{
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

    LayoutMap layout;
    layout["A"] = std::make_pair(10, 20);
    std::string err;
    CHECK(SaveTopologyJson(t, "/tmp/yanas_unit.yn", layout, err));

    std::vector<std::string> cmds;
    LayoutMap parsed;
    std::string err2;
    CHECK(ParseConfigJson("/tmp/yanas_unit.yn", cmds, parsed, err2));
    CHECK(!cmds.empty());
    CHECK(parsed.count("A") == 1);
    bool hasIpv6 = false;
    for(const std::string &c : cmds)
        if(c == "set-ip6 A:0 2001:db8::1/64")
            hasIpv6 = true;
    CHECK(hasIpv6);
    CHECK(!ParseConfigJson("/tmp/yanas_missing.yn", cmds, parsed, err2));
    std::remove("/tmp/yanas_unit.yn");
}

static void TestCommandRunner()
{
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

static void TestUxCommands()
{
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
    try
    {
        RunScriptLine(ctx, "ospf6-stauts");
    }
    catch(const std::invalid_argument &err)
    {
        threw = true;
        CHECK(std::string(err.what()).find("did you mean") != std::string::npos);
    }
    CHECK(threw);

    Capture([&]() { RunScriptLine(ctx, "new"); });
    CHECK(t.devices.empty());
}

static void TestStateIpv6()
{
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

static void TestExport()
{
    Topology t;
    t.AddEndDevice("A");
    t.AddSwitch("S");
    t.AddPort("A", Mac("aa:aa:aa:aa:aa:01"), Ipv4("10.0.0.1"), 24);
    t.AddPort("S", Mac("11:11:11:11:11:01"));
    t.Connect("A", 0, "S", 0);

    std::string err;
    CHECK(ExportDot(t, "/tmp/yn_unit.dot", err));
    CHECK(ExportSvg(t, "/tmp/yn_unit.svg", err));

    std::ifstream dot("/tmp/yn_unit.dot");
    std::stringstream ds;
    ds << dot.rdbuf();
    CHECK(ds.str().find("graph") != std::string::npos);

    std::ifstream svg("/tmp/yn_unit.svg");
    std::stringstream ss;
    ss << svg.rdbuf();
    CHECK(ss.str().find("<svg") != std::string::npos);

    std::remove("/tmp/yn_unit.dot");
    std::remove("/tmp/yn_unit.svg");
}

static void TestTraceroute()
{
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
        e.RunUntil(2000);
    });
    CHECK(out.find("hop 1: 10.0.0.254") != std::string::npos);
    CHECK(out.find("hop 2: 10.0.1.2") != std::string::npos);
}

static void TestUdp()
{
    UdpDatagram d;
    d.srcPort = 1234;
    d.dstPort = 7;
    d.payload = { 1, 2, 3 };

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

static void TestUdpEcho()
{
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
        e.RunUntil(1000);
    });
    CHECK(out.find("udp from 10.0.0.2:7 \"hello\"") != std::string::npos);
}

static void TestCommands()
{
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

static void TestTcpSegment()
{
    TcpSegment s;
    s.srcPort = 1234;
    s.dstPort = 80;
    s.seq = 100;
    s.ack = 200;
    s.flags = TcpSegment::kSyn | TcpSegment::kAck;
    s.payload = { 1, 2 };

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
    c.options = { 2, 4, 0x05, 0xB4 };
    c.payload = { 9, 8 };

    Ipv4 srcIp("10.0.0.1"), dstIp("10.0.0.2");
    std::vector<uint8_t> cb = c.ToBytes(srcIp, dstIp);
    TcpSegment co;
    CHECK(TcpSegment::TryFromBytes(cb, co, srcIp, dstIp));
    CHECK(co == c);

    std::vector<uint8_t> badc = cb;
    badc.back() ^= 0xFF;
    CHECK(!TcpSegment::TryFromBytes(badc, co, srcIp, dstIp));
}

static void TestDhcpMessage()
{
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

static void TestDnsMessage()
{
    DnsMessage q;
    q.id = 7;
    q.flags = 0x0100;
    q.questions.push_back(DnsQuestion{ "example.com", 1, 1 });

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
    mx.questions.push_back(DnsQuestion{ "example.com", DnsMessage::kTypeMx, 1 });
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
    ptr.questions.push_back(DnsQuestion{
        "5.0.0.10.in-addr.arpa", DnsMessage::kTypePtr, 1 });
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
    edns.questions.push_back(DnsQuestion{ "example.com", DnsMessage::kTypeA, 1 });
    edns.hasOpt = true;
    edns.optUdpSize = 1232;
    std::vector<uint8_t> eb = edns.ToBytes();
    CHECK(DnsMessage::TryFromBytes(eb, out));
    CHECK(out.hasOpt);
    CHECK(out.optUdpSize == 1232);

    DnsMessage referral;
    referral.id = 13;
    referral.flags = 0x8180;
    referral.questions.push_back(DnsQuestion{
        "host.sub.example.com", DnsMessage::kTypeA, 1 });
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
    neg.questions.push_back(DnsQuestion{ "missing.example", DnsMessage::kTypeA, 1 });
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
    update.questions.push_back(DnsQuestion{
        "example.com", DnsMessage::kTypeSoa, 1 });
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
    badq.questions.push_back(DnsQuestion{ "a..b", 1, 1 });
    CHECK(badq.ToBytes().empty());
}

static void TestDnsExtra()
{
    DnsMessage bad;
    bad.questions.push_back(DnsQuestion{ "", 1, 1 });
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

    for(const char *alg : { "hmac-md5.sig-alg.reg.int.",
                            "hmac-sha1.", "hmac-sha256." })
    {
        DnsMessage t;
        t.id = 100;
        t.flags = 0x8180;
        t.questions.push_back(DnsQuestion{ "example.com", 1, 1 });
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

    std::vector<uint8_t> reqMac{ 1, 2, 3 };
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
    for(std::size_t cut = 1; cut < valid.size(); cut += 11)
    {
        std::vector<uint8_t> part(valid.begin(), valid.begin() + std::ptrdiff_t(cut));
        CHECK(!DnsMessage::TryFromBytes(part, out));
    }
}

static void TestRipMessage()
{
    RipMessage m;
    m.command = RipMessage::kResponse;
    m.entries.push_back(RipEntry{ Ipv4("10.0.0.0"), Ipv4("255.255.255.0"), 1, 42,
                                  Ipv4("10.0.0.1") });
    m.entries.push_back(RipEntry{ Ipv4("192.168.2.0"), Ipv4("255.255.255.0"), 2,
                                  0, Ipv4::Any() });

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
    inf.entries.push_back(RipEntry{ Ipv4("10.0.0.0"), Ipv4("255.0.0.0"), 20,
                                    0, Ipv4::Any() });
    std::vector<uint8_t> ib = inf.ToBytes();
    CHECK(RipMessage::TryFromBytes(ib, out));
    CHECK(out.entries[0].metric == 16);
}

static void TestIpv6SubnetExtra()
{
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
    for(uint8_t b : full.Mask().bytes)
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
    try
    {
        Ipv6Subnet invalid(Ipv6("2001:db8::1"), 129);
    }
    catch(const std::invalid_argument &)
    {
        threw = true;
    }
    CHECK(threw);
}

static void TestIpv6()
{
    Ipv6 v;
    CHECK(Ipv6::TryParse("2001:db8::1", v));
    CHECK(v.ToString() == "2001:db8::1");
    CHECK(Ipv6::TryParse("::1", v));
    CHECK(v.ToString() == "::1");
    CHECK(Ipv6::TryParse("::", v));
    CHECK(v.IsAny());
    CHECK(v.ToString() == "::");
    CHECK(Ipv6::TryParse(
        "2001:0db8:0000:0000:0000:0000:0000:0001", v));
    CHECK(v.ToString() == "2001:db8::1");
    CHECK(Ipv6::TryParse("::ffff:192.0.2.1", v));
    CHECK(v.ToString() == "::ffff:c000:201");

    CHECK(!Ipv6::TryParse("1::2::3", v));
    CHECK(!Ipv6::TryParse("12345::", v));
    CHECK(!Ipv6::TryParse("1:2:3:4:5:6:7:8:9", v));

    DnsMessage r;
    r.id = 20;
    r.flags = 0x8180;
    r.questions.push_back(DnsQuestion{
        "host.example.com", DnsMessage::kTypeAaaa, 1 });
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

static void TestIpv6Extra()
{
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
    try
    {
        (void)Ipv6::Parse("bad::addr");
    }
    catch(const std::invalid_argument &)
    {
        threw = true;
    }
    CHECK(threw);
}

static void TestIpv6Packet()
{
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
    mld2.payload.insert(mld2.payload.end(),
                        mldGroup2.bytes.begin(),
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

static void TestIpv6PacketExtra()
{
    Ipv6 src("2001:db8::1"), dst("2001:db8::2");
    Ipv6Packet p(src, dst, 59, { 1, 2, 3 });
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
    try
    {
        (void)big.ToBytes();
    }
    catch(const std::length_error &)
    {
        threw = true;
    }
    CHECK(threw);
}

static void TestBgpMessage()
{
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
    update.asPath = { 65001, 65002 };
    update.nextHop = Ipv4("10.0.0.1");
    update.hasLocalPref = true;
    update.localPref = 100;
    update.hasMed = true;
    update.med = 50;
    update.communities = { (65001u << 16) | 100u };
    update.extCommunities = { (uint64_t(0x0002) << 48) |
                              (uint64_t(65001) << 32) | 7u };
    update.hasOriginatorId = true;
    update.originatorId = Ipv4("1.1.1.1");
    update.clusterList = { 0x02020202u, 0x03030303u };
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
    note.data = { 1, 2, 3 };
    b = note.ToBytes();
    CHECK(BgpMessage::TryFromBytes(b, out));
    CHECK(out == note);

    b[0] = 0;
    CHECK(!BgpMessage::TryFromBytes(b, out));
}

static void TestBgpExtra()
{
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
    for(uint32_t i = 0; i < 100; ++i)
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

static void TestBgp6()
{
    BgpMessage u;
    u.type = BgpMessage::Update;
    u.origin = 0;
    u.asPath = { 65001 };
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
    p.asPath = { 65002 };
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

static void TestBgpSelection()
{
    Router r;
    BgpPath a;
    a.prefix = Ipv4Subnet(Ipv4("203.0.113.0"), 24);
    a.nextHop = Ipv4("10.0.0.2");
    a.peer = Ipv4("10.0.0.2");
    a.localPref = 100;
    a.asPath = { 65002 };
    r.BgpAddPath(a);
    CHECK(r.bgpRib.size() == 1);
    CHECK(r.bgpRib[0].peer == a.peer);

    BgpPath b = a;
    b.peer = Ipv4("10.0.0.3");
    b.nextHop = Ipv4("10.0.0.3");
    b.localPref = 200;
    b.asPath = { 65002, 65010 };
    r.BgpAddPath(b);
    CHECK(r.bgpRib.size() == 1);
    CHECK(r.bgpRib[0].peer == b.peer);
}

static void TestBgpPolicy()
{
    Router r;
    Ipv4Subnet p(Ipv4("203.0.113.0"), 24);
    BgpFilter denyPrefix;
    denyPrefix.prefix = p;
    denyPrefix.permit = false;
    std::vector<BgpFilter> prefixes{ denyPrefix };
    CHECK(!r.BgpFilterAllows(prefixes, p));
    CHECK(r.BgpFilterAllows(std::vector<BgpFilter>{}, p));

    BgpAsFilter denyAs;
    denyAs.asn = 65010;
    denyAs.permit = false;
    std::vector<BgpAsFilter> ases{ denyAs };
    CHECK(!r.BgpAsFilterAllows(ases, { 65002, 65010 }));
    CHECK(r.BgpAsFilterAllows(ases, { 65002 }));

    BgpCommunityFilter denyCommunity;
    denyCommunity.community = (65001u << 16) | 100u;
    denyCommunity.permit = false;
    std::vector<BgpCommunityFilter> communities{ denyCommunity };
    CHECK(!r.BgpCommunityFilterAllows(
        communities, { (65001u << 16) | 100u }));
    CHECK(r.BgpCommunityFilterAllows(communities, { (65002u << 16) | 200u }));

    BgpExtFilter denyExt;
    denyExt.value = (uint64_t(0x0002) << 48) | (uint64_t(65001) << 32) | 7u;
    denyExt.permit = false;
    std::vector<BgpExtFilter> extFilters{ denyExt };
    CHECK(!r.BgpExtFilterAllows(extFilters, { denyExt.value }));
    CHECK(r.BgpExtFilterAllows(extFilters,
                               { (uint64_t(0x0002) << 48) | 9u }));

    BgpPath path;
    path.prefix = p;
    path.peer = Ipv4("10.0.0.2");
    r.BgpAddPath(path);
    r.bgpInFilters[path.peer].push_back(denyPrefix);
    r.BgpReapplyPolicy();
    CHECK(r.bgpPaths.empty());
    CHECK(r.bgpRib.empty());
}

static void TestLldp()
{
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

static void TestVrrp6Packet()
{
    Vrrp6Packet p;
    p.vrid = 5;
    p.priority = 150;
    p.addresses = { Ipv6("2001:db8:1::254") };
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

static void TestVrrpPacket()
{
    VrrpPacket p;
    p.vrid = 7;
    p.priority = 150;
    p.addresses = { Ipv4("10.0.0.254") };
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

static void TestVrrpExtra()
{
    VrrpPacket p;
    p.vrid = 3;
    p.priority = 120;
    p.checksum = 0;
    p.advertInterval = 2;
    p.count = 2;
    p.addresses = { Ipv4("10.0.0.254"), Ipv4("10.0.0.253") };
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

static void TestLacpPacket()
{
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

static void TestRouterAdvert()
{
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

static void TestDhcpSnooping()
{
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
    CHECK(sw.ProcessDhcpSnooping(&client,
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

    ARP good = ARP::MakeRequest(Ipv4("10.0.0.100"), client.mac,
                                Ipv4("10.0.0.1"));
    CHECK(sw.ArpInspectionAllows(&client, good));
    ARP bad = ARP::MakeRequest(Ipv4("10.0.0.100"),
                               Mac("aa:aa:aa:aa:aa:99"), Ipv4("10.0.0.1"));
    CHECK(!sw.ArpInspectionAllows(&client, bad));
    CHECK(sw.ArpInspectionAllows(&server, bad));
    CHECK(!sw.ProcessDhcpSnooping(&client,
          frame(ack, server.mac, 67, 68, Ipv4("10.0.0.1"),
                Ipv4("255.255.255.255"))));

    DhcpMessage rel;
    rel.op = DhcpMessage::BootRequest;
    rel.type = DhcpMessage::Release;
    rel.chaddr = client.mac;
    CHECK(sw.ProcessDhcpSnooping(&client,
          frame(rel, client.mac, 68, 67, Ipv4("10.0.0.100"),
                Ipv4("10.0.0.1"))));
    CHECK(sw.dhcpBindings.empty());
}

static void TestIgmpMessage()
{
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

static void TestSnmpMessage()
{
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
    uptime.oid = { 1, 3, 6, 1, 2, 1, 1, 3, 0 };
    uptime.valueType = SnmpMessage::kTimeTicks;
    uptime.intValue = 1234;
    SnmpVarbind trapId;
    trapId.oid = { 1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0 };
    trapId.valueType = SnmpMessage::kOid;
    trapId.oidValue = { 1, 3, 6, 1, 6, 3, 1, 1, 5, 1 };
    trap.varbinds = { uptime, trapId };
    b = trap.ToBytes();
    CHECK(SnmpMessage::TryFromBytes(b, out));
    CHECK(out.pduType == SnmpMessage::kTrapV2);
    CHECK(out.varbinds.size() == 2);
    CHECK(out.varbinds[0].intValue == 1234);
    CHECK(out.varbinds[1].oidValue == trapId.oidValue);

    CHECK(!SnmpMessage::ParseOid("1.3.x", req.oid));
}

static void TestSnmpExtra()
{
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
    for(std::size_t cut = 1; cut < b.size(); cut += 7)
    {
        std::vector<uint8_t> bad(b.begin(), b.begin() + std::ptrdiff_t(cut));
        CHECK(!SnmpMessage::TryFromBytes(bad, out));
    }

    SnmpMessage diff = m;
    diff.oid = { 1, 3, 6 };
    CHECK(!(m == diff));
}

static void TestSnmpV3Message()
{
    std::vector<uint8_t> engine = { 0x80, 0x00, 0x00, 0x04, 0x52, 0x31 };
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
    msg.pdu.oid = { 1, 3, 6, 1, 2, 1, 1, 5, 0 };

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
    discovery.pdu.oid = { 1, 3, 6, 1, 2, 1, 1, 5, 0 };
    std::vector<uint8_t> db = discovery.ToBytes();
    CHECK(SnmpV3Message::TryFromBytes(db, out));
    CHECK(out.security.engineId.empty());
    CHECK(out.security.user.empty());
}

static void TestIpsecAh()
{
    Ipv6 src("2001:db8::1");
    Ipv6 dst("2001:db8::2");
    IpsecAh ah;
    ah.nextHeader = 89;
    ah.spi = 100;
    ah.seq = 7;
    ah.payload = { 1, 2, 3, 4, 5, 6, 7, 8 };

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
    CHECK(!IpsecAh::TryFromBytes(std::vector<uint8_t>(8, 0), src, dst,
                                 "md5", "secret", out));
}

static void TestAes()
{
    std::array<uint8_t, 16> key{}, plain{}, expected{};
    for(int i = 0; i < 16; ++i)
        key[i] = uint8_t(i);
    for(int i = 0; i < 16; ++i)
        plain[i] = uint8_t(i * 0x11);
    const uint8_t exp[16] = { 0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,
                              0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a };
    for(int i = 0; i < 16; ++i)
        expected[i] = exp[i];
    CHECK(AesEncryptBlock(key, plain) == expected);

    std::array<uint8_t, 16> iv{};
    for(int i = 0; i < 16; ++i)
        iv[i] = uint8_t(0x10 + i);
    std::vector<uint8_t> data = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
                                  13, 14, 15, 16, 17, 18, 19, 20 };
    std::vector<uint8_t> cipher = AesCfbEncrypt(key, iv, data);
    CHECK(cipher.size() == data.size());
    CHECK(cipher != data);
    CHECK(AesCfbDecrypt(key, iv, cipher) == data);
}

static void TestSnmpV3Privacy()
{
    std::vector<uint8_t> engine = { 0x80, 0x00, 0x00, 0x04, 0x52, 0x32 };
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
    msg.security.privParams = { 0, 0, 0, 0, 0, 0, 0, 5 };
    msg.contextEngineId = engine;
    msg.pdu.pduType = SnmpMessage::kGetRequest;
    msg.pdu.requestId = 99;
    msg.pdu.oid = { 1, 3, 6, 1, 2, 1, 1, 5, 0 };

    std::vector<uint8_t> bytes = msg.ToBytes(auth, true, priv);
    SnmpV3Message out;
    CHECK(SnmpV3Message::TryFromBytes(bytes, out, auth, true, priv));
    CHECK(out.flags == msg.flags);
    CHECK(out.pdu.oid == msg.pdu.oid);
    std::vector<uint8_t> bad = priv;
    bad[0] ^= 0xff;
    CHECK(!SnmpV3Message::TryFromBytes(bytes, out, auth, true, bad));
}

static void TestPimMessage()
{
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
    reg.payload = { 1, 2, 3, 4, 5 };
    std::vector<uint8_t> rb = reg.ToBytes();
    CHECK(PimMessage::TryFromBytes(rb, out));
    CHECK(out == reg);
    rb[5] ^= 0xFF;
    CHECK(!PimMessage::TryFromBytes(rb, out));
}

static void TestPim6Message()
{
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
    reg.payload = { 9, 8, 7 };
    std::vector<uint8_t> rb = reg.ToBytes();
    CHECK(Pim6Message::TryFromBytes(rb, out));
    CHECK(out == reg);
    rb[10] ^= 0x01;
    CHECK(!Pim6Message::TryFromBytes(rb, out));
}

static void TestPimAssertGranularity()
{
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
    msg.payload = { 0, 0, 0, 0 };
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
    msg6.payload = { 0, 0, 0, 0 };
    Ipv6 src60("2001:db8::9");
    Ipv6Packet ip60(src60, dst6, IpPacket::kPim,
                    msg6.ToBytes(&src60, &dst6));
    r->HandlePim6(p0, ip60, Mac("aa:aa:aa:aa:aa:09"));
    Ipv6 src61("2001:db8::");
    Ipv6Packet ip61(src61, dst6, IpPacket::kPim,
                    msg6.ToBytes(&src61, &dst6));
    r->HandlePim6(p1, ip61, Mac("aa:aa:aa:aa:aa:00"));

    CHECK(r->pim6AssertLoser.size() == 2);
    CHECK(r->pim6AssertLoser[std::make_pair(group6, p0)]);
    CHECK(!r->pim6AssertLoser[std::make_pair(group6, p1)]);
}

static void TestDhcp6Message()
{
    Dhcp6Message m;
    m.type = Dhcp6Message::Solicit;
    m.transactionId = 0x123456;
    m.options.push_back(Dhcp6Option{ 1, { 0, 3, 0, 1, 1, 2, 3, 4, 5, 6 } });
    m.options.push_back(Dhcp6Option{ 3, { 0, 0, 0, 1, 0, 0, 0, 0 } });
    std::vector<uint8_t> b = m.ToBytes();
    Dhcp6Message out;
    CHECK(Dhcp6Message::TryFromBytes(b, out));
    CHECK(out == m);
    CHECK(out.transactionId == 0x123456);
    CHECK(out.Find(1) != nullptr);
    CHECK(out.Find(2) == nullptr);
    CHECK(!Dhcp6Message::TryFromBytes(std::vector<uint8_t>(3, 0), out));
}

static void TestHmacTsig()
{
    auto hex = [](const std::vector<uint8_t> &v)
    {
        static const char *digits = "0123456789abcdef";
        std::string out;
        for(uint8_t b : v)
        {
            out.push_back(digits[b >> 4]);
            out.push_back(digits[b & 0x0F]);
        }
        return out;
    };

    std::vector<uint8_t> key{ 'J', 'e', 'f', 'e' };
    std::string text = "what do ya want for nothing?";
    std::vector<uint8_t> data(text.begin(), text.end());
    CHECK(hex(HmacMd5(key, data)) ==
          "750c783e6ab0b503eaa86e310a5db738");
    CHECK(hex(HmacSha256(key, data)) ==
          "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    CHECK(hex(HmacSha1(key, data)) ==
          "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");

    std::vector<uint8_t> longKey(131, 0xAA);
    std::string longText = "Test Using Larger Than Block-Size Key - Hash Key First";
    std::vector<uint8_t> longData(longText.begin(), longText.end());
    CHECK(hex(HmacSha256(longKey, longData)) ==
          "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");

    std::vector<uint8_t> empty;
    CHECK(HmacMd5(empty, empty).size() == 16);

    DnsMessage q;
    q.id = 42;
    q.flags = 0x0100;
    q.questions.push_back(DnsQuestion{ "example.com", DnsMessage::kTypeAxfr, 1 });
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

static void TestOspfPacket()
{
    OspfLsa r;
    r.header.type = OspfPacket::RouterLsa;
    r.header.id = Ipv4("1.1.1.1");
    r.header.advRouter = Ipv4("1.1.1.1");
    r.header.seq = 0x80000001u;
    r.flags = 0x01;
    r.links.push_back(OspfRouterLink{ Ipv4("10.0.0.2"), Ipv4("10.0.0.1"), 1, 10 });
    r.links.push_back(OspfRouterLink{ Ipv4("192.168.1.0"), Ipv4("255.255.255.0"), 3, 1 });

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
    for(int i = 0; i < 6; ++i)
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
    lsr.requests.push_back(OspfLsrItem{ 1, Ipv4("2.2.2.2"), Ipv4("2.2.2.2") });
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

static void TestOspfExtra()
{
    auto fixChecksum = [](std::vector<uint8_t> &b)
    {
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
    l.links.push_back(OspfRouterLink{ Ipv4("2.2.2.2"), Ipv4("2.2.2.2"), 1, 1 });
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

static std::string Md5Hex(const std::vector<uint8_t> &data)
{
    std::array<uint8_t, 16> d = Md5(data);
    static const char *hex = "0123456789abcdef";
    std::string out;
    for(uint8_t b : d)
    {
        out.push_back(hex[b >> 4]);
        out.push_back(hex[b & 0x0f]);
    }
    return out;
}

static void TestOspf6Packet()
{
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
    r.links.push_back(Ospf6RouterLink{ 7, Ipv4("2.2.2.2"), 8, 1, 10 });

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

static void TestOspf6Extra()
{
    Ospf6Packet lsr;
    lsr.type = Ospf6Packet::LinkStateRequest;
    lsr.routerId = Ipv4("1.1.1.1");
    lsr.requests.push_back(Ospf6LsrItem{ Ospf6Packet::RouterLsa,
                                         Ipv4::Any(), Ipv4("2.2.2.2") });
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
    r.links.push_back(Ospf6RouterLink{ 1, Ipv4("2.2.2.2"), 2, 1, 10 });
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

static void TestMd5()
{
    CHECK(Md5Hex({}) == "d41d8cd98f00b204e9800998ecf8427e");
    CHECK(Md5Hex({'a', 'b', 'c'}) == "900150983cd24fb0d6963f7d28e17f72");
    CHECK(Md5Hex({'m', 'e', 's', 's', 'a', 'g', 'e', ' ',
                  'd', 'i', 'g', 'e', 's', 't'}) ==
          "f96b697d7cb7938d525a2f31aaf161d0");
}

static void TestOspfMd5()
{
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

static void TestSha()
{
    auto hex = [](const uint8_t *d, std::size_t n) {
        static const char *h = "0123456789abcdef";
        std::string o;
        for(std::size_t i = 0; i < n; ++i)
        {
            o.push_back(h[d[i] >> 4]);
            o.push_back(h[d[i] & 0x0f]);
        }
        return o;
    };
    std::vector<uint8_t> abc{ 'a', 'b', 'c' };
    std::array<uint8_t, 20> s1 = Sha1(abc);
    CHECK(hex(s1.data(), 20) == "a9993e364706816aba3e25717850c26c9cd0d89d");
    std::array<uint8_t, 32> s2 = Sha256(abc);
    CHECK(hex(s2.data(), 32) ==
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

static void TestOspfSha()
{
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

static void TestTcpEcho()
{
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
        e.RunUntil(2000);
    });
    CHECK(out.find("tcp-lite echo from 10.0.0.2:80 \"hello\"") != std::string::npos);
}

static void TestAcl()
{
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
    r->AddAcl(true, false, Ipv4Subnet("10.0.0.0/24"),
              Ipv4Subnet("10.0.1.0/24"), IpPacket::kIcmp);

    std::string out = Capture([&]() {
        a->SendPing(Ipv4("10.0.1.2"));
        e.RunUntil(500);
    });
    CHECK(out.find("ping timeout") != std::string::npos);
}

static void TestTcpCore()
{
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

    e.RunUntil(1000);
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

    a.SendData({ 'h', 'e', 'l', 'l', 'o' });
    e.RunUntil(2000);
    CHECK(got == "hello");

    a.Close();
    e.RunUntil(3000);
    b.Close();
    e.RunUntil(20000);
    CHECK(a.state == TcpConnection::Closed);
    CHECK(b.state == TcpConnection::Closed);
}

static void TestTcpPathMtu()
{
    Engine e;
    TcpConnection a, b;
    a.SetScheduler(&e);
    b.SetScheduler(&e);
    Wire w(&e, &a, &b);

    b.Listen(Ipv4("10.0.0.2"), 80);
    a.OpenActive(Ipv4("10.0.0.1"), 40000, Ipv4("10.0.0.2"), 80, 0);
    e.RunUntil(1000);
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
    e.RunUntil(20000);
    CHECK(got == 1200);

    a.peerMss = 1460;
    a.pmtuCeiling = 1500;
    a.pmtuNextProbe = 0;
    a.SendData(std::vector<uint8_t>(100, 0x32));
    e.RunUntil(40000);
    CHECK(got == 1300);
    CHECK(a.pathMtu == 1500);
    CHECK(a.mss == 1460);
    CHECK(a.SegmentMss() == 1448);
}

static void TestTcpSack()
{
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

    e.RunUntil(1000);
    CHECK(a.state == TcpConnection::Established);
    CHECK(a.sackEnabled);
    CHECK(b.sackEnabled);

    a.mss = 5;
    b.mss = 5;
    w.dropA = true;
    a.SendData({ 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h',
                 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p',
                 'q', 'r', 's', 't' });
    e.RunUntil(5000);

    CHECK(got == "abcdefghijklmnopqrst");
    CHECK(a.totalRetransmits > 0);
    CHECK(!a.inRecovery);
}

static void TestTcpSimultaneous()
{
    Engine e;
    TcpConnection a, b;
    a.SetScheduler(&e);
    b.SetScheduler(&e);
    Wire w(&e, &a, &b);

    a.OpenActive(Ipv4("10.0.0.1"), 40000, Ipv4("10.0.0.2"), 40001, 1000);
    b.OpenActive(Ipv4("10.0.0.2"), 40001, Ipv4("10.0.0.1"), 40000, 2000);
    e.RunUntil(2000);
    CHECK(a.state == TcpConnection::Established);
    CHECK(b.state == TcpConnection::Established);

    a.Close();
    b.Close();
    e.RunUntil(20000);
    CHECK(a.state == TcpConnection::Closed);
    CHECK(b.state == TcpConnection::Closed);
}

static void TestTcpPersist()
{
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

    e.RunUntil(1000);
    CHECK(a.state == TcpConnection::Established);

    b.rcvWnd = 0;
    b.SendSeg(TcpSegment::kAck, b.sndNxt, b.rcvNxt, std::vector<uint8_t>(), false);
    e.RunUntil(1100);
    CHECK(a.sndWnd == 0);

    a.SendData({ 'z' });
    e.RunUntil(2000);

    b.rcvWnd = 65535;
    b.SendSeg(TcpSegment::kAck, b.sndNxt, b.rcvNxt, std::vector<uint8_t>(), false);
    e.RunUntil(6000);
    CHECK(got == "z");
}

static void TestTcpLimit()
{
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
    for(std::size_t i = 0; i < EndDevice::kMaxTcpConns; ++i)
    {
        TcpConnection c;
        c.state = TcpConnection::Established;
        a->tcpConns.push_back(c);
    }

    std::string out = Capture([&]() {
        a->TcpConnect(Ipv4("10.0.0.2"), 80, "x");
    });
    CHECK(out.find("tcp: connection limit") != std::string::npos);
    CHECK(a->tcpConns.size() == EndDevice::kMaxTcpConns);
}

static void TestTcpDelayedAck()
{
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

    e.RunUntil(1000);
    uint64_t t = e.now;
    a.SendData({ 'x' });
    e.RunUntil(t + 2);
    CHECK(a.sndUna != a.sndNxt);
    e.RunUntil(t + 50);
    CHECK(a.sndUna == a.sndNxt);
    CHECK(got == "x");
}

static void TestTcpNagle()
{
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

    e.RunUntil(1000);
    uint64_t t = e.now;
    a.SendData({ 'a' });
    a.SendData({ 'b' });
    CHECK(a.sndNxt - a.sndUna == 1);
    e.RunUntil(t + 100);
    CHECK(got == "ab");
}

static void TestTcpDsack()
{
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

    e.RunUntil(1000);
    uint32_t dseq = a.sndNxt;
    a.SendData({ 'x' });
    e.RunUntil(1500);
    CHECK(got == "x");
    CHECK(a.dsacks == 0);

    TcpSegment dup;
    dup.srcPort = a.localPort;
    dup.dstPort = 80;
    dup.seq = dseq;
    dup.ack = b.sndNxt;
    dup.flags = TcpSegment::kAck | TcpSegment::kPsh;
    dup.window = 65535;
    dup.payload = { 'x' };
    b.OnSegment(dup, a.localIp);
    e.RunUntil(2000);
    CHECK(a.dsacks > 0);
}

static void TestTcpLargeTransfer()
{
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

    e.RunUntil(1000);
    CHECK(a.state == TcpConnection::Established);

    a.SendData(big);
    e.RunUntil(200000);
    CHECK(got == big.size());
}

static void TestTcpPaws()
{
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

    e.RunUntil(1000);
    CHECK(a.state == TcpConnection::Established);
    CHECK(b.tsEnabled);
    CHECK(b.tsRecent > 0);

    auto tsopt = [](uint32_t val, uint32_t ecr) {
        std::vector<uint8_t> o{ 8, 10 };
        for(int i = 3; i >= 0; --i) o.push_back(uint8_t(val >> (8 * i)));
        for(int i = 3; i >= 0; --i) o.push_back(uint8_t(ecr >> (8 * i)));
        return o;
    };

    TcpSegment old;
    old.srcPort = a.localPort;
    old.dstPort = 80;
    old.seq = a.sndNxt;
    old.ack = b.sndNxt;
    old.flags = TcpSegment::kAck | TcpSegment::kPsh;
    old.options = tsopt(b.tsRecent - 1, 0);
    old.payload = { 'z' };
    b.OnSegment(old, a.localIp);
    CHECK(got.empty());

    TcpSegment fresh = old;
    fresh.options = tsopt(b.tsRecent + 1, 0);
    b.OnSegment(fresh, a.localIp);
    CHECK(got == "z");
}

static std::vector<uint8_t> TcpTsOpt(uint32_t val, uint32_t ecr)
{
    std::vector<uint8_t> o{ 8, 10 };
    for(int i = 3; i >= 0; --i) o.push_back(uint8_t(val >> (8 * i)));
    for(int i = 3; i >= 0; --i) o.push_back(uint8_t(ecr >> (8 * i)));
    return o;
}

static void TestTcpRstSynSent()
{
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

static void TestTcpPawsRst()
{
    Engine e;
    TcpConnection a, b;
    a.SetScheduler(&e);
    b.SetScheduler(&e);
    Wire w(&e, &a, &b);

    b.Listen(Ipv4("10.0.0.2"), 80);
    a.OpenActive(Ipv4("10.0.0.1"), 40000, Ipv4("10.0.0.2"), 80, 0);
    e.RunUntil(1000);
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

static void TestTcpZeroWindowGate()
{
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

    e.RunUntil(1000);
    CHECK(a.state == TcpConnection::Established);

    b.rcvWnd = 0;
    b.SendSeg(TcpSegment::kAck, b.sndNxt, b.rcvNxt, std::vector<uint8_t>(), false);
    e.RunUntil(1100);
    CHECK(a.sndWnd == 0);

    uint32_t before = a.sndNxt;
    a.SendData({ 'z' });
    e.RunUntil(3000);
    CHECK(a.sndNxt == before);
    CHECK(got.empty());

    b.rcvWnd = 65535;
    b.SendSeg(TcpSegment::kAck, b.sndNxt, b.rcvNxt, std::vector<uint8_t>(), false);
    e.RunUntil(8000);
    CHECK(got == "z");
    CHECK(a.sndNxt > before);
}

static void TestTcpRstValidation()
{
    Engine e;
    TcpConnection a, b;
    a.SetScheduler(&e);
    b.SetScheduler(&e);
    Wire w(&e, &a, &b);

    b.Listen(Ipv4("10.0.0.2"), 80);
    a.OpenActive(Ipv4("10.0.0.1"), 40000, Ipv4("10.0.0.2"), 80, 0);
    e.RunUntil(1000);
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

static void TestTcpRttReset()
{
    Engine e;
    TcpConnection a, b;
    a.SetScheduler(&e);
    b.SetScheduler(&e);
    Wire w(&e, &a, &b);

    b.Listen(Ipv4("10.0.0.2"), 80);
    a.OpenActive(Ipv4("10.0.0.1"), 40000, Ipv4("10.0.0.2"), 80, 1000);
    e.RunUntil(1000);
    CHECK(a.state == TcpConnection::Established);
    CHECK(!a.rttValid);

    a.SendData({ 'a', 'b' });
    e.RunUntil(2000);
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

static void TestTcpRetransmit()
{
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

    e.RunUntil(1000);
    CHECK(a.state == TcpConnection::Established);

    w.dropA = true;
    a.SendData({ 'x' });
    e.RunUntil(5000);

    CHECK(got == "x");
    CHECK(a.totalRetransmits > 0);
}

static void TestTcpCubic()
{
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

    e.RunUntil(1000);
    CHECK(a.state == TcpConnection::Established);

    w.dropA = true;
    a.SendData({ 'c', 'u', 'b', 'i', 'c' });
    e.RunUntil(10000);

    CHECK(got == "cubic");
    CHECK(a.totalRetransmits > 0);
    CHECK(a.cubicWMax > 0.0);
}

static void TestTcpTlp()
{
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

    e.RunUntil(1000);
    CHECK(a.state == TcpConnection::Established);

    w.dropA = true;
    a.SendData({ 't', 'l', 'p' });
    e.RunUntil(10000);

    CHECK(got == "tlp");
    CHECK(a.tlpProbes > 0);
}

static void TestTcpPrr()
{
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

    e.RunUntil(1000);
    CHECK(a.state == TcpConnection::Established);

    std::vector<uint8_t> data(5000, 'p');
    a.cwnd = 6000;
    w.dropA = true;
    a.SendData(data);
    e.RunUntil(20000);

    CHECK(got.size() == data.size());
    CHECK(a.prrAcked > 0);
}

static void TestTcpRack()
{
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

    e.RunUntil(1000);
    CHECK(a.state == TcpConnection::Established);

    std::vector<uint8_t> data(5000, 'r');
    a.cwnd = 6000;
    a.rackRtt = 1;
    w.dropA = true;
    a.SendData(data);
    e.RunUntil(20000);

    CHECK(got.size() == data.size());
    CHECK(a.rackRetransmits > 0);
}

static void TestTcpPacing()
{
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

    e.RunUntil(1000);
    CHECK(a.state == TcpConnection::Established);

    std::vector<uint8_t> data(5000, 'p');
    a.SendData(data);
    e.RunUntil(200000);
    CHECK(got == data.size());
}

static void TestTcpEcn()
{
    Engine e;
    TcpConnection a, b;
    a.SetScheduler(&e);
    b.SetScheduler(&e);
    Wire w(&e, &a, &b);

    b.Listen(Ipv4("10.0.0.2"), 80);
    a.OpenActive(Ipv4("10.0.0.1"), 40000, Ipv4("10.0.0.2"), 80, 1000);
    e.RunUntil(1000);

    CHECK(a.state == TcpConnection::Established);
    CHECK(a.ecnEnabled);
    CHECK(b.ecnEnabled);
}

int main()
{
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
    TestPingEndToEnd();
    TestRouteEndToEnd();
    TestIcmpErrors();
    TestPcapCaps();
    TestJsonRoundTrip();
    TestCommandRunner();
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
TestPimAssertGranularity();
    TestDhcp6Message();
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

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
