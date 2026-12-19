// yanas net unit tests — Core group
#include "unit_tests.hpp"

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

static void TestMd5() {
  CHECK(Md5Hex({}) == "d41d8cd98f00b204e9800998ecf8427e");
  CHECK(Md5Hex({'a', 'b', 'c'}) == "900150983cd24fb0d6963f7d28e17f72");
  CHECK(Md5Hex({'m', 'e', 's', 's', 'a', 'g', 'e', ' ', 'd', 'i', 'g', 'e', 's',
                't'}) == "f96b697d7cb7938d525a2f31aaf161d0");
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

static void TestPfcFrame() {
  Pfc::PfcFrame f;
  f.enableVector = 0x05;
  f.quanta[0] = 0xFFFF;
  f.quanta[2] = 1234;
  std::vector<uint8_t> bytes = f.ToBytes();
  CHECK(bytes.size() == 20);
  CHECK(ByteIO::ReadU16(bytes, 0) == 0x0101);
  CHECK(ByteIO::ReadU16(bytes, 2) == 0x0005);
  Pfc::PfcFrame out;
  CHECK(Pfc::PfcFrame::TryFromBytes(bytes, out));
  CHECK(out.enableVector == 0x05);
  CHECK(out.quanta[0] == 0xFFFF);
  CHECK(out.quanta[2] == 1234);
  CHECK(out.quanta[1] == 0);
  std::vector<uint8_t> shortBytes(bytes.begin(), bytes.begin() + 8);
  Pfc::PfcFrame bad;
  CHECK(!Pfc::PfcFrame::TryFromBytes(shortBytes, bad));
}

void RunCoreTests()
{
  TestIpv4();
  TestSubnet();
  TestMac();
  TestArp();
  TestArpExtra();
  TestIpPacket();
  TestIcmp();
  TestEthernet();
  TestIpExtra();
  TestMessagesExtra();
  TestDropReasons();
  TestUdpFlow();
  TestPingEndToEnd();
  TestRouteEndToEnd();
  TestIcmpErrors();
  TestTraceroute();
  TestUdp();
  TestUdpEcho();
  TestIpv6();
  TestIpv6Extra();
  TestIpv6SubnetExtra();
  TestIpv6Packet();
  TestIpv6PacketExtra();
  TestIgmpMessage();
  TestAes();
  TestByteIO();
  TestMalformedParsers();
  TestDropReasons();
  TestUdpFlow();
  TestDropReasonNames();
  TestChecksum();
  TestBer();
  TestIpv6Fragments();
  TestHmacTsig();
  TestMd5();
  TestSha();
  TestAcl();
  TestTimeUnits();
  TestPfcFrame();
}
