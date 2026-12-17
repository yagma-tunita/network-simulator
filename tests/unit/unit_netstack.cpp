// yanas net unit tests — Netstack group
#include "unit_tests.hpp"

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

void RunNetstackTests()
{
  TestTcpSegment();
  TestDhcpMessage();
  TestDnsMessage();
  TestDnsExtra();
  TestDhcpSnooping();
  TestSnmpV3Message();
  TestSnmpV3Privacy();
  TestDhcp6Message();
  TestDhcp6RelayMessage();
  TestTcpEcho();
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
}
