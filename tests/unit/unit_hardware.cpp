// yanas net unit tests — Hardware group
#include "unit_tests.hpp"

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

static void TestFaultRepeat() {
  Engine e;
  Topology t;
  t.AddEndDevice("A");
  t.AddEndDevice("B");
  t.AddPort("A", Mac("02:00:00:00:46:01"), Ipv4("10.46.0.1"), 24);
  t.AddPort("B", Mac("02:00:00:00:46:02"), Ipv4("10.46.0.2"), 24);
  t.Connect("A", 0, "B", 0, 0);
  t.SetEngine(&e);
  Port *pa = t.FindPort("A", 0);
  CHECK(pa != nullptr);

  ExecuteCommand(t, Tokenize("fault every 1s A:0 down 3"));
  CHECK(t.faults.size() == 1);
  CHECK(t.faults[0].kind == "every");
  CHECK(t.faults[0].period == Seconds(1));
  CHECK(t.faults[0].count == 3);

  e.RunUntil(e.Now() + Seconds(1));
  CHECK(pa->fault.down);
  CHECK(pa->fault.injected == 1);
  pa->SetPortDown(false);
  e.RunUntil(e.Now() + Seconds(1));
  CHECK(pa->fault.injected == 2);
  pa->SetPortDown(false);
  e.RunUntil(e.Now() + Seconds(2));
  CHECK(pa->fault.injected == 3);
  pa->SetPortDown(false);

  ExecuteCommand(t, Tokenize("fault clear"));
  CHECK(t.faults.empty());
  e.RunUntil(e.Now() + Seconds(5));
  CHECK(pa->fault.injected == 3);

  ExecuteCommand(t, Tokenize("fault flap A:0 100ms 100ms"));
  e.RunUntil(e.Now() + Seconds(1));
  CHECK(pa->fault.injected >= 4);
  CHECK(pa->fault.recovered >= 3);
  ExecuteCommand(t, Tokenize("fault clear"));
  const uint64_t injectedAfterClear = pa->fault.injected;
  e.RunUntil(e.Now() + Seconds(1));
  CHECK(pa->fault.injected == injectedAfterClear);
  pa->SetPortDown(false);

  pa->StartMtbf(1.0, Seconds(1), true);
  e.RunUntil(e.Now() + Seconds(30));
  CHECK(pa->fault.random > 0);
  CHECK(pa->fault.deviceWide);
  pa->StartMtbf(0.0, 0, true);
  pa->SetDeviceDown(false);
  pa->SetPortDown(false);
}

static void TestLinkMetrics() {
  Engine e;
  Topology t;
  t.AddEndDevice("A");
  t.AddEndDevice("B");
  t.AddPort("A", Mac("02:00:00:00:49:01"), Ipv4("10.49.0.1"), 24);
  t.AddPort("B", Mac("02:00:00:00:49:02"), Ipv4("10.49.0.2"), 24);
  t.Connect("A", 0, "B", 0, 0);
  t.SetEngine(&e);
  Port *pa = t.FindPort("A", 0);
  EndDevice *a = dynamic_cast<EndDevice *>(t.FindDevice("A"));
  CHECK(pa != nullptr && a != nullptr && pa->link != nullptr);
  Link *l = pa->link;
  Capture([&]() {
    a->SendPing(Ipv4("10.49.0.2"));
    e.RunUntil(e.Now() + Seconds(5));
  });
  CHECK(l->frames[0] >= 2);
  CHECK(l->bytes[0] > 0);
  CHECK(l->busyTicks[0] > 0);
  CHECK(l->drops[0] == 0);
  std::string out = Capture([&]() {
    ExecuteCommand(t, Tokenize("link-stats"));
  });
  CHECK(out.find("util=") != std::string::npos);
  CHECK(out.find("frames=") != std::string::npos);
  std::string one = Capture([&]() {
    ExecuteCommand(t, Tokenize("link-stats A:0"));
  });
  CHECK(one.find("link A <-> B") != std::string::npos);

  pa->SetPortQueue(true, 0, 0, 0);
  Capture([&]() {
    for (int i = 0; i < 4; ++i)
      a->SendUdp(Ipv4("10.49.0.2"), 5000, "x");
    e.RunUntil(e.Now() + Seconds(5));
  });
  CHECK(pa->queue.list[0].served >= 4);
  CHECK(pa->queue.list[0].maxDepth > 0);
  std::string q = Capture([&]() {
    ExecuteCommand(t, Tokenize("queue-status A:0"));
  });
  CHECK(q.find("avg-delay=") != std::string::npos);
  CHECK(q.find("served=") != std::string::npos);
  pa->SetPortQueue(false);
}

static void TestGentleRedAndSharedBuffer() {
  Engine e;
  Topology t;
  t.AddEndDevice("A");
  t.AddSwitch("S");
  t.AddEndDevice("B");
  t.AddPort("A", Mac("02:00:00:00:4a:01"), Ipv4("10.51.0.1"), 24);
  t.AddPort("S", Mac("02:00:00:00:4a:02"));
  t.AddPort("S", Mac("02:00:00:00:4a:03"));
  t.AddPort("B", Mac("02:00:00:00:4a:04"), Ipv4("10.51.0.2"), 24);
  t.Connect("A", 0, "S", 0, 0);
  t.Connect("S", 1, "B", 0, 0);
  t.SetEngine(&e);
  Port *ps = t.FindPort("S", 1);
  Switch *sw = dynamic_cast<Switch *>(t.FindDevice("S"));
  EndDevice *a = dynamic_cast<EndDevice *>(t.FindDevice("A"));
  CHECK(ps != nullptr && sw != nullptr && a != nullptr);
  Capture([&]() {
    ExecuteCommand(t, Tokenize("ping A 10.51.0.2"));
    e.RunUntil(e.Now() + Seconds(5));
  });

  ExecuteCommand(t, Tokenize("port-queue A:0 on 0 100 mgmt red"));
  ExecuteCommand(t, Tokenize("port-queue A:0 red 0 0 1 0.5"));
  Capture([&]() {
    for (int i = 0; i < 20; ++i)
      a->SendUdp(Ipv4("10.51.0.2"), 5000, "standard");
    e.RunUntil(e.Now() + Seconds(5));
  });
  const uint64_t standardDrops = t.FindPort("A", 0)->queue.list[0].drops;

  ExecuteCommand(t, Tokenize("port-queue A:0 on 0 100 mgmt red-gentle"));
  ExecuteCommand(t, Tokenize("port-queue A:0 red 0 0 1 0.5"));
  const uint64_t beforeGentle = t.FindPort("A", 0)->queue.list[0].drops;
  Capture([&]() {
    for (int i = 0; i < 20; ++i)
      a->SendUdp(Ipv4("10.51.0.2"), 5000, "gentle");
    e.RunUntil(e.Now() + Seconds(5));
  });
  const uint64_t gentleDrops = t.FindPort("A", 0)->queue.list[0].drops - beforeGentle;
  CHECK(standardDrops > 0);
  CHECK(gentleDrops < standardDrops);
  std::string q = Capture([&]() {
    ExecuteCommand(t, Tokenize("queue-status A:0"));
  });
  CHECK(q.find("mgmt=red-gentle") != std::string::npos);
  ExecuteCommand(t, Tokenize("port-queue A:0 off"));

  ExecuteCommand(t, Tokenize("port-queue S:1 on 0 100"));
  ExecuteCommand(t, Tokenize("set-link S:1 rate 100000"));
  ExecuteCommand(t, Tokenize("switch-buffer S 200"));
  CHECK(sw->bufferBytes == 200);
  const uint64_t beforePool = ps->queue.list[0].drops;
  Capture([&]() {
    for (int i = 0; i < 20; ++i)
      a->SendUdp(Ipv4("10.51.0.2"), 5000, "pool");
    e.RunUntil(e.Now() + Seconds(5));
  });
  CHECK(ps->queue.list[0].drops > beforePool);
  CHECK(sw->bufferUsed <= 200);
  std::string poolStatus = Capture([&]() {
    ExecuteCommand(t, Tokenize("queue-status S:1"));
  });
  CHECK(poolStatus.find("pool=") != std::string::npos);
  CHECK(poolStatus.find("/200") != std::string::npos);
  std::string bad = "";
  try {
    ExecuteCommand(t, Tokenize("switch-buffer A 1000"));
  } catch (const std::exception &ex) {
    bad = ex.what();
  }
  CHECK(bad.find("not a switch") != std::string::npos);
}

static void TestLinkBer() {
  Engine e;
  Topology t;
  t.AddEndDevice("A");
  t.AddEndDevice("B");
  t.AddPort("A", Mac("02:00:00:00:4b:01"), Ipv4("10.52.0.1"), 24);
  t.AddPort("B", Mac("02:00:00:00:4b:02"), Ipv4("10.52.0.2"), 24);
  t.Connect("A", 0, "B", 0, 0);
  t.SetEngine(&e);
  Port *pa = t.FindPort("A", 0);
  EndDevice *a = dynamic_cast<EndDevice *>(t.FindDevice("A"));
  CHECK(pa != nullptr && a != nullptr && pa->link != nullptr);
  Capture([&]() {
    a->SendPing(Ipv4("10.52.0.2"));
    e.RunUntil(e.Now() + Seconds(5));
  });
  const uint64_t beforeFcs =
      pa->counters.dropByReason[static_cast<std::size_t>(DropReason::Fcs)];
  ExecuteCommand(t, Tokenize("set-link A:0 ber 0.005"));
  CHECK(pa->link->ber > 0.0);
  Capture([&]() {
    for (int i = 0; i < 20; ++i)
      a->SendUdp(Ipv4("10.52.0.2"), 5000, "ber");
    e.RunUntil(e.Now() + Seconds(5));
  });
  CHECK(pa->counters.dropByReason[static_cast<std::size_t>(DropReason::Fcs)] >
        beforeFcs);
  CHECK(pa->link->drops[0] > 0);
  CHECK(std::string(DropReasonName(DropReason::Fcs)) == "fcs");
  ExecuteCommand(t, Tokenize("set-link A:0 clear"));
  CHECK(pa->link->ber == 0.0);
  std::string bad = "";
  try {
    ExecuteCommand(t, Tokenize("set-link A:0 ber 0.5"));
  } catch (const std::exception &ex) {
    bad = ex.what();
  }
  CHECK(bad.find("ber") != std::string::npos);
}

static void TestPfcFlow() {
  Engine e;
  Topology t;
  t.AddEndDevice("A");
  t.AddEndDevice("B");
  t.AddPort("A", Mac("02:00:00:00:4c:01"), Ipv4("10.53.0.1"), 24);
  t.AddPort("B", Mac("02:00:00:00:4c:02"), Ipv4("10.53.0.2"), 24);
  t.Connect("A", 0, "B", 0, 0);
  t.SetEngine(&e);
  Port *pa = t.FindPort("A", 0);
  Port *pb = t.FindPort("B", 0);
  EndDevice *a = dynamic_cast<EndDevice *>(t.FindDevice("A"));
  CHECK(pa != nullptr && pb != nullptr && a != nullptr);
  Capture([&]() {
    a->SendPing(Ipv4("10.53.0.2"));
    e.RunUntil(e.Now() + Seconds(5));
  });
  ExecuteCommand(t, Tokenize("set-link A:0 rate 100000"));
  ExecuteCommand(t, Tokenize("port-queue A:0 on 0 100"));
  ExecuteCommand(t, Tokenize("pfc A:0 on"));
  ExecuteCommand(t, Tokenize("pfc A:0 xoff 200"));
  ExecuteCommand(t, Tokenize("pfc A:0 xon 0"));
  ExecuteCommand(t, Tokenize("pfc A:0 pause 1ms"));
  CHECK(pa->pfc.enabled);
  CHECK(pa->pfc.xoffBytes == 200);
  CHECK(pa->pfc.pauseTicks == kMilli);
  Capture([&]() {
    for (int i = 0; i < 10; ++i)
      a->SendUdp(Ipv4("10.53.0.2"), 5000, "pfc");
    e.RunUntil(e.Now() + 6 * kMilli);
  });
  CHECK(pa->pfc.sent > 0);
  CHECK(pb->pfc.received > 0);
  CHECK(pb->pfc.pausedUntil[0] > e.Now());
  std::string st = Capture([&]() { ExecuteCommand(t, Tokenize("pfc A:0 status")); });
  CHECK(st.find("pfc A:0 enabled=on") != std::string::npos);
  CHECK(st.find("xoff=200") != std::string::npos);
  e.RunUntil(e.Now() + Seconds(5));
  CHECK(pa->queue.list[0].drops == 0);
  CHECK(pa->queue.list[0].served >= 10);
  CHECK(pb->pfc.pausedUntil[0] <= e.Now());
}

void RunHardwareTests()
{
  TestStpBpdu();
  TestPortQueue();
  TestCommandCatalog();
  TestExperimentSpec();
  TestLinkImpair();
  TestLinkRate();
  TestQueueAqm();
  TestQueueSched();
  TestSwitchFabric();
  TestFaultModel();
  TestFaultRepeat();
  TestLinkMetrics();
  TestGentleRedAndSharedBuffer();
  TestLinkBer();
  TestPfcFlow();
  TestPortQueue();
}
