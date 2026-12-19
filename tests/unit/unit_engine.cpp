// yanas net unit tests — Engine group
#include "unit_tests.hpp"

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

static void TestEventPool() {
  EventPool pool(128, 4);
  CHECK(pool.SlotBytes() == 128);
  std::vector<void *> got;
  for (int i = 0; i < 10; ++i) {
    void *p = pool.Allocate(64);
    CHECK(p != nullptr);
    got.push_back(p);
  }
  CHECK(pool.Live() == 10);
  CHECK(pool.SlabCount() == 3);
  CHECK(pool.Allocate(256) == nullptr);
  pool.Release(got[0]);
  pool.Release(got[1]);
  CHECK(pool.Live() == 8);
  void *a = pool.Allocate(32);
  void *b = pool.Allocate(32);
  CHECK(a == got[1]);
  CHECK(b == got[0]);
  CHECK(pool.Live() == 10);
  CHECK(pool.FreeCount() == 0);
  for (void *p : got)
    pool.Release(p);
  pool.Release(a);
  pool.Release(b);
  CHECK(pool.Live() == 0);
  CHECK(pool.FreeCount() == 12);
  pool.Reset();
  CHECK(pool.Live() == 0 && pool.SlabCount() == 0 && pool.FreeCount() == 0);
}

void RunEngineTests()
{
  TestTopologyCaps();
  TestEngineEventCap();
  TestEventPool();
  TestEngineBasics();
  TestTopologyBuilder();
  TestPcapCaps();
  TestJsonRoundTrip();
  TestCommandRunner();
  TestCommandSmoke();
  TestUxCommands();
  TestStateIpv6();
  TestExport();
  TestCommands();
  TestLineEditorHistory();
  TestScaffold();
  TestLint();
}
