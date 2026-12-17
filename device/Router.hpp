#pragma once

#include "Device.hpp"
#include "ArpAgent.hpp"
#include "../core/Ipv4.hpp"
#include "../core/Ipv4Subnet.hpp"
#include "../core/Ipv6.hpp"
#include "../core/Ipv6Subnet.hpp"
#include "../core/Ipv6Packet.hpp"
#include "../core/Icmpv6Message.hpp"
#include "../core/IpPacket.hpp"
#include "../core/OspfPacket.hpp"
#include "../core/Ospf6Packet.hpp"
#include "../core/BgpMessage.hpp"
#include "../core/TimeUnits.hpp"
#include "../netstack/TcpConnection.hpp"
#include <map>
#include <tuple>
#include <vector>
#include <string>
#include <list>
#include <deque>
#include <set>
#include <cstddef>

struct Port;
struct UdpDatagram;

struct Route
{
    Ipv4Subnet dst;
    Ipv4 nextHop;
    bool direct = false;
    uint16_t metric = 0;
    bool dynamic = false;
    bool ospf = false;
    bool bgp = false;
    bool external = false;
    uint32_t ospfOrigin = 0;
    Port *learnedFromPort = nullptr;
    uint64_t expiresAt = 0;

    Route() = default;
    Route(const Ipv4Subnet &dst, const Ipv4 &nextHop, bool direct);
};

struct Ipv6Route
{
    Ipv6Subnet dst;
    Ipv6 nextHop;
    bool direct = false;
    bool ospf6 = false;
    bool bgp6 = false;
    Port *port = nullptr;

    Ipv6Route() = default;
    Ipv6Route(const Ipv6Subnet &d, const Ipv6 &nh, bool dir, Port *p = nullptr)
        : dst(d), nextHop(nh), direct(dir), port(p) {}
};

struct BgpPath
{
    Ipv4Subnet prefix;
    Ipv4 nextHop;
    Ipv4 peer;
    std::vector<uint16_t> asPath;
    uint32_t localPref = 100;
    uint32_t receivedLocalPref = 100;
    uint32_t med = 0;
    uint8_t origin = 0;
    Ipv4 routerId;
    bool ebgp = true;
    std::vector<uint32_t> communities;
    std::vector<uint64_t> extCommunities;
    bool hasOriginator = false;
    Ipv4 originatorId;
    std::vector<uint32_t> clusterList;
};

struct BgpSelected
{
    Ipv4Subnet prefix;
    Ipv4 nextHop;
    Ipv4 peer;
    std::vector<uint16_t> asPath;
    bool ebgp = true;
    bool hasOriginator = false;
    Ipv4 originatorId;
    std::vector<uint32_t> clusterList;
    std::vector<uint32_t> communities;
    std::vector<uint64_t> extCommunities;
};

struct Bgp6Path
{
    Ipv6Subnet prefix;
    Ipv6 nextHop;
    Ipv4 peer;
    std::vector<uint16_t> asPath;
    uint32_t localPref = 100;
    uint32_t receivedLocalPref = 100;
    uint32_t med = 0;
    uint8_t origin = 0;
    Ipv4 routerId;
    bool ebgp = true;
};

struct Bgp6Selected
{
    Ipv6Subnet prefix;
    Ipv6 nextHop;
    Ipv4 peer;
    std::vector<uint16_t> asPath;
    bool ebgp = true;
};

struct BgpFilter
{
    Ipv4Subnet prefix;
    bool permit = true;
};

struct BgpAsFilter
{
    uint16_t asn = 0;
    bool permit = true;
};

struct BgpCommunityFilter
{
    uint32_t community = 0;
    bool permit = true;
};

struct BgpExtFilter
{
    uint64_t value = 0;
    bool permit = true;
};

struct BgpAggregate
{
    Ipv4Subnet prefix;
    bool summaryOnly = false;
};

struct PbrRule
{
    Ipv4Subnet src;
    Ipv4Subnet dst;
    uint8_t proto = 0;
    Ipv4 nextHop;
};

struct QosQueue
{
    std::deque<FramePtr> high;
    std::deque<FramePtr> low;
};

struct Mroute
{
    Port *in = nullptr;
    std::vector<Port *> out;
};

struct PimMessage;
struct Pim6Message;

struct Mroute6
{
    Port *in = nullptr;
    std::vector<Port *> out;
};

struct Vrrp6Group
{
    enum State : uint8_t { Init = 0, Backup = 1, Master = 2 };

    Port *port = nullptr;
    uint8_t vrid = 0;
    Ipv6 vip;
    uint8_t priority = 100;
    uint8_t state = Init;
    uint64_t masterDownUntil = 0;
    uint64_t nextAdvert = 0;
    Ipv6 masterIp;
};

struct VrrpGroup
{
    enum State : uint8_t { Init = 0, Backup = 1, Master = 2 };

    Port *port = nullptr;
    uint8_t vrid = 0;
    Ipv4 vip;
    uint8_t priority = 100;
    uint8_t state = Init;
    uint64_t masterDownUntil = 0;
    uint64_t nextAdvert = 0;
    Ipv4 masterIp;
};

struct Router : Device
{
    struct Pending
    {
        Port *egress;
        IpPacket pkt;
        uint64_t enqueuedAt = 0;
    };

    struct Pending6
    {
        Port *egress = nullptr;
        Ipv6Packet pkt;
        uint64_t enqueuedAt = 0;
    };

    struct AclRule
    {
        bool permit;
        Ipv4Subnet src;
        Ipv4Subnet dst;
        uint8_t proto;
    };

    struct Acl6Rule
    {
        bool permit = true;
        Ipv6Subnet src;
        Ipv6Subnet dst;
        uint8_t proto = 0;
    };

    struct NatTranslation
    {
        uint8_t proto = 0;
        Ipv4 insideIp;
        uint16_t insidePort = 0;
        Ipv4 outsideIp;
        uint16_t outsidePort = 0;
    };

    struct NatForward
    {
        uint8_t proto = 0;
        uint16_t publicPort = 0;
        Ipv4 insideIp;
        uint16_t insidePort = 0;
    };

    enum OspfIfState : uint8_t
    {
        OspfIfDown = 0,
        OspfIfWaiting = 1,
        OspfIfDr = 2,
        OspfIfBdr = 3,
        OspfIfDrOther = 4
    };

    enum OspfNbrState : uint8_t
    {
        OspfNbrDown = 0,
        OspfNbrInit = 1,
        OspfNbrTwoWay = 2,
        OspfNbrExStart = 3,
        OspfNbrExchange = 4,
        OspfNbrLoading = 5,
        OspfNbrFull = 6
    };

    struct OspfNeighbor
    {
        uint32_t routerId = 0;
        Ipv4 ip;
        Mac mac;
        uint8_t state = OspfNbrDown;
        uint8_t priority = 1;
        uint32_t cryptoSeq = 0;
        uint64_t lastHello = 0;
        bool master = false;
        bool sentFull = false;
        bool gotFull = false;
        uint32_t ddSeq = 0;
        uint64_t nextResend = 0;
        std::vector<OspfLsa> retrans;
        std::vector<OspfLsrItem> requests;
    };

    struct OspfInterface
    {
        Port *port = nullptr;
        Ipv4 area;
        uint8_t state = OspfIfDown;
        uint8_t priority = 1;
        uint16_t cost = 1;
        bool passive = false;
        bool virtualLink = false;
        uint32_t vlinkRouterId = 0;
        uint32_t vlinkTransitArea = 0;
        Ipv4 vlinkLocalIp;
        Ipv4 vlinkNextHop;
        Port *vlinkEgress = nullptr;
        uint64_t waitUntil = 0;
        Ipv4 dr;
        Ipv4 bdr;
        Ipv4 drIp;
        Ipv4 bdrIp;
        std::map<uint32_t, OspfNeighbor> neighbors;
    };

    struct OspfExternal
    {
        Ipv4Subnet dst;
        uint32_t metric = 20;
        bool type2 = false;
    };

    struct OspfExtLsa
    {
        OspfLsa lsa;
        Ipv4 nextHop;
        Port *port = nullptr;
    };

    using OspfKey = std::tuple<uint8_t, uint32_t, uint32_t>;

    static constexpr std::size_t kMaxPendingPerDest = 32;
    static constexpr uint64_t kPendingTimeout = Seconds(300);
    static constexpr uint64_t kPendingSweep = Seconds(10);
    static constexpr std::size_t kMaxNat = 4096;
    static constexpr uint64_t kRipInterval = Seconds(30);
    static constexpr uint64_t kRipTimeout = Seconds(180);
    static constexpr uint16_t kRipInfinity = 16;

    ArpAgent arp;
    std::vector<Route> routeTable;
    std::map<Port *, std::string> portVrf;
    std::map<std::string, std::vector<Route>> vrfStatic;
    std::map<std::string, std::vector<Route>> vrfTables;
    std::vector<Ipv6Route> route6;
    std::map<Ipv6, Mac> nd6Cache;
    std::map<Ipv6, std::vector<Pending6>> pending6;
    uint64_t droppedPending6 = 0;
    uint64_t lastPending6Sweep = 0;

    struct RouteTrieNode
    {
        int child[2] = { -1, -1 };
        int route = -1;
    };
    mutable std::vector<RouteTrieNode> routeTrie;
    mutable bool routeTrieDirty = true;

    void MarkRoutesDirty() { routeTrieDirty = true; }
    void RebuildRouteTrie() const;
    std::vector<AclRule> aclIn;
    std::vector<AclRule> aclOut;
    std::vector<Acl6Rule> acl6In;
    std::vector<Acl6Rule> acl6Out;
    std::map<Ipv4, std::vector<Pending>> pending;
    uint64_t droppedPending = 0;
    uint64_t lastPendingSweep = 0;

    bool natEnabled = false;
    Port *natInside = nullptr;
    Port *natOutside = nullptr;
    std::vector<NatTranslation> natTable;
    std::vector<NatForward> natForwards;
    uint16_t nextNatPort = 40000;
    std::map<Port *, Ipv4> dhcpRelayServers;
    std::map<Port *, Ipv6> dhcp6RelayServers;
    struct Dhcp6RelayPending
    {
        Port *ingress = nullptr;
        Ipv6 client;
        Mac clientMac;
        uint64_t expires = 0;
    };
    std::map<uint32_t, Dhcp6RelayPending> dhcp6RelayPending;
    std::map<Port *, bool> ecnMark;

    bool ripEnabled = false;
    uint64_t ripGen = 0;
    uint64_t ripNextUpdate = 0;
    uint64_t ripTriggerGen = 0;
    bool ripTriggerPending = false;

    static constexpr uint16_t kOspfHelloSeconds = 10;
    static constexpr uint16_t kOspfDeadSeconds = 40;
    static constexpr uint64_t kOspfHelloInterval = Seconds(kOspfHelloSeconds);
    static constexpr uint64_t kOspfDeadInterval = Seconds(kOspfDeadSeconds);

    bool ospfEnabled = false;
    uint64_t ospfGen = 0;
    uint64_t ospfNextHello = 0;
    uint32_t ospfRouterId = 0;
    uint32_t ospfRouterIdCfg = 0;
    Ipv4 ospfAreaId;
    uint16_t ospfAuthType = OspfPacket::AuthNone;
    uint8_t ospfPassword[8] = {};
    uint8_t ospfKeyId = 0;
    uint32_t ospfCryptoSeq = 0;
    uint8_t ospfDigestAlg = 0;
    std::string ospfKey;
    uint32_t ospfSeq = 1;
    std::map<Port *, uint16_t> ospfCostCfg;
    std::map<Port *, bool> ospfPassiveCfg;
    std::map<Port *, Ipv4> ospfAreaCfg;
    std::map<uint32_t, uint32_t> ospfVirtualLinks;
    std::map<uint32_t, bool> ospfStubAreas;
    std::map<uint32_t, bool> ospfNssaAreas;
    std::map<uint32_t, std::map<OspfKey, OspfLsa>> ospfLsdb;
    std::map<uint32_t, std::map<Ipv4Subnet, uint32_t>> ospfAreaNets;
    std::map<uint32_t, std::map<uint32_t, uint32_t>> ospfAreaRouterDist;
    std::map<uint32_t, OspfExtLsa> ospfAsbrReach;
    std::vector<OspfExternal> ospfExternals;
    struct OspfSummary
    {
        Ipv4Subnet dst;
        bool notAdvertise = false;
    };
    std::map<uint32_t, std::vector<OspfSummary>> ospfSummaries;
    bool ospfDefaultOriginate = false;
    uint32_t ospfDefaultMetric = 20;
    bool ospfDefaultType2 = true;
    bool ospfRedistConnected = false;
    bool ospfRedistStatic = false;
    uint32_t ospfRedistMetric = 20;
    bool ospfRedistType2 = true;
    std::map<OspfKey, OspfExtLsa> ospfExternalLsdb;
    std::vector<OspfInterface> ospfIfaces;

    struct Ospf6Neighbor
    {
        Ipv4 routerId;
        Ipv6 ip;
        Mac mac;
        uint8_t state = OspfNbrDown;
        uint8_t priority = 1;
        uint32_t interfaceId = 0;
        uint32_t ddSeq = 0;
        bool ddMaster = false;
        uint64_t lastHeard = 0;
        std::vector<Ospf6Lsa> retrans;
        std::vector<Ospf6LsrItem> requests;
    };

    struct Ospf6Interface
    {
        Port *port = nullptr;
        uint32_t area = 0;
        uint8_t state = OspfIfDown;
        uint8_t priority = 1;
        Ipv4 dr;
        Ipv4 bdr;
        uint32_t ifaceId = 0;
        uint32_t cost = 10;
        bool passive = false;
        bool virtualLink = false;
        uint32_t vlinkRouterId = 0;
        uint32_t vlinkTransitArea = 0;
        Ipv6 vlinkRemoteIp;
        std::map<uint32_t, Ospf6Neighbor> neighbors;
    };

    struct Ospf6External
    {
        Ipv6Subnet dst;
        uint32_t metric = 20;
        bool type2 = true;
    };

    struct Ospf6Auth
    {
        std::string alg;
        std::string key;
        uint32_t spi = 1;
    };

    using Ospf6Key = std::tuple<uint16_t, uint32_t, uint32_t>;

    bool ospf6Enabled = false;
    uint64_t ospf6Gen = 0;
    uint64_t ospf6NextHello = 0;
    uint64_t ospf6LastAge = 0;
    uint32_t ospf6RouterId = 0;
    uint32_t ospf6RouterIdCfg = 0;
    uint32_t ospf6Seq = 1;
    std::map<Port *, uint32_t> ospf6CostCfg;
    std::map<Port *, uint32_t> ospf6AreaCfg;
    std::map<Port *, bool> ospf6PassiveCfg;
    std::map<uint32_t, bool> ospf6StubAreas;
    std::map<uint32_t, bool> ospf6NssaAreas;
    std::map<uint32_t, std::pair<uint32_t, Ipv6>> ospf6VirtualLinks;
    std::map<uint32_t, std::map<Ospf6Key, Ospf6Lsa>> ospf6Lsdb;
    std::map<Port *, std::map<Ospf6Key, Ospf6Lsa>> ospf6LinkLsdb;
    std::vector<Ospf6Interface> ospf6Ifaces;
    std::vector<Ospf6External> ospf6Externals;
    std::map<Port *, Ospf6Auth> ospf6AuthCfg;
    std::map<Port *, uint32_t> ospf6AuthSeq;
    std::map<Port *, uint32_t> ospf6AuthSeqIn;
    bool ospf6DefaultOriginate = false;
    uint32_t ospf6DefaultMetric = 20;
    bool ospf6DefaultType2 = true;
    bool ospf6RedistConnected = false;
    bool ospf6RedistStatic = false;
    uint32_t ospf6RedistMetric = 20;
    bool ospf6RedistType2 = true;

    bool bgpEnabled = false;
    static constexpr uint32_t kBgpNoExport = 0xFFFFFF01u;
    static constexpr uint32_t kBgpNoAdvertise = 0xFFFFFF02u;
    static constexpr uint32_t kBgpNoExportSubconfed = 0xFFFFFF03u;
    uint16_t bgpLocalAs = 0;
    Ipv4 bgpRouterId;
    uint64_t bgpGen = 0;
    std::map<Ipv4, uint16_t> bgpNeighbors;
    std::map<Ipv4, uint32_t> bgpLocalPrefIn;
    std::map<Ipv4Subnet, uint32_t> bgpMedOut;
    std::map<Ipv4Subnet, uint8_t> bgpPrependOut;
    std::map<Ipv4Subnet, std::vector<uint32_t>> bgpCommunitiesOut;
    std::map<Ipv4, std::vector<BgpFilter>> bgpInFilters;
    std::map<Ipv4, std::vector<BgpFilter>> bgpOutFilters;
    std::map<Ipv4, std::vector<BgpAsFilter>> bgpInAsFilters;
    std::map<Ipv4, std::vector<BgpCommunityFilter>> bgpCommunityFilters;
    std::map<Ipv4, std::vector<BgpExtFilter>> bgpExtFilters;
    std::map<Ipv4Subnet, std::vector<uint64_t>> bgpExtCommunitiesOut;
    std::map<Ipv4, uint32_t> bgpMaxPrefix;
    std::map<Ipv4, bool> bgpShutdown;
    std::map<Ipv4, bool> bgpRrClients;
    std::vector<PbrRule> pbrRules;
    std::map<Ipv4, Mroute> mroutes;
    bool pimEnabled = false;
    Ipv4 pimRp;
    std::map<Ipv4, std::set<Port *>> pimOutPorts;
    std::set<std::pair<Ipv4, Ipv4>> pimJoined;
    std::set<Ipv4> pimNeighbors;
    std::map<Ipv4, std::set<Port *>> pimSgOutPorts;
    std::set<std::pair<Ipv4, Ipv4>> pimSgJoined;
    std::set<std::pair<Ipv4, Ipv4>> pimRegStopped;
    std::set<Ipv4> pimSpt;
    uint64_t pimRegStops = 0;
    uint64_t pimSptJoins = 0;
    bool pimBsrCandidate = false;
    uint8_t pimBsrPriority = 0;
    Ipv4 pimBsr;
    uint8_t pimLearnedBsrPriority = 0;
    Ipv4 pimElectedRp;
    struct PimRpAdv
    {
        Ipv4 rp;
        uint8_t priority = 0;
        Ipv4 group = Ipv4(0xE0000000u);
        uint8_t prefixLen = 4;
    };
    std::vector<PimRpAdv> pimLocalRp;
    std::vector<PimRpAdv> pimRpSet;
    uint64_t pimBootstraps = 0;
    uint64_t pimBootstrapRx = 0;
    std::map<std::pair<Ipv4, Port *>, bool> pimAssertLoser;
    std::map<std::pair<Ipv4, Port *>, uint64_t> pimExpiry;
    std::map<std::pair<Ipv4, Port *>, uint64_t> pimSgExpiry;
    uint64_t pimGen = 0;
    uint8_t pimDrPriority = 1;
    struct PimNbr { Ipv4 ip; uint8_t priority = 1; uint64_t expires = 0; };
    std::map<Port *, std::vector<PimNbr>> pimNbrs;
    std::map<Port *, Ipv4> pimDr;
    uint64_t pimRegisters = 0;
    uint64_t pimRegisterRx = 0;
    uint64_t pimJoins = 0;
    uint64_t pimPrunes = 0;
    bool pim6Enabled = false;
    Ipv6 pim6Rp;
    std::map<Ipv6, std::set<Port *>> pim6OutPorts;
    std::set<std::pair<Ipv6, Ipv6>> pim6Joined;
    std::set<Ipv6> pim6Neighbors;
    std::map<Ipv6, std::set<Port *>> pim6SgOutPorts;
    std::set<std::pair<Ipv6, Ipv6>> pim6SgJoined;
    std::set<std::pair<Ipv6, Ipv6>> pim6RegStopped;
    std::set<Ipv6> pim6Spt;
    uint64_t pim6RegStops = 0;
    uint64_t pim6SptJoins = 0;
    bool pim6BsrCandidate = false;
    uint8_t pim6BsrPriority = 0;
    uint8_t pim6LearnedBsrPriority = 0;
    Ipv6 pim6Bsr;
    struct Pim6RpAdv
    {
        Ipv6 rp;
        uint8_t priority = 0;
        Ipv6 group = Ipv6("ff00::");
        uint8_t prefixLen = 8;
    };
    std::vector<Pim6RpAdv> pim6LocalRp;
    std::vector<Pim6RpAdv> pim6RpSet;
    uint64_t pim6Bootstraps = 0;
    uint64_t pim6BootstrapRx = 0;
    std::map<std::pair<Ipv6, Port *>, bool> pim6AssertLoser;
    std::map<std::pair<Ipv6, Port *>, uint64_t> pim6Expiry;
    std::map<std::pair<Ipv6, Port *>, uint64_t> pim6SgExpiry;
    uint64_t pim6Gen = 0;
    uint8_t pim6DrPriority = 1;
    struct Pim6Nbr { Ipv6 ip; uint8_t priority = 1; uint64_t expires = 0; };
    std::map<Port *, std::vector<Pim6Nbr>> pim6Nbrs;
    std::map<Port *, Ipv6> pim6Dr;
    uint64_t pim6Registers = 0;
    uint64_t pim6RegisterRx = 0;
    uint64_t pim6Joins = 0;
    uint64_t pim6Prunes = 0;
    std::map<Ipv6, Mroute6> mroutes6;
    std::map<Port *, QosQueue> qosQueues;
    bool qosEventPending = false;
    uint64_t qosGen = 0;
    bool bgpReflector = false;
    std::vector<Ipv4Subnet> bgpNetworks;
    std::vector<BgpAggregate> bgpAggregates;
    std::vector<BgpPath> bgpPaths;
    std::vector<BgpSelected> bgpRib;
    std::vector<Ipv6Subnet> bgp6Networks;
    std::vector<Bgp6Path> bgp6Paths;
    std::vector<Bgp6Selected> bgp6Rib;
    struct BgpSession
    {
        TcpConnection conn;
        bool listener = false;
        Ipv4 localIp;
        Ipv4 peerIp;
        uint16_t remoteAs = 0;
        uint8_t state = 0;
        bool sentUpdates = false;
        uint64_t lastRx = 0;
        uint64_t keepGen = 0;
        uint64_t reconnectGen = 0;
        std::vector<uint8_t> rx;
        std::set<Ipv4Subnet> sentPrefixes;
        std::set<Ipv6Subnet> sentPrefixes6;
    };
    std::list<BgpSession> bgpSessions;
    std::vector<VrrpGroup> vrrpGroups;
    uint64_t vrrpGen = 0;
    std::vector<Vrrp6Group> vrrp6Groups;
    uint64_t vrrp6Gen = 0;
    std::map<Port *, bool> raEnabled;
    uint64_t raGen = 0;
    void BgpStart();
    void BgpStop();
    void BgpSetupSession(BgpSession &s);
    void BgpSend(BgpSession &s, const BgpMessage &msg);
    void BgpOnConnected(BgpSession &s);
    void BgpOnData(BgpSession &s, const std::vector<uint8_t> &data);
    void BgpHandle(BgpSession &s, const BgpMessage &msg);
    void BgpScheduleKeepalive(BgpSession &s);
    void BgpKeepaliveTick(BgpSession &s, uint64_t gen);
    void BgpScheduleReconnect(BgpSession &s);
    void BgpReconnectTick(BgpSession &s, uint64_t gen);
    void SendBgpTcpSegment(TcpConnection &conn, const TcpSegment &seg);
    void HandleBgpTcp(Port *port, const IpPacket &pkt, const Mac &srcMac);
    void BgpAddPath(const BgpPath &path);
    void BgpAddPath6(const Bgp6Path &path);
    void BgpWithdraw6(const Ipv4 &peer, const Ipv6Subnet &prefix);
    void BgpWithdrawPeer6(const Ipv4 &peer);
    void BgpSelect6();
    void BgpWithdraw(const Ipv4 &peer, const Ipv4Subnet &prefix);
    void BgpWithdrawPeer(const Ipv4 &peer);
    void BgpReapplyPolicy();
    bool BgpFilterAllows(const std::vector<BgpFilter> &filters,
                         const Ipv4Subnet &prefix) const;
    bool BgpAsFilterAllows(const std::vector<BgpAsFilter> &filters,
                           const std::vector<uint16_t> &asPath) const;
    bool BgpCommunityFilterAllows(
        const std::vector<BgpCommunityFilter> &filters,
        const std::vector<uint32_t> &communities) const;
    bool BgpExtFilterAllows(const std::vector<BgpExtFilter> &filters,
                            const std::vector<uint64_t> &communities) const;
    void BgpSelect();
    void BgpRefreshAdvertisements();
    void BgpRefreshSession(BgpSession &s);

    void FlushPending();
    void AgeOutPending(uint64_t now);

    void AddAcl(bool inbound, bool permit, const Ipv4Subnet &src,
                const Ipv4Subnet &dst, uint8_t proto);
    bool AclAllows(const std::vector<AclRule> &rules, const IpPacket &pkt) const;
    void AddAcl6(bool inbound, bool permit, const Ipv6Subnet &src,
                 const Ipv6Subnet &dst, uint8_t proto);
    bool Acl6Allows(const std::vector<Acl6Rule> &rules,
                    const Ipv6Packet &pkt) const;

    void SetNat(bool on, Port *inside, Port *outside);
    void AddNatForward(uint8_t proto, uint16_t publicPort,
                       const Ipv4 &insideIp, uint16_t insidePort);
    bool ApplyNatIngress(Port *ingress, IpPacket &pkt);
    void ApplyNatEgress(Port *ingress, Port *egress, IpPacket &pkt);
    uint16_t AllocNatPort(uint8_t proto, const Ipv4 &outsideIp);
    void SetDhcpRelay(Port *port, bool on, const Ipv4 &server);
    void SetDhcp6Relay(Port *port, bool on, const Ipv6 &server);
    void HandleDhcp6Relay(Port *ingress, const Ipv6Packet &pkt,
                          const UdpDatagram &dgram, const Mac &srcMac);
    void SendDhcp6RelayPacket(const Ipv6 &dst,
                              const std::vector<uint8_t> &payload);
    void SetPim(bool on, const Ipv4 &rp);
    bool PimIsRp() const;
    Ipv4 PimActiveRp() const;
    Ipv4 PimRpForGroup(const Ipv4 &group) const;
    bool PimIsRpForGroup(const Ipv4 &group) const;
    void PimAddCrp(const PimRpAdv &adv);
    void SendPimBootstrap();
    void SendPimLocalCrps();
    void PimTick(uint64_t gen);
    void SendPimAssert(Port *port, const Ipv4 &group, const Ipv4 &source);
    void SendPim(const Ipv4 &dst, const PimMessage &msg, uint8_t ttl = 1);
    void SendPimJoinUpstream(const Ipv4 &group);
    void SendPimSourceJoin(const Ipv4 &group, const Ipv4 &source);
    void SendPimSourcePrune(const Ipv4 &group, const Ipv4 &source);
    void SendPimRegisterStop(const Ipv4 &to, const Ipv4 &group,
                             const Ipv4 &source);
    void SendPimPruneUpstream(const Ipv4 &group);
    void SendPimRegister(const IpPacket &pkt);
    void SendPimNullRegister(const Ipv4 &group, const Ipv4 &source);
    void HandlePim(Port *ingress, const IpPacket &pkt, const Mac &srcMac);
    void HandlePimIgmp(Port *ingress, const IpPacket &pkt);
    void SetPim6(bool on, const Ipv6 &rp);
    bool Pim6IsRp() const;
    Ipv6 Pim6ActiveRp() const;
    Ipv6 Pim6RpForGroup(const Ipv6 &group) const;
    bool Pim6IsRpForGroup(const Ipv6 &group) const;
    void Pim6AddCrp(const Pim6RpAdv &adv);
    void SendPim6Bootstrap();
    void SendPim6LocalCrps();
    void Pim6Tick(uint64_t gen);
    void SendPim6Assert(Port *port, const Ipv6 &group, const Ipv6 &source);
    void SendPim6(const Ipv6 &dst, const Pim6Message &msg, uint8_t hopLimit = 1);
    void SendPim6JoinUpstream(const Ipv6 &group);
    void SendPim6SourceJoin(const Ipv6 &group, const Ipv6 &source);
    void SendPim6SourcePrune(const Ipv6 &group, const Ipv6 &source);
    void SendPim6RegisterStop(const Ipv6 &to, const Ipv6 &group,
                              const Ipv6 &source);
    void SendPim6PruneUpstream(const Ipv6 &group);
    void SendPim6Register(const Ipv6Packet &pkt);
    void SendPim6NullRegister(const Ipv6 &group, const Ipv6 &source);
    void HandlePim6(Port *ingress, const Ipv6Packet &pkt, const Mac &srcMac);
    void HandlePim6Mld(Port *ingress, const Ipv6Packet &pkt,
                       const Icmpv6Message &msg);
    void SetEcnMark(Port *port, bool on) { ecnMark[port] = on; }
    void HandleDhcpRelay(Port *ingress, const IpPacket &pkt,
                         const UdpDatagram &dgram);

    void SetRip(bool on);
    void RipTick(uint64_t gen);
    void RipTriggerTick(uint64_t gen);
    void ScheduleRipTrigger();
    void SendRipUpdates();
    void SendRipOnPort(Port *p);
    void HandleRip(Port *ingress, const IpPacket &pkt, const UdpDatagram &dgram);

    void StartVrrp();
    void VrrpTick(uint64_t gen);
    void SendVrrpAdvert(VrrpGroup &g);
    void SendVrrpGratuitous(VrrpGroup &g);
    void HandleVrrp(Port *ingress, const IpPacket &pkt, const Mac &srcMac);
    VrrpGroup *VrrpMasterOnPort(Port *port, const Ipv4 &vip);
    Vrrp6Group *Vrrp6MasterOnPort(Port *port, const Ipv6 &vip);
    void StartVrrp6();
    void Vrrp6Tick(uint64_t gen);
    void SendVrrp6Advert(Vrrp6Group &g);
    void SendVrrp6Gratuitous(Vrrp6Group &g);
    void HandleVrrp6(Port *ingress, const Ipv6Packet &pkt, const Mac &srcMac);
    static Mac Vrrp6VirtualMac(uint8_t vrid);
    static Mac VrrpVirtualMac(uint8_t vrid);
    void OnLinkUp(Port *port) override;
    void OnLinkDown(Port *port) override;

    void StartRa();
    void RaTick(uint64_t gen);
    void SendRa(Port *port);

    uint32_t ComputeOspfRouterId() const;
    void SetOspf(bool on);
    void OspfTick(uint64_t gen);
    void SendOspfHellos();
    void SendOspfHello(Port *p);
    void SendOspfVirtualHello(OspfInterface &ifc);
    void SendOspfPacket(Port *egress, const OspfPacket &pkt,
                        const Ipv4 &dstIp, const Mac &dstMac);
    void SendOspfVirtual(OspfInterface &ifc, const OspfPacket &pkt);
    void SendOspfReply(OspfInterface &ifc, Port *ingress,
                       const OspfPacket &pkt, const Ipv4 &dstIp,
                       const Mac &dstMac);
    OspfInterface *OspfFindVirtual(Port *ingress, const OspfPacket &pkt);
    void HandleOspf(Port *ingress, const IpPacket &pkt, const Mac &srcMac);
    void HandleOspfHello(OspfInterface &ifc, Port *ingress,
                         const OspfPacket &pkt, const Mac &srcMac,
                         const Ipv4 &srcIp);
    void OspfElect(OspfInterface &ifc);
    void OspfMaybeAdjacency(OspfInterface &ifc, OspfNeighbor &n);
    void OspfSendDdInitial(OspfInterface &ifc, OspfNeighbor &n);
    void OspfSendDdFull(OspfInterface &ifc, OspfNeighbor &n);
    void OspfHandleDd(OspfInterface &ifc, Port *ingress,
                      const OspfPacket &pkt, const Mac &srcMac,
                      const Ipv4 &srcIp);
    void OspfProcessHeaders(OspfInterface &ifc, OspfNeighbor &n,
                            const std::vector<OspfLsaHeader> &headers);
    void OspfSendLsr(OspfInterface &ifc, OspfNeighbor &n);
    void OspfHandleLsr(OspfInterface &ifc, Port *ingress,
                       const OspfPacket &pkt, const Mac &srcMac,
                       const Ipv4 &srcIp);
    void OspfHandleLsu(OspfInterface &ifc, Port *ingress,
                       const OspfPacket &pkt, const Mac &srcMac,
                       const Ipv4 &srcIp);
    void OspfHandleLsaAck(OspfInterface &ifc, Port *ingress,
                          const OspfPacket &pkt);
    void OspfSendLsu(OspfInterface &ifc, OspfNeighbor &n,
                     const std::vector<OspfLsa> &lsas);
    void OspfFlood(uint32_t area, const OspfLsa &lsa, Port *except);
    void OspfConverge();
    OspfLsa OspfBuildRouterLsa(uint32_t area);
    OspfLsa OspfBuildNetworkLsa(OspfInterface &ifc);
    OspfInterface *OspfIfcForPort(Port *p);
    void OspfSync();
    void OspfSyncArea(uint32_t area);
    void OspfOriginateSummaries();
    void OspfOriginateAsbrSummaries();
    void AddOspfExternal(const Ipv4Subnet &dst, uint32_t metric, bool type2 = false);
    void SetOspfDefaultOriginate(bool on, uint32_t metric, bool type2);
    void SetOspfRedistribute(bool connected, bool isStatic,
                             uint32_t metric, bool type2);
    void AddOspfSummary(uint32_t area, const Ipv4Subnet &dst,
                        bool notAdvertise);
    void ClearOspfSummaries(uint32_t area);
    void OspfOriginateExternals();
    void OspfFloodExternal(const OspfLsa &lsa, Port *except);

    uint32_t ComputeOspf6RouterId() const;
    void SetOspf6(bool on);
    void Ospf6Tick(uint64_t gen);
    void Ospf6SendHellos();
    void Ospf6SendHello(Ospf6Interface &ifc);
    void Ospf6Send(Ospf6Interface &ifc, const Ospf6Packet &pkt);
    void Ospf6SendVirtual(Ospf6Interface &ifc, const Ospf6Packet &pkt);
    void Ospf6SendPacket(Port *egress, const Ospf6Packet &pkt);
    std::vector<uint8_t> Ospf6WrapAuth(Port *egress, const Ipv6 &dst,
                                       const std::vector<uint8_t> &payload,
                                       uint8_t &nextHeader);
    void HandleOspf6(Port *ingress, const Ipv6Packet &pkt, const Mac &srcMac);
    Ospf6Interface *Ospf6FindVirtual(Port *ingress, const Ospf6Packet &pkt);
    void Ospf6HandleHello(Ospf6Interface &ifc, Port *ingress,
                          const Ospf6Packet &pkt, const Mac &srcMac,
                          const Ipv6 &srcIp);
    bool Ospf6Elect(Ospf6Interface &ifc);
    void Ospf6HandleDd(Ospf6Interface &ifc, Port *ingress,
                       const Ospf6Packet &pkt, const Mac &srcMac,
                       const Ipv6 &srcIp);
    void Ospf6SendDd(Ospf6Interface &ifc, Ospf6Neighbor &n);
    void Ospf6ProcessHeaders(Ospf6Interface &ifc, Ospf6Neighbor &n,
                             const std::vector<Ospf6LsaHeader> &headers);
    void Ospf6SendLsr(Ospf6Interface &ifc, Ospf6Neighbor &n);
    void Ospf6HandleLsr(Ospf6Interface &ifc, Port *ingress,
                        const Ospf6Packet &pkt, const Mac &srcMac,
                        const Ipv6 &srcIp);
    void Ospf6HandleLsu(Ospf6Interface &ifc, Port *ingress,
                        const Ospf6Packet &pkt, const Mac &srcMac,
                        const Ipv6 &srcIp);
    void Ospf6HandleAck(const Ospf6Packet &pkt);
    void Ospf6SendLsu(Ospf6Interface &ifc, Ospf6Neighbor &n,
                      const std::vector<Ospf6Lsa> &lsas);
    void Ospf6Flood(uint32_t area, const Ospf6Lsa &lsa, Port *except);
    void Ospf6FloodMany(uint32_t area, const std::vector<Ospf6Lsa> &lsas,
                        Port *except);
    Ospf6Lsa Ospf6BuildRouterLsa(uint32_t area);
    Ospf6Lsa Ospf6BuildPrefixLsa(uint32_t area);
    Ospf6Interface *Ospf6IfcForPort(Port *p);
    void Ospf6Originate();
    void Ospf6Converge();
    void Ospf6LinkChange(Port *port, bool up);

    bool IsMyIp(Ipv4 ip) const;
    bool IsMyIp6(const Ipv6 &ip) const;
    void AddRoute(const Ipv4Subnet &dst, const Ipv4 &nextHop, bool direct);
    void AddRoute(const Route &r);
    void AddRoute6(const Ipv6Subnet &dst, const Ipv6 &nextHop, bool direct,
                   Port *p = nullptr);
    const Route* FindRoute(const Ipv4 &dstip) const;
    const Route* FindRouteIn(const std::string &vrf,
                             const Ipv4 &dstip) const;
    const Ipv6Route* FindRoute6(const Ipv6 &dstip) const;
    Port* PortForIpv6NextHop(const Ipv6 &ip) const;
    void RebuildConnected6();
    Port* PortForNextHop(const Ipv4 &ip);
    Port* PortForNextHopIn(const std::string &vrf, const Ipv4 &ip);
    void RebuildVrfTables();
    void RebuildConnected();

    void AddPort(Port* p) override;
    void SetClock(Clock *c) override;
    void OnFrame(Port *port, const FramePtr &frame) override;
    void HandleIpv6(Port *port, const FramePtr &frame);
    void ForwardIpv6(Port *ingress, const FramePtr &frame, Ipv6Packet pkt);
    void SendNs6(Port *egress, const Ipv6 &target);
    void SendIcmp6(Port *egress, const Ipv6 &src, const Ipv6 &dst,
                   const Mac &dstMac, const Icmpv6Message &msg);
    void SendIcmp6Error(Port *ingress, const EthernetFrame &origin,
                        const Ipv6Packet &pkt, uint8_t type, uint8_t code,
                        uint32_t mtu = 1280);
    void AgePending6(uint64_t now);
    void FlushPending6(const Ipv6 &neighbor, const Mac &mac);
    void SendIcmpError(Port *ingress, const EthernetFrame &origin,
                       const IpPacket &pkt, uint8_t type,
                       uint8_t code = 0, uint16_t mtu = 0,
                       Ipv4 source = Ipv4::Any());
    void SendEgress(Port *egress, FramePtr frame, uint8_t dscp = 0);
    void StartQos();
    void QosTick(uint64_t gen);
    Router() = default;
};
