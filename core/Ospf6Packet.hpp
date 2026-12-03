#pragma once

#include "Ipv4.hpp"
#include "Ipv6.hpp"
#include "Ipv6Subnet.hpp"
#include <cstdint>
#include <cstddef>
#include <vector>

struct Ospf6LsaHeader
{
    uint16_t age = 0;
    uint16_t type = 0;
    Ipv4 linkStateId;
    Ipv4 advRouter;
    uint32_t seq = 0x80000001u;
    uint16_t checksum = 0;
    uint16_t length = 20;
};

struct Ospf6RouterLink
{
    uint32_t interfaceId = 0;
    Ipv4 neighborRouter;
    uint32_t neighborInterfaceId = 0;
    uint8_t type = 1;
    uint16_t metric = 1;
};

struct Ospf6Prefix
{
    Ipv6Subnet subnet;
    uint8_t options = 0;
    uint16_t metric = 0;
};

struct Ospf6Lsa
{
    Ospf6LsaHeader header;
    uint8_t flags = 0;
    std::vector<Ospf6RouterLink> links;
    uint16_t refType = 0;
    Ipv4 refId;
    Ipv4 refAdv;
    uint32_t metric = 0;
    uint32_t options = 0;
    uint8_t rtrPriority = 0;
    Ipv6 linkLocal;
    Ipv6 forwarding;
    uint32_t tag = 0;
    uint16_t refLsType = 0;
    uint32_t refLsId = 0;
    std::vector<Ipv4> attached;
    std::vector<Ospf6Prefix> prefixes;
};

struct Ospf6LsrItem
{
    uint32_t type = 0;
    Ipv4 id;
    Ipv4 advRouter;
};

struct Ospf6Packet
{
    enum Type : uint8_t
    {
        Hello = 1,
        DatabaseDescription = 2,
        LinkStateRequest = 3,
        LinkStateUpdate = 4,
        LinkStateAck = 5
    };

    enum LsaType : uint16_t
    {
        RouterLsa = 0x2001,
        NetworkLsa = 0x2002,
        InterAreaPrefixLsa = 0x2003,
        InterAreaRouterLsa = 0x2004,
        AsExternalLsa = 0x4005,
        NssaExternalLsa = 0x2007,
        LinkLsa = 0x0008,
        IntraAreaPrefixLsa = 0x2009
    };

    uint8_t version = 3;
    uint8_t type = 0;
    uint16_t length = 0;
    Ipv4 routerId;
    Ipv4 areaId;
    uint16_t checksum = 0;
    uint8_t instanceId = 0;
    uint8_t reserved = 0;

    uint32_t helloInterfaceId = 0;
    uint8_t helloPriority = 1;
    uint32_t helloOptions = 0x000013;
    uint16_t helloInterval = 10;
    uint16_t deadInterval = 40;
    Ipv4 dr;
    Ipv4 bdr;
    std::vector<Ipv4> neighbors;

    uint16_t ddMtu = 1500;
    uint32_t ddOptions = 0x000013;
    uint8_t ddFlags = 0;
    uint32_t ddSeq = 0;
    std::vector<Ospf6LsaHeader> ddHeaders;

    std::vector<Ospf6LsrItem> requests;
    std::vector<Ospf6Lsa> lsas;
    std::vector<Ospf6LsaHeader> acks;

    std::vector<uint8_t> ToBytes() const;
    std::vector<uint8_t> ToBytes(const Ipv6 &src, const Ipv6 &dst) const;
    static bool TryFromBytes(const std::vector<uint8_t> &buf, Ospf6Packet &out);
    static bool TryFromBytes(const std::vector<uint8_t> &buf, Ospf6Packet &out,
                             const Ipv6 &src, const Ipv6 &dst);

    static uint16_t LsaChecksum(const std::vector<uint8_t> &lsa);
    static uint16_t PacketChecksum(const std::vector<uint8_t> &pkt);
    static uint16_t PacketChecksum(const std::vector<uint8_t> &pkt,
                                   const Ipv6 &src, const Ipv6 &dst);
    static std::vector<uint8_t> EncodeLsa(const Ospf6Lsa &lsa);
    static bool DecodeLsa(const std::vector<uint8_t> &buf, std::size_t &off,
                          std::size_t limit, Ospf6Lsa &out);
};
