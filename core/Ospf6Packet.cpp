#include "Ospf6Packet.hpp"
#include "ByteIO.hpp"
#include <algorithm>

using namespace ByteIO;

namespace
{
    void AppendIpv6(std::vector<uint8_t> &buf, const Ipv6 &ip)
    {
        for(uint8_t b : ip.bytes)
            AppendU8(buf, b);
    }

    Ipv6 ReadIpv6(const std::vector<uint8_t> &buf, std::size_t off)
    {
        Ipv6 ip;
        for(std::size_t i = 0; i < 16; ++i)
            ip.bytes[i] = buf[off + i];
        return ip;
    }

    std::size_t PrefixBytes(uint8_t len)
    {
        if(len == 0) return 0;
        if(len <= 32) return 4;
        if(len <= 64) return 8;
        if(len <= 96) return 12;
        return 16;
    }

    void AppendLsaHeader(std::vector<uint8_t> &buf, const Ospf6LsaHeader &h)
    {
        AppendU16(buf, h.age);
        AppendU16(buf, h.type);
        AppendIpv4(buf, h.linkStateId);
        AppendIpv4(buf, h.advRouter);
        AppendU32(buf, h.seq);
        AppendU16(buf, h.checksum);
        AppendU16(buf, h.length);
    }

    Ospf6LsaHeader ReadLsaHeader(const std::vector<uint8_t> &buf, std::size_t off)
    {
        Ospf6LsaHeader h;
        h.age = ReadU16(buf, off);
        h.type = ReadU16(buf, off + 2);
        h.linkStateId = ReadIpv4(buf, off + 4);
        h.advRouter = ReadIpv4(buf, off + 8);
        h.seq = ReadU32(buf, off + 12);
        h.checksum = ReadU16(buf, off + 16);
        h.length = ReadU16(buf, off + 18);
        return h;
    }

    void AppendPrefix(std::vector<uint8_t> &buf, const Ospf6Prefix &p)
    {
        AppendU8(buf, p.subnet.prefix);
        AppendU8(buf, p.options);
        AppendU16(buf, p.metric);
        std::size_t n = PrefixBytes(p.subnet.prefix);
        for(std::size_t i = 0; i < n; ++i)
            AppendU8(buf, p.subnet.network.bytes[i]);
    }

    bool ReadPrefix(const std::vector<uint8_t> &buf, std::size_t &off,
                    std::size_t limit, Ospf6Prefix &out)
    {
        if(off + 4 > limit)
            return false;
        out.subnet.prefix = ReadU8(buf, off);
        if(out.subnet.prefix > 128)
            return false;
        out.options = ReadU8(buf, off + 1);
        out.metric = ReadU16(buf, off + 2);
        std::size_t n = PrefixBytes(out.subnet.prefix);
        if(off + 4 + n > limit)
            return false;
        for(std::size_t i = 0; i < n; ++i)
            out.subnet.network.bytes[i] = buf[off + 4 + i];
        off += 4 + n;
        return true;
    }
}

uint16_t Ospf6Packet::LsaChecksum(const std::vector<uint8_t> &lsa)
{
    if(lsa.size() < 20)
        return 0;

    int c0 = 0;
    int c1 = 0;
    for(std::size_t i = 2; i < lsa.size(); ++i)
    {
        c0 = (c0 + lsa[i]) % 255;
        c1 = (c1 + c0) % 255;
    }

    int len = int(lsa.size());
    int x = ((len - 17) * c0 - c1) % 255;
    if(x <= 0)
        x += 255;
    int y = 510 - c0 - x;
    while(y > 255)
        y -= 255;

    return uint16_t((x << 8) | y);
}

uint16_t Ospf6Packet::PacketChecksum(const std::vector<uint8_t> &pkt)
{
    uint32_t sum = 0;
    std::size_t len = pkt.size();

    for(std::size_t i = 0; i < len; i += 2)
    {
        if(i >= 12 && i < 14)
            continue;
        uint16_t w = uint16_t(pkt[i]) << 8;
        if(i + 1 < len)
            w |= pkt[i + 1];
        sum += w;
    }
    while(sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);
    return uint16_t(~sum);
}

uint16_t Ospf6Packet::PacketChecksum(const std::vector<uint8_t> &pkt,
                                     const Ipv6 &src, const Ipv6 &dst)
{
    uint32_t sum = 0;
    auto add16 = [&sum](uint16_t w) { sum += w; };

    for(std::size_t i = 0; i < 16; i += 2)
        add16(uint16_t(uint16_t(src.bytes[i]) << 8 | src.bytes[i + 1]));
    for(std::size_t i = 0; i < 16; i += 2)
        add16(uint16_t(uint16_t(dst.bytes[i]) << 8 | dst.bytes[i + 1]));

    uint32_t len = uint32_t(pkt.size());
    add16(uint16_t(len >> 16));
    add16(uint16_t(len));
    add16(0);
    add16(89);

    for(std::size_t i = 0; i < pkt.size(); i += 2)
    {
        if(i >= 12 && i < 14)
            continue;
        uint16_t w = uint16_t(pkt[i]) << 8;
        if(i + 1 < pkt.size())
            w |= pkt[i + 1];
        add16(w);
    }
    while(sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);
    return uint16_t(~sum);
}

std::vector<uint8_t> Ospf6Packet::EncodeLsa(const Ospf6Lsa &lsa)
{
    std::vector<uint8_t> buf;
    buf.reserve(64);

    if(lsa.header.type == RouterLsa)
    {
        AppendU8(buf, lsa.flags);
        AppendU8(buf, 0);
        AppendU8(buf, 0);
        AppendU8(buf, 0);
        for(const Ospf6RouterLink &l : lsa.links)
        {
            AppendU32(buf, l.interfaceId);
            AppendIpv4(buf, l.neighborRouter);
            AppendU32(buf, l.neighborInterfaceId);
            AppendU8(buf, l.type);
            AppendU8(buf, 0);
            AppendU16(buf, l.metric);
        }
    }
    else if(lsa.header.type == IntraAreaPrefixLsa)
    {
        AppendU32(buf, lsa.refType);
        AppendIpv4(buf, lsa.refId);
        AppendIpv4(buf, lsa.refAdv);
        AppendU16(buf, uint16_t(lsa.prefixes.size()));
        for(const Ospf6Prefix &p : lsa.prefixes)
            AppendPrefix(buf, p);
    }
    else if(lsa.header.type == NetworkLsa)
    {
        AppendU32(buf, lsa.options);
        for(const Ipv4 &r : lsa.attached)
            AppendIpv4(buf, r);
    }
    else if(lsa.header.type == LinkLsa)
    {
        AppendU8(buf, lsa.rtrPriority);
        AppendU8(buf, uint8_t(lsa.options >> 16));
        AppendU8(buf, uint8_t(lsa.options >> 8));
        AppendU8(buf, uint8_t(lsa.options));
        AppendIpv6(buf, lsa.linkLocal);
        AppendU32(buf, uint32_t(lsa.prefixes.size()));
        for(const Ospf6Prefix &p : lsa.prefixes)
            AppendPrefix(buf, p);
    }
    else if(lsa.header.type == InterAreaPrefixLsa)
    {
        AppendU32(buf, lsa.metric);
        if(!lsa.prefixes.empty())
            AppendPrefix(buf, lsa.prefixes[0]);
    }
    else if(lsa.header.type == InterAreaRouterLsa)
    {
        AppendU32(buf, lsa.options);
        AppendU32(buf, lsa.metric);
    }
    else if(lsa.header.type == AsExternalLsa ||
            lsa.header.type == NssaExternalLsa)
    {
        AppendU32(buf, lsa.metric);
        Ospf6Prefix p;
        if(!lsa.prefixes.empty())
            p = lsa.prefixes[0];
        AppendU8(buf, p.subnet.prefix);
        AppendU8(buf, p.options);
        AppendU16(buf, lsa.refLsType);
        std::size_t n = PrefixBytes(p.subnet.prefix);
        for(std::size_t i = 0; i < n; ++i)
            AppendU8(buf, p.subnet.network.bytes[i]);
        AppendIpv6(buf, lsa.forwarding);
        AppendU32(buf, lsa.tag);
        AppendU32(buf, lsa.refLsId);
    }

    Ospf6LsaHeader h = lsa.header;
    h.length = uint16_t(20 + buf.size());
    h.checksum = 0;

    std::vector<uint8_t> out;
    out.reserve(h.length);
    AppendLsaHeader(out, h);
    out.insert(out.end(), buf.begin(), buf.end());

    h.checksum = LsaChecksum(out);
    out[16] = uint8_t(h.checksum >> 8);
    out[17] = uint8_t(h.checksum);
    return out;
}

bool Ospf6Packet::DecodeLsa(const std::vector<uint8_t> &buf, std::size_t &off,
                            std::size_t limit, Ospf6Lsa &out)
{
    if(off + 20 > limit)
        return false;

    out = Ospf6Lsa();
    out.header = ReadLsaHeader(buf, off);
    if(out.header.length < 20 || off + out.header.length > limit)
        return false;

    std::size_t end = off + out.header.length;
    if(out.header.checksum != 0)
    {
        std::vector<uint8_t> raw(buf.begin() + off, buf.begin() + end);
        raw[16] = 0;
        raw[17] = 0;
        if(LsaChecksum(raw) != out.header.checksum)
            return false;
    }

    std::size_t p = off + 20;

    if(out.header.type == RouterLsa)
    {
        if(p + 4 > end)
            return false;
        out.flags = ReadU8(buf, p);
        p += 4;
        while(p + 16 <= end)
        {
            Ospf6RouterLink l;
            l.interfaceId = ReadU32(buf, p);
            l.neighborRouter = ReadIpv4(buf, p + 4);
            l.neighborInterfaceId = ReadU32(buf, p + 8);
            l.type = ReadU8(buf, p + 12);
            uint8_t prefixCount = ReadU8(buf, p + 13);
            l.metric = ReadU16(buf, p + 14);
            p += 16;
            for(uint8_t i = 0; i < prefixCount; ++i)
            {
                Ospf6Prefix pref;
                if(!ReadPrefix(buf, p, end, pref))
                    return false;
            }
            out.links.push_back(l);
        }
    }
    else if(out.header.type == IntraAreaPrefixLsa)
    {
        if(p + 14 > end)
            return false;
        out.refType = ReadU32(buf, p);
        out.refId = ReadIpv4(buf, p + 4);
        out.refAdv = ReadIpv4(buf, p + 8);
        uint16_t count = ReadU16(buf, p + 12);
        p += 14;
        for(uint16_t i = 0; i < count; ++i)
        {
            Ospf6Prefix pref;
            if(!ReadPrefix(buf, p, end, pref))
                return false;
            out.prefixes.push_back(pref);
        }
    }
    else if(out.header.type == NetworkLsa)
    {
        if(p + 4 > end)
            return false;
        out.options = ReadU32(buf, p);
        p += 4;
        while(p + 4 <= end)
        {
            out.attached.push_back(ReadIpv4(buf, p));
            p += 4;
        }
    }
    else if(out.header.type == LinkLsa)
    {
        if(p + 24 > end)
            return false;
        out.rtrPriority = ReadU8(buf, p);
        out.options = (uint32_t(ReadU8(buf, p + 1)) << 16) |
                      (uint32_t(ReadU8(buf, p + 2)) << 8) |
                      uint32_t(ReadU8(buf, p + 3));
        out.linkLocal = ReadIpv6(buf, p + 4);
        uint32_t count = ReadU32(buf, p + 20);
        p += 24;
        for(uint32_t i = 0; i < count; ++i)
        {
            Ospf6Prefix pref;
            if(!ReadPrefix(buf, p, end, pref))
                return false;
            out.prefixes.push_back(pref);
        }
    }
    else if(out.header.type == InterAreaPrefixLsa)
    {
        if(p + 4 > end)
            return false;
        out.metric = ReadU32(buf, p);
        p += 4;
        Ospf6Prefix pref;
        if(!ReadPrefix(buf, p, end, pref))
            return false;
        out.prefixes.push_back(pref);
    }
    else if(out.header.type == InterAreaRouterLsa)
    {
        if(p + 8 > end)
            return false;
        out.options = ReadU32(buf, p);
        out.metric = ReadU32(buf, p + 4);
        p += 8;
    }
    else if(out.header.type == AsExternalLsa ||
            out.header.type == NssaExternalLsa)
    {
        if(p + 4 > end)
            return false;
        out.metric = ReadU32(buf, p);
        p += 4;
        if(p + 4 > end)
            return false;
        Ospf6Prefix pref;
        pref.subnet.prefix = ReadU8(buf, p);
        if(pref.subnet.prefix > 128)
            return false;
        pref.options = ReadU8(buf, p + 1);
        out.refLsType = ReadU16(buf, p + 2);
        std::size_t n = PrefixBytes(pref.subnet.prefix);
        if(p + 4 + n + 24 > end)
            return false;
        for(std::size_t i = 0; i < n; ++i)
            pref.subnet.network.bytes[i] = buf[p + 4 + i];
        p += 4 + n;
        out.forwarding = ReadIpv6(buf, p);
        out.tag = ReadU32(buf, p + 16);
        out.refLsId = ReadU32(buf, p + 20);
        out.prefixes.push_back(pref);
        p += 24;
    }

    off = end;
    return true;
}

std::vector<uint8_t> Ospf6Packet::ToBytes() const
{
    std::vector<uint8_t> body;

    if(type == Hello)
    {
        AppendU32(body, helloInterfaceId);
        AppendU8(body, helloPriority);
        AppendU8(body, uint8_t(helloOptions >> 16));
        AppendU8(body, uint8_t(helloOptions >> 8));
        AppendU8(body, uint8_t(helloOptions));
        AppendU16(body, helloInterval);
        AppendU16(body, deadInterval);
        AppendIpv4(body, dr);
        AppendIpv4(body, bdr);
        for(const Ipv4 &n : neighbors)
            AppendIpv4(body, n);
    }
    else if(type == DatabaseDescription)
    {
        AppendU16(body, 0);
        AppendU16(body, ddMtu);
        AppendU32(body, ddOptions);
        AppendU8(body, ddFlags);
        AppendU32(body, ddSeq);
        for(const Ospf6LsaHeader &h : ddHeaders)
            AppendLsaHeader(body, h);
    }
    else if(type == LinkStateRequest)
    {
        for(const Ospf6LsrItem &r : requests)
        {
            AppendU32(body, r.type);
            AppendIpv4(body, r.id);
            AppendIpv4(body, r.advRouter);
        }
    }
    else if(type == LinkStateUpdate)
    {
        AppendU32(body, uint32_t(lsas.size()));
        for(const Ospf6Lsa &lsa : lsas)
        {
            std::vector<uint8_t> raw = EncodeLsa(lsa);
            body.insert(body.end(), raw.begin(), raw.end());
        }
    }
    else if(type == LinkStateAck)
    {
        for(const Ospf6LsaHeader &h : acks)
            AppendLsaHeader(body, h);
    }

    std::vector<uint8_t> out;
    out.reserve(16 + body.size());
    AppendU8(out, version);
    AppendU8(out, type);
    AppendU16(out, uint16_t(16 + body.size()));
    AppendIpv4(out, routerId);
    AppendIpv4(out, areaId);
    AppendU16(out, 0);
    AppendU8(out, instanceId);
    AppendU8(out, reserved);
    out.insert(out.end(), body.begin(), body.end());

    uint16_t sum = PacketChecksum(out);
    out[12] = uint8_t(sum >> 8);
    out[13] = uint8_t(sum);
    return out;
}

bool Ospf6Packet::TryFromBytes(const std::vector<uint8_t> &buf, Ospf6Packet &out)
{
    if(buf.size() < 16)
        return false;
    if(ReadU8(buf, 0) != 3)
        return false;

    uint16_t len = ReadU16(buf, 2);
    if(len < 16 || len > buf.size())
        return false;

    uint16_t sum = ReadU16(buf, 12);
    if(sum != 0 && PacketChecksum(buf) != sum)
        return false;

    out = Ospf6Packet();
    out.type = ReadU8(buf, 1);
    out.length = len;
    out.routerId = ReadIpv4(buf, 4);
    out.areaId = ReadIpv4(buf, 8);
    out.checksum = sum;
    out.instanceId = ReadU8(buf, 14);
    out.reserved = ReadU8(buf, 15);

    std::size_t off = 16;
    std::size_t limit = len;

    if(out.type == Hello)
    {
        if(off + 20 > limit)
            return false;
        out.helloInterfaceId = ReadU32(buf, off);
        out.helloPriority = ReadU8(buf, off + 4);
        out.helloOptions = (uint32_t(ReadU8(buf, off + 5)) << 16) |
                           (uint32_t(ReadU8(buf, off + 6)) << 8) |
                           uint32_t(ReadU8(buf, off + 7));
        out.helloInterval = ReadU16(buf, off + 8);
        out.deadInterval = ReadU16(buf, off + 10);
        out.dr = ReadIpv4(buf, off + 12);
        out.bdr = ReadIpv4(buf, off + 16);
        off += 20;
        while(off + 4 <= limit)
        {
            out.neighbors.push_back(ReadIpv4(buf, off));
            off += 4;
        }
    }
    else if(out.type == DatabaseDescription)
    {
        if(off + 13 > limit)
            return false;
        out.ddMtu = ReadU16(buf, off + 2);
        out.ddOptions = ReadU32(buf, off + 4);
        out.ddFlags = ReadU8(buf, off + 8);
        out.ddSeq = ReadU32(buf, off + 9);
        off += 13;
        while(off + 20 <= limit)
        {
            out.ddHeaders.push_back(ReadLsaHeader(buf, off));
            off += 20;
        }
    }
    else if(out.type == LinkStateRequest)
    {
        while(off + 12 <= limit)
        {
            Ospf6LsrItem r;
            r.type = ReadU32(buf, off);
            r.id = ReadIpv4(buf, off + 4);
            r.advRouter = ReadIpv4(buf, off + 8);
            out.requests.push_back(r);
            off += 12;
        }
    }
    else if(out.type == LinkStateUpdate)
    {
        if(off + 4 > limit)
            return false;
        uint32_t count = ReadU32(buf, off);
        off += 4;
        if(count > (limit - off) / 20)
            return false;
        for(uint32_t i = 0; i < count; ++i)
        {
            Ospf6Lsa lsa;
            if(!DecodeLsa(buf, off, limit, lsa))
                return false;
            out.lsas.push_back(lsa);
        }
    }
    else if(out.type == LinkStateAck)
    {
        while(off + 20 <= limit)
        {
            out.acks.push_back(ReadLsaHeader(buf, off));
            off += 20;
        }
    }
    else
    {
        return false;
    }

    return true;
}

std::vector<uint8_t> Ospf6Packet::ToBytes(const Ipv6 &src, const Ipv6 &dst) const
{
    std::vector<uint8_t> out = ToBytes();
    out[12] = 0;
    out[13] = 0;
    uint16_t sum = PacketChecksum(out, src, dst);
    out[12] = uint8_t(sum >> 8);
    out[13] = uint8_t(sum);
    return out;
}

bool Ospf6Packet::TryFromBytes(const std::vector<uint8_t> &buf, Ospf6Packet &out,
                             const Ipv6 &src, const Ipv6 &dst)
{
    if(buf.size() < 16)
        return false;
    uint16_t stored = ReadU16(buf, 12);
    if(stored != 0 && PacketChecksum(buf, src, dst) != stored)
        return false;

    std::vector<uint8_t> tmp = buf;
    tmp[12] = 0;
    tmp[13] = 0;
    if(!TryFromBytes(tmp, out))
        return false;
    out.checksum = stored;
    return true;
}
