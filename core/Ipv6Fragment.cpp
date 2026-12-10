#include "Ipv6Fragment.hpp"
#include "ByteIO.hpp"
#include <algorithm>
#include <cstddef>

using namespace ByteIO;

bool Ipv6ParseFragment(const Ipv6Packet &pkt, Ipv6FragmentInfo &out)
{
    if(pkt.nextHeader != 44 || pkt.payload.size() < 8)
        return false;

    uint16_t raw = ReadU16(pkt.payload, 2);
    out.nextHeader = pkt.payload[0];
    out.offset = uint32_t(raw & 0xFFF8u);
    out.more = (raw & 0x0001u) != 0;
    out.identification = ReadU32(pkt.payload, 4);
    return true;
}

std::vector<Ipv6Packet> Ipv6FragmentPacket(const Ipv6Packet &pkt, uint16_t mtu)
{
    constexpr std::size_t kHeaderAndFragment = Ipv6Packet::kHeaderSize + 8;
    if(pkt.nextHeader == 44 || pkt.payload.size() + Ipv6Packet::kHeaderSize <= mtu)
        return { pkt };
    if(mtu <= kHeaderAndFragment + 8)
        return {};

    std::size_t maxData = (std::size_t(mtu) - kHeaderAndFragment) &
                          ~std::size_t(7);
    if(maxData < 8)
        return {};

    uint32_t id = 1;
    for(std::size_t i = 0; i < pkt.payload.size(); ++i)
        id = id * 16777619u + pkt.payload[i];

    std::vector<Ipv6Packet> out;
    out.reserve((pkt.payload.size() + maxData - 1) / maxData);
    for(std::size_t offset = 0; offset < pkt.payload.size(); offset += maxData)
    {
        std::size_t len = std::min(maxData, pkt.payload.size() - offset);
        bool more = offset + len < pkt.payload.size();

        Ipv6Packet frag = pkt;
        frag.nextHeader = 44;

        uint16_t raw = uint16_t((offset / 8) << 3);
        if(more)
            raw = uint16_t(raw | 1u);

        frag.payload.clear();
        frag.payload.reserve(8 + len);
        AppendU8(frag.payload, pkt.nextHeader);
        AppendU8(frag.payload, 0);
        AppendU16(frag.payload, raw);
        AppendU32(frag.payload, id);
        frag.payload.insert(frag.payload.end(),
                            pkt.payload.begin() + std::ptrdiff_t(offset),
                            pkt.payload.begin() + std::ptrdiff_t(offset + len));
        out.push_back(std::move(frag));
    }
    return out;
}
