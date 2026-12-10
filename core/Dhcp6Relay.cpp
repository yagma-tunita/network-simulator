#include "Dhcp6Relay.hpp"
#include "ByteIO.hpp"
#include <cstddef>

using namespace ByteIO;

std::vector<uint8_t> Dhcp6RelayMessage::ToBytes() const
{
    std::vector<uint8_t> out;
    out.reserve(34 + options.size() * 4);
    out.push_back(type);
    out.push_back(hopCount);
    for(uint8_t b : linkAddress.bytes)
        out.push_back(b);
    for(uint8_t b : peerAddress.bytes)
        out.push_back(b);
    for(const Dhcp6Option &o : options)
    {
        AppendU16(out, o.code);
        AppendU16(out, uint16_t(o.data.size()));
        out.insert(out.end(), o.data.begin(), o.data.end());
    }
    return out;
}

bool Dhcp6RelayMessage::TryFromBytes(const std::vector<uint8_t> &buf,
                                     Dhcp6RelayMessage &out)
{
    if(buf.size() < 34)
        return false;
    if(buf[0] != kRelayForward && buf[0] != kRelayReply)
        return false;

    Dhcp6RelayMessage msg;
    msg.type = buf[0];
    msg.hopCount = buf[1];
    for(std::size_t i = 0; i < 16; ++i)
    {
        msg.linkAddress.bytes[i] = buf[2 + i];
        msg.peerAddress.bytes[i] = buf[18 + i];
    }

    std::size_t off = 34;
    while(off + 4 <= buf.size())
    {
        uint16_t code = ReadU16(buf, off);
        uint16_t len = ReadU16(buf, off + 2);
        off += 4;
        if(off + len > buf.size())
            return false;
        Dhcp6Option option;
        option.code = code;
        option.data.assign(buf.begin() + std::ptrdiff_t(off),
                           buf.begin() + std::ptrdiff_t(off + len));
        msg.options.push_back(option);
        off += len;
    }
    if(off != buf.size())
        return false;
    out = msg;
    return true;
}

bool Dhcp6RelayMessage::operator==(const Dhcp6RelayMessage &o) const
{
    if(type != o.type || hopCount != o.hopCount ||
       linkAddress != o.linkAddress || peerAddress != o.peerAddress ||
       options.size() != o.options.size())
        return false;
    for(std::size_t i = 0; i < options.size(); ++i)
        if(options[i].code != o.options[i].code ||
           options[i].data != o.options[i].data)
            return false;
    return true;
}

const Dhcp6Option *Dhcp6RelayMessage::Find(uint16_t code) const
{
    for(const Dhcp6Option &o : options)
        if(o.code == code)
            return &o;
    return nullptr;
}
