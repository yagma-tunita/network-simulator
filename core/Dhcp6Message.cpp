#include "Dhcp6Message.hpp"
#include "ByteIO.hpp"
#include <cstddef>

using namespace ByteIO;

std::vector<uint8_t> Dhcp6Message::ToBytes() const
{
    std::vector<uint8_t> out;
    out.push_back(type);
    out.push_back(uint8_t((transactionId >> 16) & 0xFF));
    out.push_back(uint8_t((transactionId >> 8) & 0xFF));
    out.push_back(uint8_t(transactionId & 0xFF));
    for(const Dhcp6Option &o : options)
    {
        AppendU16(out, o.code);
        AppendU16(out, uint16_t(o.data.size()));
        out.insert(out.end(), o.data.begin(), o.data.end());
    }
    return out;
}

bool Dhcp6Message::TryFromBytes(const std::vector<uint8_t> &buf, Dhcp6Message &out)
{
    if(buf.size() < 4)
        return false;

    Dhcp6Message msg;
    msg.type = buf[0];
    msg.transactionId = (uint32_t(buf[1]) << 16) |
                        (uint32_t(buf[2]) << 8) | uint32_t(buf[3]);

    std::size_t off = 4;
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

bool Dhcp6Message::operator==(const Dhcp6Message &o) const
{
    if(type != o.type || transactionId != o.transactionId ||
       options.size() != o.options.size())
        return false;
    for(std::size_t i = 0; i < options.size(); ++i)
        if(options[i].code != o.options[i].code ||
           options[i].data != o.options[i].data)
            return false;
    return true;
}

const Dhcp6Option *Dhcp6Message::Find(uint16_t code) const
{
    for(const Dhcp6Option &o : options)
        if(o.code == code)
            return &o;
    return nullptr;
}
