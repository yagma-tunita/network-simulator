#include "Ber.hpp"

namespace Ber
{
    void AppendLength(std::vector<uint8_t> &out, std::size_t len)
    {
        if(len < 0x80)
        {
            out.push_back(uint8_t(len));
            return;
        }
        std::vector<uint8_t> bytes;
        while(len)
        {
            bytes.insert(bytes.begin(), uint8_t(len & 0xFF));
            len >>= 8;
        }
        out.push_back(uint8_t(0x80 | bytes.size()));
        out.insert(out.end(), bytes.begin(), bytes.end());
    }

    void AppendTLV(std::vector<uint8_t> &out, uint8_t tag,
                   const std::vector<uint8_t> &value)
    {
        out.push_back(tag);
        AppendLength(out, value.size());
        out.insert(out.end(), value.begin(), value.end());
    }

    void AppendIntTag(std::vector<uint8_t> &out, uint8_t tag, int32_t v)
    {
        std::vector<uint8_t> bytes;
        int64_t value = v;
        if(value >= 0)
        {
            if(value == 0)
                bytes.push_back(0);
            else
            {
                while(value)
                {
                    bytes.insert(bytes.begin(), uint8_t(value & 0xFF));
                    value >>= 8;
                }
                if(bytes[0] & 0x80)
                    bytes.insert(bytes.begin(), 0);
            }
        }
        else
        {
            for(int i = 0; i < 4; ++i)
                bytes.insert(bytes.begin(), uint8_t((v >> (8 * i)) & 0xFF));
        }
        AppendTLV(out, tag, bytes);
    }

    void AppendInt(std::vector<uint8_t> &out, int32_t v)
    {
        AppendIntTag(out, 0x02, v);
    }

    bool ReadLength(const std::vector<uint8_t> &buf, std::size_t &off,
                    std::size_t &len)
    {
        if(off >= buf.size())
            return false;
        uint8_t first = buf[off++];
        if((first & 0x80) == 0)
        {
            len = first;
            return true;
        }
        std::size_t n = first & 0x7F;
        if(n == 0 || n > 4 || off + n > buf.size())
            return false;
        len = 0;
        for(std::size_t i = 0; i < n; ++i)
            len = (len << 8) | buf[off++];
        return true;
    }

    bool ReadTLV(const std::vector<uint8_t> &buf, std::size_t &off,
                 uint8_t expected, std::size_t &start, std::size_t &len)
    {
        if(off >= buf.size() || buf[off] != expected)
            return false;
        ++off;
        if(!ReadLength(buf, off, len))
            return false;
        start = off;
        if(off + len > buf.size())
            return false;
        off += len;
        return true;
    }

    bool ReadInt(const std::vector<uint8_t> &buf, std::size_t start,
                 std::size_t len, int32_t &out, bool signExtend)
    {
        if(len == 0 || len > 4)
            return false;
        uint32_t v = 0;
        for(std::size_t i = 0; i < len; ++i)
            v = (v << 8) | buf[start + i];
        if(signExtend && len < 4 && (buf[start] & 0x80))
            for(std::size_t i = len; i < 4; ++i)
                v |= 0x80u << (8 * i);
        out = int32_t(v);
        return true;
    }
}
