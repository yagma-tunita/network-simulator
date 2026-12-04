#include "SnmpMessage.hpp"
#include <algorithm>

namespace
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

    void AppendInt(std::vector<uint8_t> &out, int32_t v)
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
        AppendTLV(out, SnmpMessage::kInteger, bytes);
    }

    std::vector<uint8_t> EncodeOid(const std::vector<uint32_t> &oid)
    {
        std::vector<uint8_t> out;
        if(oid.size() < 2)
            return out;
        auto pushBase128 = [&](uint32_t v) {
            std::vector<uint8_t> part;
            part.push_back(uint8_t(v & 0x7F));
            v >>= 7;
            while(v)
            {
                part.insert(part.begin(), uint8_t((v & 0x7F) | 0x80));
                v >>= 7;
            }
            out.insert(out.end(), part.begin(), part.end());
        };
        pushBase128(oid[0] * 40 + oid[1]);
        for(std::size_t i = 2; i < oid.size(); ++i)
            pushBase128(oid[i]);
        return out;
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
                 std::size_t len, int32_t &out)
    {
        if(len == 0 || len > 4)
            return false;
        uint32_t v = 0;
        for(std::size_t i = 0; i < len; ++i)
            v = (v << 8) | buf[start + i];
        if(len < 4 && (buf[start] & 0x80))
            for(std::size_t i = len; i < 4; ++i)
                v |= 0x80u << (8 * i);
        out = int32_t(v);
        return true;
    }

    bool DecodeOid(const std::vector<uint8_t> &buf, std::size_t start,
                   std::size_t len, std::vector<uint32_t> &out)
    {
        if(len == 0)
            return false;
        std::size_t pos = start;
        uint32_t first = 0;
        bool firstDone = false;
        while(pos < start + len)
        {
            uint32_t v = 0;
            bool last = false;
            while(!last)
            {
                if(pos >= start + len)
                    return false;
                uint8_t b = buf[pos++];
                last = (b & 0x80) == 0;
                if(v > (0xFFFFFFFFu >> 7))
                    return false;
                v = (v << 7) | (b & 0x7F);
            }
            if(!firstDone)
            {
                first = v;
                if(first < 40)
                {
                    out.push_back(0);
                    out.push_back(first);
                }
                else if(first < 80)
                {
                    out.push_back(1);
                    out.push_back(first - 40);
                }
                else
                {
                    out.push_back(2);
                    out.push_back(first - 80);
                }
                firstDone = true;
            }
            else
                out.push_back(v);
        }
        return firstDone;
    }
}

std::vector<uint8_t> SnmpMessage::ToBytes() const
{
    std::vector<uint8_t> varbind;
    AppendTLV(varbind, 0x06, EncodeOid(oid));
    if(valueType == kInteger)
    {
        std::vector<uint8_t> value;
        AppendInt(value, intValue);
        varbind.insert(varbind.end(), value.begin(), value.end());
    }
    else if(valueType == kOctetString)
    {
        AppendTLV(varbind, kOctetString,
                  std::vector<uint8_t>(stringValue.begin(), stringValue.end()));
    }
    else
    {
        AppendTLV(varbind, kNull, {});
    }

    std::vector<uint8_t> varbinds;
    AppendTLV(varbinds, 0x30, varbind);

    std::vector<uint8_t> pdu;
    AppendInt(pdu, requestId);
    AppendInt(pdu, errorStatus);
    AppendInt(pdu, errorIndex);
    AppendTLV(pdu, 0x30, varbinds);

    std::vector<uint8_t> body;
    AppendInt(body, version);
    AppendTLV(body, kOctetString,
              std::vector<uint8_t>(community.begin(), community.end()));
    AppendTLV(body, pduType, pdu);

    std::vector<uint8_t> out;
    AppendTLV(out, 0x30, body);
    return out;
}

bool SnmpMessage::TryFromBytes(const std::vector<uint8_t> &buf, SnmpMessage &out)
{
    std::size_t off = 0, start = 0, len = 0;
    if(!ReadTLV(buf, off, 0x30, start, len))
        return false;
    std::size_t end = start + len;
    std::size_t cur = start;

    int32_t version = 0;
    if(!ReadTLV(buf, cur, kInteger, start, len) ||
       !ReadInt(buf, start, len, version))
        return false;
    if(!ReadTLV(buf, cur, kOctetString, start, len))
        return false;
    std::string community(buf.begin() + std::ptrdiff_t(start),
                          buf.begin() + std::ptrdiff_t(start + len));
    if(cur >= end || (buf[cur] != kGetRequest && buf[cur] != kGetResponse))
        return false;
    uint8_t pduType = buf[cur++];
    if(!ReadLength(buf, cur, len) || cur + len > end)
        return false;
    std::size_t pduEnd = cur + len;

    int32_t requestId = 0, errorStatus = 0, errorIndex = 0;
    if(!ReadTLV(buf, cur, kInteger, start, len) ||
       !ReadInt(buf, start, len, requestId))
        return false;
    if(!ReadTLV(buf, cur, kInteger, start, len) ||
       !ReadInt(buf, start, len, errorStatus))
        return false;
    if(!ReadTLV(buf, cur, kInteger, start, len) ||
       !ReadInt(buf, start, len, errorIndex))
        return false;

    std::size_t listStart = 0, listLen = 0;
    if(!ReadTLV(buf, cur, 0x30, listStart, listLen))
        return false;
    std::size_t listEnd = listStart + listLen;
    std::size_t listCur = listStart;
    std::size_t vbStart = 0, vbLen = 0;
    if(!ReadTLV(buf, listCur, 0x30, vbStart, vbLen))
        return false;
    std::size_t vbEnd = vbStart + vbLen;
    std::size_t vbCur = vbStart;

    std::size_t oidStart = 0, oidLen = 0;
    if(!ReadTLV(buf, vbCur, 0x06, oidStart, oidLen))
        return false;
    std::vector<uint32_t> oid;
    if(!DecodeOid(buf, oidStart, oidLen, oid))
        return false;

    uint8_t valueType = buf[vbCur];
    std::size_t valueStart = 0, valueLen = 0;
    if(valueType == kNull)
    {
        if(!ReadTLV(buf, vbCur, kNull, valueStart, valueLen))
            return false;
    }
    else if(valueType == kInteger)
    {
        if(!ReadTLV(buf, vbCur, kInteger, valueStart, valueLen))
            return false;
    }
    else if(valueType == kOctetString)
    {
        if(!ReadTLV(buf, vbCur, kOctetString, valueStart, valueLen))
            return false;
    }
    else
        return false;
    if(vbCur > vbEnd || listCur > listEnd || cur > pduEnd)
        return false;

    out = SnmpMessage();
    out.version = version;
    out.community = community;
    out.pduType = pduType;
    out.requestId = requestId;
    out.errorStatus = errorStatus;
    out.errorIndex = errorIndex;
    out.oid = oid;
    out.valueType = valueType;
    if(valueType == kInteger)
    {
        int32_t v = 0;
        if(!ReadInt(buf, valueStart, valueLen, v))
            return false;
        out.intValue = v;
    }
    else if(valueType == kOctetString)
        out.stringValue.assign(buf.begin() + std::ptrdiff_t(valueStart),
                               buf.begin() + std::ptrdiff_t(valueStart + valueLen));
    return true;
}

bool SnmpMessage::operator==(const SnmpMessage &o) const
{
    return version == o.version && community == o.community &&
           pduType == o.pduType && requestId == o.requestId &&
           errorStatus == o.errorStatus && errorIndex == o.errorIndex &&
           oid == o.oid && valueType == o.valueType &&
           intValue == o.intValue && stringValue == o.stringValue;
}

bool SnmpMessage::ParseOid(const std::string &text, std::vector<uint32_t> &oid)
{
    oid.clear();
    std::size_t pos = 0;
    while(pos < text.size())
    {
        std::size_t dot = text.find('.', pos);
        std::string part = text.substr(pos, dot == std::string::npos
                                            ? std::string::npos : dot - pos);
        if(part.empty())
            return false;
        unsigned long long v = 0;
        for(char c : part)
        {
            if(c < '0' || c > '9')
                return false;
            v = v * 10 + unsigned(c - '0');
            if(v > 0xFFFFFFFFull)
                return false;
        }
        oid.push_back(uint32_t(v));
        if(dot == std::string::npos)
            break;
        pos = dot + 1;
    }
    if(!text.empty() && text.back() == '.')
        return false;
    return oid.size() >= 2;
}

std::string SnmpMessage::OidString(const std::vector<uint32_t> &oid)
{
    std::string out;
    for(std::size_t i = 0; i < oid.size(); ++i)
    {
        if(i) out += ".";
        out += std::to_string(oid[i]);
    }
    return out;
}
