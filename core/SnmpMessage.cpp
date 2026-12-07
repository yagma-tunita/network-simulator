#include "SnmpMessage.hpp"
#include "Ber.hpp"
#include <algorithm>

namespace
{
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

std::vector<uint8_t> SnmpMessage::PduToBytes() const
{
    std::vector<SnmpVarbind> list = varbinds;
    if(list.empty())
    {
        SnmpVarbind vb;
        vb.oid = oid;
        vb.valueType = valueType;
        vb.intValue = intValue;
        vb.stringValue = stringValue;
        list.push_back(vb);
    }

    std::vector<uint8_t> varbindsEnc;
    for(const SnmpVarbind &vb : list)
    {
        std::vector<uint8_t> varbind;
        Ber::AppendTLV(varbind, 0x06, EncodeOid(vb.oid));
        switch(vb.valueType)
        {
        case kInteger:
        case kTimeTicks:
        case kCounter32:
        case kGauge32:
            Ber::AppendIntTag(varbind, vb.valueType, vb.intValue);
            break;
        case kOctetString:
            Ber::AppendTLV(varbind, kOctetString,
                      std::vector<uint8_t>(vb.stringValue.begin(),
                                           vb.stringValue.end()));
            break;
        case kOid:
            Ber::AppendTLV(varbind, kOid, EncodeOid(vb.oidValue));
            break;
        default:
            Ber::AppendTLV(varbind, kNull, {});
            break;
        }
        Ber::AppendTLV(varbindsEnc, 0x30, varbind);
    }

    std::vector<uint8_t> pduBody;
    Ber::AppendInt(pduBody, requestId);
    Ber::AppendInt(pduBody, errorStatus);
    Ber::AppendInt(pduBody, errorIndex);
    Ber::AppendTLV(pduBody, 0x30, varbindsEnc);

    std::vector<uint8_t> out;
    Ber::AppendTLV(out, pduType, pduBody);
    return out;
}

std::vector<uint8_t> SnmpMessage::ToBytes() const
{
    std::vector<uint8_t> body;
    Ber::AppendInt(body, version);
    Ber::AppendTLV(body, kOctetString,
              std::vector<uint8_t>(community.begin(), community.end()));
    std::vector<uint8_t> pdu = PduToBytes();
    body.insert(body.end(), pdu.begin(), pdu.end());

    std::vector<uint8_t> out;
    Ber::AppendTLV(out, 0x30, body);
    return out;
}

bool SnmpMessage::TryFromBytes(const std::vector<uint8_t> &buf, SnmpMessage &out)
{
    std::size_t off = 0, start = 0, len = 0;
    if(!Ber::ReadTLV(buf, off, 0x30, start, len))
        return false;
    std::size_t end = start + len;
    std::size_t cur = start;

    int32_t version = 0;
    if(!Ber::ReadTLV(buf, cur, kInteger, start, len) ||
       !Ber::ReadInt(buf, start, len, version))
        return false;
    if(!Ber::ReadTLV(buf, cur, kOctetString, start, len))
        return false;
    std::string community(buf.begin() + std::ptrdiff_t(start),
                          buf.begin() + std::ptrdiff_t(start + len));
    if(cur >= end ||
       (buf[cur] != kGetRequest && buf[cur] != kGetNextRequest &&
        buf[cur] != kGetResponse && buf[cur] != kSetRequest &&
        buf[cur] != kInform && buf[cur] != kTrapV2))
        return false;
    uint8_t pduType = buf[cur++];
    if(!Ber::ReadLength(buf, cur, len) || cur + len > end)
        return false;
    std::size_t pduEnd = cur + len;

    int32_t requestId = 0, errorStatus = 0, errorIndex = 0;
    if(!Ber::ReadTLV(buf, cur, kInteger, start, len) ||
       !Ber::ReadInt(buf, start, len, requestId))
        return false;
    if(!Ber::ReadTLV(buf, cur, kInteger, start, len) ||
       !Ber::ReadInt(buf, start, len, errorStatus))
        return false;
    if(!Ber::ReadTLV(buf, cur, kInteger, start, len) ||
       !Ber::ReadInt(buf, start, len, errorIndex))
        return false;

    std::size_t listStart = 0, listLen = 0;
    if(!Ber::ReadTLV(buf, cur, 0x30, listStart, listLen))
        return false;
    std::size_t listEnd = listStart + listLen;
    std::size_t listCur = listStart;

    std::vector<SnmpVarbind> parsed;
    while(listCur < listEnd)
    {
        std::size_t vbStart = 0, vbLen = 0;
        if(!Ber::ReadTLV(buf, listCur, 0x30, vbStart, vbLen))
            return false;
        std::size_t vbEnd = vbStart + vbLen;
        std::size_t vbCur = vbStart;

        std::size_t oidStart = 0, oidLen = 0;
        if(!Ber::ReadTLV(buf, vbCur, 0x06, oidStart, oidLen))
            return false;
        SnmpVarbind vb;
        if(!DecodeOid(buf, oidStart, oidLen, vb.oid))
            return false;

        if(vbCur >= vbEnd)
            return false;
        vb.valueType = buf[vbCur];
        std::size_t valueStart = 0, valueLen = 0;
        switch(vb.valueType)
        {
        case kNull:
            if(!Ber::ReadTLV(buf, vbCur, kNull, valueStart, valueLen))
                return false;
            break;
        case kInteger:
        case kTimeTicks:
        case kCounter32:
        case kGauge32:
            if(!Ber::ReadTLV(buf, vbCur, vb.valueType, valueStart, valueLen))
                return false;
            if(!Ber::ReadInt(buf, valueStart, valueLen, vb.intValue))
                return false;
            break;
        case kOctetString:
            if(!Ber::ReadTLV(buf, vbCur, kOctetString, valueStart, valueLen))
                return false;
            vb.stringValue.assign(
                buf.begin() + std::ptrdiff_t(valueStart),
                buf.begin() + std::ptrdiff_t(valueStart + valueLen));
            break;
        case kOid:
            if(!Ber::ReadTLV(buf, vbCur, kOid, valueStart, valueLen))
                return false;
            if(!DecodeOid(buf, valueStart, valueLen, vb.oidValue))
                return false;
            break;
        default:
            return false;
        }
        if(vbCur > vbEnd || listCur > listEnd || cur > pduEnd)
            return false;
        parsed.push_back(vb);
    }

    out = SnmpMessage();
    out.version = version;
    out.community = community;
    out.pduType = pduType;
    out.requestId = requestId;
    out.errorStatus = errorStatus;
    out.errorIndex = errorIndex;
    out.varbinds = parsed;
    if(!parsed.empty())
    {
        out.oid = parsed[0].oid;
        out.valueType = parsed[0].valueType;
        out.intValue = parsed[0].intValue;
        out.stringValue = parsed[0].stringValue;
    }
    return true;
}

bool SnmpMessage::PduFromBytes(const std::vector<uint8_t> &buf, SnmpMessage &out)
{
    std::size_t off = 0, start = 0, len = 0;
    if(off >= buf.size())
        return false;
    uint8_t pduType = buf[off++];
    if(!Ber::ReadLength(buf, off, len) || off + len > buf.size())
        return false;
    std::size_t pduEnd = off + len;
    std::size_t cur = off;

    int32_t requestId = 0, errorStatus = 0, errorIndex = 0;
    if(!Ber::ReadTLV(buf, cur, kInteger, start, len) ||
       !Ber::ReadInt(buf, start, len, requestId))
        return false;
    if(!Ber::ReadTLV(buf, cur, kInteger, start, len) ||
       !Ber::ReadInt(buf, start, len, errorStatus))
        return false;
    if(!Ber::ReadTLV(buf, cur, kInteger, start, len) ||
       !Ber::ReadInt(buf, start, len, errorIndex))
        return false;

    std::size_t listStart = 0, listLen = 0;
    if(!Ber::ReadTLV(buf, cur, 0x30, listStart, listLen))
        return false;
    std::size_t listEnd = listStart + listLen;
    std::size_t listCur = listStart;

    std::vector<SnmpVarbind> parsed;
    while(listCur < listEnd)
    {
        std::size_t vbStart = 0, vbLen = 0;
        if(!Ber::ReadTLV(buf, listCur, 0x30, vbStart, vbLen))
            return false;
        std::size_t vbEnd = vbStart + vbLen;
        std::size_t vbCur = vbStart;

        std::size_t oidStart = 0, oidLen = 0;
        if(!Ber::ReadTLV(buf, vbCur, 0x06, oidStart, oidLen))
            return false;
        SnmpVarbind vb;
        if(!DecodeOid(buf, oidStart, oidLen, vb.oid))
            return false;
        if(vbCur >= vbEnd)
            return false;
        vb.valueType = buf[vbCur];
        std::size_t valueStart = 0, valueLen = 0;
        switch(vb.valueType)
        {
        case kNull:
            if(!Ber::ReadTLV(buf, vbCur, kNull, valueStart, valueLen))
                return false;
            break;
        case kInteger:
        case kTimeTicks:
        case kCounter32:
        case kGauge32:
            if(!Ber::ReadTLV(buf, vbCur, vb.valueType, valueStart, valueLen) ||
               !Ber::ReadInt(buf, valueStart, valueLen, vb.intValue))
                return false;
            break;
        case kOctetString:
            if(!Ber::ReadTLV(buf, vbCur, kOctetString, valueStart, valueLen))
                return false;
            vb.stringValue.assign(
                buf.begin() + std::ptrdiff_t(valueStart),
                buf.begin() + std::ptrdiff_t(valueStart + valueLen));
            break;
        case kOid:
            if(!Ber::ReadTLV(buf, vbCur, kOid, valueStart, valueLen) ||
               !DecodeOid(buf, valueStart, valueLen, vb.oidValue))
                return false;
            break;
        default:
            return false;
        }
        if(vbCur > vbEnd || listCur > listEnd || cur > pduEnd)
            return false;
        parsed.push_back(vb);
    }

    out = SnmpMessage();
    out.pduType = pduType;
    out.requestId = requestId;
    out.errorStatus = errorStatus;
    out.errorIndex = errorIndex;
    out.varbinds = parsed;
    if(!parsed.empty())
    {
        out.oid = parsed[0].oid;
        out.valueType = parsed[0].valueType;
        out.intValue = parsed[0].intValue;
        out.stringValue = parsed[0].stringValue;
    }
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
