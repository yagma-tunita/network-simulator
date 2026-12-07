#include "SnmpV3Message.hpp"
#include "Ber.hpp"
#include "Hmac.hpp"
#include "Md5.hpp"
#include "Sha.hpp"
#include "Aes.hpp"
#include <algorithm>

namespace
{
    std::vector<uint8_t> ReadOctets(const std::vector<uint8_t> &buf,
                                    std::size_t start, std::size_t len)
    {
        return std::vector<uint8_t>(
            buf.begin() + std::ptrdiff_t(start),
            buf.begin() + std::ptrdiff_t(start + len));
    }

    bool FindAuthOffset(const std::vector<uint8_t> &buf,
                        std::size_t &authStart, std::size_t &authLen)
    {
        std::size_t off = 0, start = 0, len = 0;
        if(!Ber::ReadTLV(buf, off, 0x30, start, len))
            return false;
        std::size_t cur = start;
        int32_t version = 0;
        if(!Ber::ReadTLV(buf, cur, SnmpMessage::kInteger, start, len) ||
           !Ber::ReadInt(buf, start, len, version, false) || version != 3)
            return false;
        if(!Ber::ReadTLV(buf, cur, 0x30, start, len))
            return false;
        if(!Ber::ReadTLV(buf, cur, SnmpMessage::kOctetString, start, len))
            return false;
        std::size_t secBase = start;
        std::vector<uint8_t> sec = ReadOctets(buf, start, len);

        std::size_t so = 0;
        if(!Ber::ReadTLV(sec, so, 0x30, start, len))
            return false;
        std::size_t scur = start;
        if(!Ber::ReadTLV(sec, scur, SnmpMessage::kOctetString, start, len))
            return false;
        if(!Ber::ReadTLV(sec, scur, SnmpMessage::kInteger, start, len))
            return false;
        if(!Ber::ReadTLV(sec, scur, SnmpMessage::kInteger, start, len))
            return false;
        if(!Ber::ReadTLV(sec, scur, SnmpMessage::kOctetString, start, len))
            return false;
        if(!Ber::ReadTLV(sec, scur, SnmpMessage::kOctetString, authStart, authLen))
            return false;
        authStart += secBase;
        return true;
    }

    std::vector<uint8_t> HashData(const std::vector<uint8_t> &data, bool md5)
    {
        if(md5)
        {
            std::array<uint8_t, 16> h = Md5(data);
            return std::vector<uint8_t>(h.begin(), h.end());
        }
        std::array<uint8_t, 20> h = Sha1(data);
        return std::vector<uint8_t>(h.begin(), h.end());
    }
}

bool SnmpV3Message::LooksLike(const std::vector<uint8_t> &buf)
{
    std::size_t off = 0, start = 0, len = 0;
    if(!Ber::ReadTLV(buf, off, 0x30, start, len))
        return false;
    std::size_t cur = start;
    int32_t version = 0;
    return Ber::ReadTLV(buf, cur, SnmpMessage::kInteger, start, len) &&
           Ber::ReadInt(buf, start, len, version, false) && version == 3;
}

std::vector<uint8_t> SnmpV3Message::LocalizeKey(
    const std::string &password, const std::vector<uint8_t> &engineId,
    bool md5)
{
    if(password.empty())
        return {};

    std::vector<uint8_t> expanded;
    expanded.reserve(1048576);
    std::vector<uint8_t> pw(password.begin(), password.end());
    while(expanded.size() < 1048576)
    {
        std::size_t take = std::min<std::size_t>(
            pw.size(), 1048576 - expanded.size());
        expanded.insert(expanded.end(), pw.begin(),
                        pw.begin() + std::ptrdiff_t(take));
    }
    std::vector<uint8_t> ku = HashData(expanded, md5);

    std::vector<uint8_t> localized = ku;
    localized.insert(localized.end(), engineId.begin(), engineId.end());
    localized.insert(localized.end(), ku.begin(), ku.end());
    return HashData(localized, md5);
}

std::vector<uint8_t> SnmpV3Message::LocalizePrivacyKey(
    const std::string &password, const std::vector<uint8_t> &engineId,
    bool md5)
{
    std::vector<uint8_t> key = LocalizeKey(password, engineId, md5);
    if(key.size() > 16)
        key.resize(16);
    return key;
}

std::vector<uint8_t> SnmpV3Message::ToBytes(
    const std::vector<uint8_t> &authKey, bool md5,
    const std::vector<uint8_t> &privKey) const
{
    std::vector<uint8_t> secBody;
    Ber::AppendTLV(secBody, SnmpMessage::kOctetString, security.engineId);
    Ber::AppendInt(secBody, security.boots);
    Ber::AppendInt(secBody, security.time);
    Ber::AppendTLV(secBody, SnmpMessage::kOctetString,
              std::vector<uint8_t>(security.user.begin(),
                                   security.user.end()));
    std::vector<uint8_t> auth = security.authParams;
    if((flags & kAuthFlag) && auth.size() != 12)
        auth.assign(12, 0);
    Ber::AppendTLV(secBody, SnmpMessage::kOctetString, auth);
    Ber::AppendTLV(secBody, SnmpMessage::kOctetString, security.privParams);

    std::vector<uint8_t> secOctets;
    Ber::AppendTLV(secOctets, 0x30, secBody);

    std::vector<uint8_t> globalBody;
    Ber::AppendInt(globalBody, msgId);
    Ber::AppendInt(globalBody, maxSize);
    Ber::AppendTLV(globalBody, SnmpMessage::kOctetString, { flags });
    Ber::AppendInt(globalBody, securityModel);
    std::vector<uint8_t> global;
    Ber::AppendTLV(global, 0x30, globalBody);

    std::vector<uint8_t> scopedBody;
    Ber::AppendTLV(scopedBody, SnmpMessage::kOctetString, contextEngineId);
    Ber::AppendTLV(scopedBody, SnmpMessage::kOctetString, contextName);
    std::vector<uint8_t> pduBytes = pdu.PduToBytes();
    scopedBody.insert(scopedBody.end(), pduBytes.begin(), pduBytes.end());
    std::vector<uint8_t> scoped;
    Ber::AppendTLV(scoped, 0x30, scopedBody);

    std::vector<uint8_t> body;
    Ber::AppendInt(body, 3);
    body.insert(body.end(), global.begin(), global.end());
    Ber::AppendTLV(body, SnmpMessage::kOctetString, secOctets);
    if((flags & kPrivFlag) && privKey.size() >= 16)
    {
        std::array<uint8_t, 16> key{};
        std::array<uint8_t, 16> iv{};
        for(std::size_t i = 0; i < 16; ++i)
            key[i] = privKey[i];
        uint32_t boots = uint32_t(security.boots);
        uint32_t etime = uint32_t(security.time);
        for(int i = 0; i < 4; ++i)
        {
            iv[i] = uint8_t(boots >> (24 - 8 * i));
            iv[4 + i] = uint8_t(etime >> (24 - 8 * i));
        }
        for(std::size_t i = 0; i < 8; ++i)
            iv[8 + i] = i < security.privParams.size()
                ? security.privParams[i] : 0;
        std::vector<uint8_t> cipher = AesCfbEncrypt(key, iv, scoped);
        Ber::AppendTLV(body, SnmpMessage::kOctetString, cipher);
    }
    else
        body.insert(body.end(), scoped.begin(), scoped.end());

    std::vector<uint8_t> out;
    Ber::AppendTLV(out, 0x30, body);

    if((flags & kAuthFlag) && !authKey.empty())
    {
        std::size_t authStart = 0, authLen = 0;
        if(FindAuthOffset(out, authStart, authLen))
        {
            std::vector<uint8_t> data = out;
            std::fill(data.begin() + std::ptrdiff_t(authStart),
                      data.begin() + std::ptrdiff_t(authStart + authLen), 0);
            std::vector<uint8_t> mac =
                md5 ? HmacMd5(authKey, data) : HmacSha1(authKey, data);
            std::size_t n = std::min<std::size_t>(12, authLen);
            for(std::size_t i = 0; i < n; ++i)
                out[authStart + i] = mac[i];
        }
    }
    return out;
}

bool SnmpV3Message::TryFromBytes(const std::vector<uint8_t> &buf,
                                 SnmpV3Message &out,
                                 const std::vector<uint8_t> &authKey,
                                 bool md5,
                                 const std::vector<uint8_t> &privKey)
{
    std::size_t off = 0, start = 0, len = 0;
    if(!Ber::ReadTLV(buf, off, 0x30, start, len))
        return false;
    std::size_t cur = start;
    int32_t version = 0;
    if(!Ber::ReadTLV(buf, cur, SnmpMessage::kInteger, start, len) ||
       !Ber::ReadInt(buf, start, len, version, false) || version != 3)
        return false;

    std::size_t gStart = 0, gLen = 0;
    if(!Ber::ReadTLV(buf, cur, 0x30, gStart, gLen))
        return false;
    std::size_t gc = gStart;
    int32_t msgId = 0, maxSize = 0, secModel = 0;
    if(!Ber::ReadTLV(buf, gc, SnmpMessage::kInteger, start, len) ||
       !Ber::ReadInt(buf, start, len, msgId, false))
        return false;
    if(!Ber::ReadTLV(buf, gc, SnmpMessage::kInteger, start, len) ||
       !Ber::ReadInt(buf, start, len, maxSize, false))
        return false;
    std::size_t flagStart = 0, flagLen = 0;
    if(!Ber::ReadTLV(buf, gc, SnmpMessage::kOctetString, flagStart, flagLen) ||
       flagLen < 1)
        return false;
    uint8_t flags = buf[flagStart];
    if(!Ber::ReadTLV(buf, gc, SnmpMessage::kInteger, start, len) ||
       !Ber::ReadInt(buf, start, len, secModel, false))
        return false;

    std::size_t secStart = 0, secLen = 0;
    if(!Ber::ReadTLV(buf, cur, SnmpMessage::kOctetString, secStart, secLen))
        return false;
    std::vector<uint8_t> sec = ReadOctets(buf, secStart, secLen);
    std::size_t so = 0;
    if(!Ber::ReadTLV(sec, so, 0x30, start, len))
        return false;
    std::size_t sc = start;
    SnmpV3Security security;
    if(!Ber::ReadTLV(sec, sc, SnmpMessage::kOctetString, start, len))
        return false;
    security.engineId = ReadOctets(sec, start, len);
    if(!Ber::ReadTLV(sec, sc, SnmpMessage::kInteger, start, len) ||
       !Ber::ReadInt(sec, start, len, security.boots, false))
        return false;
    if(!Ber::ReadTLV(sec, sc, SnmpMessage::kInteger, start, len) ||
       !Ber::ReadInt(sec, start, len, security.time, false))
        return false;
    if(!Ber::ReadTLV(sec, sc, SnmpMessage::kOctetString, start, len))
        return false;
    security.user.assign(sec.begin() + std::ptrdiff_t(start),
                         sec.begin() + std::ptrdiff_t(start + len));
    if(!Ber::ReadTLV(sec, sc, SnmpMessage::kOctetString, start, len))
        return false;
    security.authParams = ReadOctets(sec, start, len);
    if(!Ber::ReadTLV(sec, sc, SnmpMessage::kOctetString, start, len))
        return false;
    security.privParams = ReadOctets(sec, start, len);

    if((flags & kPrivFlag) && privKey.size() < 16)
    {
        out = SnmpV3Message();
        out.msgId = msgId;
        out.maxSize = maxSize;
        out.flags = flags;
        out.securityModel = secModel;
        out.security = security;
        return true;
    }

    std::vector<uint8_t> scopedContent;
    if(flags & kPrivFlag)
    {
        if(privKey.size() < 16)
            return false;
        std::size_t cipherStart = 0, cipherLen = 0;
        if(!Ber::ReadTLV(buf, cur, SnmpMessage::kOctetString, cipherStart, cipherLen))
            return false;
        std::vector<uint8_t> cipher = ReadOctets(buf, cipherStart, cipherLen);
        std::array<uint8_t, 16> key{};
        std::array<uint8_t, 16> iv{};
        for(std::size_t i = 0; i < 16; ++i)
            key[i] = privKey[i];
        uint32_t boots = uint32_t(security.boots);
        uint32_t etime = uint32_t(security.time);
        for(int i = 0; i < 4; ++i)
        {
            iv[i] = uint8_t(boots >> (24 - 8 * i));
            iv[4 + i] = uint8_t(etime >> (24 - 8 * i));
        }
        for(std::size_t i = 0; i < 8; ++i)
            iv[8 + i] = i < security.privParams.size()
                ? security.privParams[i] : 0;
        std::vector<uint8_t> plain = AesCfbDecrypt(key, iv, cipher);
        std::size_t po = 0, ps = 0, pl = 0;
        if(!Ber::ReadTLV(plain, po, 0x30, ps, pl))
            return false;
        scopedContent.assign(plain.begin() + std::ptrdiff_t(ps),
                             plain.begin() + std::ptrdiff_t(ps + pl));
    }
    else
    {
        std::size_t scopedStart = 0, scopedLen = 0;
        if(!Ber::ReadTLV(buf, cur, 0x30, scopedStart, scopedLen))
            return false;
        scopedContent.assign(buf.begin() + std::ptrdiff_t(scopedStart),
                             buf.begin() + std::ptrdiff_t(scopedStart + scopedLen));
    }

    std::size_t scc = 0;
    std::size_t scopedEnd = scopedContent.size();
    std::vector<uint8_t> contextEngineId, contextName;
    if(!Ber::ReadTLV(scopedContent, scc, SnmpMessage::kOctetString, start, len))
        return false;
    contextEngineId = ReadOctets(scopedContent, start, len);
    if(!Ber::ReadTLV(scopedContent, scc, SnmpMessage::kOctetString, start, len))
        return false;
    contextName = ReadOctets(scopedContent, start, len);

    SnmpMessage pdu;
    std::vector<uint8_t> pduBytes(
        scopedContent.begin() + std::ptrdiff_t(scc),
        scopedContent.begin() + std::ptrdiff_t(scopedEnd));
    if(!SnmpMessage::PduFromBytes(pduBytes, pdu))
        return false;

    if((flags & kAuthFlag) && !authKey.empty())
    {
        if(security.authParams.empty())
            return false;
        std::size_t authStart = 0, authLen = 0;
        if(!FindAuthOffset(buf, authStart, authLen))
            return false;
        std::vector<uint8_t> data = buf;
        std::fill(data.begin() + std::ptrdiff_t(authStart),
                  data.begin() + std::ptrdiff_t(authStart + authLen), 0);
        std::vector<uint8_t> mac =
            md5 ? HmacMd5(authKey, data) : HmacSha1(authKey, data);
        std::size_t n = std::min<std::size_t>(12, security.authParams.size());
        if(n == 0)
            return false;
        for(std::size_t i = 0; i < n; ++i)
            if(mac[i] != security.authParams[i])
                return false;
    }

    out = SnmpV3Message();
    out.msgId = msgId;
    out.maxSize = maxSize;
    out.flags = flags;
    out.securityModel = secModel;
    out.security = security;
    out.contextEngineId = contextEngineId;
    out.contextName = contextName;
    out.pdu = pdu;
    return true;
}
