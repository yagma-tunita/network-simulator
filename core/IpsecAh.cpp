#include "IpsecAh.hpp"
#include "Hmac.hpp"
#include <algorithm>

namespace
{
    void AppendU32(std::vector<uint8_t> &out, uint32_t v)
    {
        out.push_back(uint8_t(v >> 24));
        out.push_back(uint8_t(v >> 16));
        out.push_back(uint8_t(v >> 8));
        out.push_back(uint8_t(v));
    }

    uint32_t ReadU32(const std::vector<uint8_t> &buf, std::size_t off)
    {
        return (uint32_t(buf[off]) << 24) | (uint32_t(buf[off + 1]) << 16) |
               (uint32_t(buf[off + 2]) << 8) | uint32_t(buf[off + 3]);
    }

    std::vector<uint8_t> IcvInput(const Ipv6 &src, const Ipv6 &dst,
                                  const std::vector<uint8_t> &ah,
                                  const std::vector<uint8_t> &payload)
    {
        std::vector<uint8_t> data;
        data.reserve(40 + ah.size() + payload.size());
        data.insert(data.end(), src.bytes.begin(), src.bytes.end());
        data.insert(data.end(), dst.bytes.begin(), dst.bytes.end());
        AppendU32(data, uint32_t(payload.size()));
        data.push_back(0);
        data.push_back(0);
        data.push_back(0);
        data.push_back(IpsecAh::kNextHeader);
        data.insert(data.end(), ah.begin(), ah.end());
        data.insert(data.end(), payload.begin(), payload.end());
        return data;
    }

    std::vector<uint8_t> ComputeIcv(const std::string &alg,
                                    const std::string &key,
                                    const std::vector<uint8_t> &data)
    {
        std::vector<uint8_t> k(key.begin(), key.end());
        if(alg == "md5")
            return HmacMd5(k, data);
        if(alg == "sha256")
            return HmacSha256(k, data);
        return HmacSha1(k, data);
    }
}

std::size_t IpsecAh::IcvLength(const std::string &alg)
{
    if(alg == "md5" || alg == "sha1")
        return 12;
    if(alg == "sha256")
        return 16;
    return 0;
}

std::vector<uint8_t> IpsecAh::ToBytes(const Ipv6 &src, const Ipv6 &dst,
                                      const std::string &alg,
                                      const std::string &key) const
{
    std::size_t icvLen = IcvLength(alg);
    std::vector<uint8_t> ah;
    ah.push_back(nextHeader);
    ah.push_back(0);
    ah.push_back(0);
    ah.push_back(0);
    AppendU32(ah, spi);
    AppendU32(ah, seq);
    ah.insert(ah.end(), icvLen, 0);
    ah[1] = uint8_t(ah.size() / 4 - 2);

    std::vector<uint8_t> data = IcvInput(src, dst, ah, payload);
    std::vector<uint8_t> mac = ComputeIcv(alg, key, data);
    for(std::size_t i = 0; i < icvLen; ++i)
        ah[12 + i] = mac[i];

    ah.insert(ah.end(), payload.begin(), payload.end());
    return ah;
}

bool IpsecAh::TryFromBytes(const std::vector<uint8_t> &buf,
                           const Ipv6 &src, const Ipv6 &dst,
                           const std::string &alg, const std::string &key,
                           IpsecAh &out)
{
    if(buf.size() < 12)
        return false;
    std::size_t icvLen = IcvLength(alg);
    std::size_t total = (std::size_t(buf[1]) + 2) * 4;
    if(total < 12 + icvLen || total > buf.size())
        return false;
    if(buf.size() < total)
        return false;

    IpsecAh ah;
    ah.nextHeader = buf[0];
    ah.spi = ReadU32(buf, 4);
    ah.seq = ReadU32(buf, 8);

    std::vector<uint8_t> header(buf.begin(),
                                buf.begin() + std::ptrdiff_t(total));
    std::vector<uint8_t> received(buf.begin() + 12,
                                  buf.begin() + std::ptrdiff_t(12 + icvLen));
    for(std::size_t i = 0; i < icvLen; ++i)
        header[12 + i] = 0;
    std::vector<uint8_t> payload(buf.begin() + std::ptrdiff_t(total),
                                 buf.end());

    std::vector<uint8_t> data = IcvInput(src, dst, header, payload);
    std::vector<uint8_t> mac = ComputeIcv(alg, key, data);
    for(std::size_t i = 0; i < icvLen; ++i)
        if(mac[i] != received[i])
            return false;

    ah.payload = payload;
    out = ah;
    return true;
}
