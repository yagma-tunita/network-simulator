#pragma once

#include <cstdint>
#include <string>
#include <vector>

struct SnmpMessage
{
    static constexpr uint8_t kGetRequest = 0xA0;
    static constexpr uint8_t kGetResponse = 0xA2;
    static constexpr uint8_t kNull = 0x05;
    static constexpr uint8_t kInteger = 0x02;
    static constexpr uint8_t kOctetString = 0x04;

    int32_t version = 1;
    std::string community;
    uint8_t pduType = kGetRequest;
    int32_t requestId = 0;
    int32_t errorStatus = 0;
    int32_t errorIndex = 0;
    std::vector<uint32_t> oid;
    uint8_t valueType = kNull;
    int32_t intValue = 0;
    std::string stringValue;

    std::vector<uint8_t> ToBytes() const;
    static bool TryFromBytes(const std::vector<uint8_t> &buf, SnmpMessage &out);
    bool operator==(const SnmpMessage &o) const;

    static bool ParseOid(const std::string &text, std::vector<uint32_t> &oid);
    static std::string OidString(const std::vector<uint32_t> &oid);
};
