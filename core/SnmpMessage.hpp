#pragma once

#include <cstdint>
#include <string>
#include <vector>

struct SnmpVarbind
{
    std::vector<uint32_t> oid;
    uint8_t valueType = 0x05;
    int32_t intValue = 0;
    std::string stringValue;
    std::vector<uint32_t> oidValue;

    bool operator==(const SnmpVarbind &o) const
    {
        return oid == o.oid && valueType == o.valueType &&
               intValue == o.intValue && stringValue == o.stringValue &&
               oidValue == o.oidValue;
    }
};

struct SnmpMessage
{
    static constexpr uint8_t kGetRequest = 0xA0;
    static constexpr uint8_t kGetNextRequest = 0xA1;
    static constexpr uint8_t kGetResponse = 0xA2;
    static constexpr uint8_t kSetRequest = 0xA3;
    static constexpr uint8_t kTrapV1 = 0xA4;
    static constexpr uint8_t kGetBulk = 0xA5;
    static constexpr uint8_t kInform = 0xA6;
    static constexpr uint8_t kTrapV2 = 0xA7;
    static constexpr uint8_t kNull = 0x05;
    static constexpr uint8_t kInteger = 0x02;
    static constexpr uint8_t kOctetString = 0x04;
    static constexpr uint8_t kOid = 0x06;
    static constexpr uint8_t kTimeTicks = 0x43;
    static constexpr uint8_t kCounter32 = 0x41;
    static constexpr uint8_t kGauge32 = 0x42;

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
    std::vector<SnmpVarbind> varbinds;

    std::vector<uint8_t> ToBytes() const;
    std::vector<uint8_t> PduToBytes() const;
    static bool TryFromBytes(const std::vector<uint8_t> &buf, SnmpMessage &out);
    static bool PduFromBytes(const std::vector<uint8_t> &buf, SnmpMessage &out);
    bool operator==(const SnmpMessage &o) const;

    static bool ParseOid(const std::string &text, std::vector<uint32_t> &oid);
    static std::string OidString(const std::vector<uint32_t> &oid);
};
