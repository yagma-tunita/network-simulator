#pragma once

#include "SnmpMessage.hpp"
#include <cstdint>
#include <string>
#include <vector>

struct SnmpV3Security
{
    std::vector<uint8_t> engineId;
    int32_t boots = 0;
    int32_t time = 0;
    std::string user;
    std::vector<uint8_t> authParams;
    std::vector<uint8_t> privParams;
};

struct SnmpV3Message
{
    static constexpr uint8_t kAuthFlag = 0x01;
    static constexpr uint8_t kPrivFlag = 0x02;
    static constexpr uint8_t kReport = 0xA8;
    static constexpr int32_t kSecurityModelUsm = 3;

    int32_t msgId = 0;
    int32_t maxSize = 65507;
    uint8_t flags = 0;
    int32_t securityModel = kSecurityModelUsm;
    SnmpV3Security security;
    std::vector<uint8_t> contextEngineId;
    std::vector<uint8_t> contextName;
    SnmpMessage pdu;

    std::vector<uint8_t> ToBytes(const std::vector<uint8_t> &authKey = {},
                                 bool md5 = false,
                                 const std::vector<uint8_t> &privKey = {}) const;
    static bool TryFromBytes(const std::vector<uint8_t> &buf,
                             SnmpV3Message &out,
                             const std::vector<uint8_t> &authKey = {},
                             bool md5 = false,
                             const std::vector<uint8_t> &privKey = {});

    static bool LooksLike(const std::vector<uint8_t> &buf);

    static std::vector<uint8_t> LocalizeKey(const std::string &password,
                                            const std::vector<uint8_t> &engineId,
                                            bool md5);
    static std::vector<uint8_t> LocalizePrivacyKey(
        const std::string &password, const std::vector<uint8_t> &engineId,
        bool md5);
};
