#pragma once

#include "../core/Mac.hpp"
#include <cstdint>
#include <cstddef>
#include <vector>

struct StpBpdu
{
    static constexpr uint16_t kProtocolId = 0x0000;
    static constexpr uint8_t  kVersion = 0x00;
    static constexpr uint8_t  kRstpVersion = 0x02;
    static constexpr uint8_t  kConfig = 0x00;
    static constexpr std::size_t kSize = 35;

    static constexpr uint8_t kFlagTc = 0x01;
    static constexpr uint8_t kFlagProposal = 0x02;
    static constexpr uint8_t kFlagRoleMask = 0x0C;
    static constexpr uint8_t kFlagLearning = 0x10;
    static constexpr uint8_t kFlagForwarding = 0x20;
    static constexpr uint8_t kFlagAgreement = 0x40;
    static constexpr uint8_t kFlagTca = 0x80;

    static constexpr uint8_t kRoleUnknown = 0;
    static constexpr uint8_t kRoleAlternate = 1;
    static constexpr uint8_t kRoleRoot = 2;
    static constexpr uint8_t kRoleDesignated = 3;

    uint8_t version = kVersion;
    uint8_t flags = 0;
    uint16_t rootPriority = 0;
    Mac rootMac;
    uint32_t rootPathCost = 0;
    uint16_t bridgePriority = 0;
    Mac bridgeMac;
    uint16_t portId = 0;
    uint16_t messageAge = 0;
    uint16_t maxAge = 20;
    uint16_t helloTime = 2;
    uint16_t forwardDelay = 15;

    bool operator==(const StpBpdu &o) const;

    std::vector<uint8_t> ToBytes() const;
    static bool TryFromBytes(const std::vector<uint8_t> &buf, StpBpdu &out);
    static Mac Multicast();
};
