#pragma once

#include <cstdint>
#include <vector>

namespace Pfc
{
    static constexpr uint16_t kEtherType = 0x8808;
    static constexpr uint16_t kOpcodePfc = 0x0101;
    static constexpr std::size_t kPayloadBytes = 20;

    struct PfcFrame
    {
        uint8_t enableVector = 0;
        uint16_t quanta[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };

        std::vector<uint8_t> ToBytes() const;
        static bool TryFromBytes(const std::vector<uint8_t> &bytes, PfcFrame &out);
    };
}
