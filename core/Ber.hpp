#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace Ber
{
    void AppendLength(std::vector<uint8_t> &out, std::size_t len);
    void AppendTLV(std::vector<uint8_t> &out, uint8_t tag,
                   const std::vector<uint8_t> &value);
    void AppendIntTag(std::vector<uint8_t> &out, uint8_t tag, int32_t v);
    void AppendInt(std::vector<uint8_t> &out, int32_t v);

    bool ReadLength(const std::vector<uint8_t> &buf, std::size_t &off,
                    std::size_t &len);
    bool ReadTLV(const std::vector<uint8_t> &buf, std::size_t &off,
                 uint8_t expected, std::size_t &start, std::size_t &len);
    bool ReadInt(const std::vector<uint8_t> &buf, std::size_t start,
                 std::size_t len, int32_t &out, bool signExtend = true);
}
