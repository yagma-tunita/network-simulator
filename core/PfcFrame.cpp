#include "PfcFrame.hpp"

#include "ByteIO.hpp"

namespace Pfc
{
    std::vector<uint8_t> PfcFrame::ToBytes() const
    {
        std::vector<uint8_t> out;
        out.reserve(kPayloadBytes);
        ByteIO::AppendU16(out, kOpcodePfc);
        ByteIO::AppendU16(out, uint16_t(enableVector));
        for(int i = 0; i < 8; ++i)
            ByteIO::AppendU16(out, quanta[i]);
        return out;
    }

    bool PfcFrame::TryFromBytes(const std::vector<uint8_t> &bytes, PfcFrame &out)
    {
        if(bytes.size() < kPayloadBytes)
            return false;
        if(ByteIO::ReadU16(bytes, 0) != kOpcodePfc)
            return false;
        out.enableVector = uint8_t(ByteIO::ReadU16(bytes, 2) & 0xFF);
        for(int i = 0; i < 8; ++i)
            out.quanta[i] = ByteIO::ReadU16(bytes, std::size_t(4 + i * 2));
        return true;
    }
}
