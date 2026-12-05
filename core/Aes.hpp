#pragma once

#include <array>
#include <cstdint>
#include <vector>

std::array<uint8_t, 16> AesEncryptBlock(
    const std::array<uint8_t, 16> &key,
    const std::array<uint8_t, 16> &block);

std::vector<uint8_t> AesCfbEncrypt(const std::array<uint8_t, 16> &key,
                                   const std::array<uint8_t, 16> &iv,
                                   const std::vector<uint8_t> &data);

std::vector<uint8_t> AesCfbDecrypt(const std::array<uint8_t, 16> &key,
                                   const std::array<uint8_t, 16> &iv,
                                   const std::vector<uint8_t> &data);
