#pragma once

#include <cstdint>
#include <cstddef>
#include <string>

constexpr uint64_t kNano = 1;
constexpr uint64_t kMicro = 1000;
constexpr uint64_t kMilli = 1000000;
constexpr uint64_t kSecond = 1000000000ull;

constexpr uint64_t Nanos(uint64_t n) { return n * kNano; }
constexpr uint64_t Micros(uint64_t n) { return n * kMicro; }
constexpr uint64_t Millis(uint64_t n) { return n * kMilli; }
constexpr uint64_t Seconds(uint64_t n) { return n * kSecond; }

inline bool DurationSuffixScale(const std::string &text, std::size_t from, uint64_t &scale)
{
    std::string suffix = text.substr(from);
    if(suffix == "ns")
        scale = kNano;
    else if(suffix == "us")
        scale = kMicro;
    else if(suffix == "ms")
        scale = kMilli;
    else if(suffix == "s")
        scale = kSecond;
    else
        return false;
    return true;
}

inline bool ParseUnsignedDigits(const std::string &text, std::size_t &digits, uint64_t &value)
{
    digits = 0;
    value = 0;
    while(digits < text.size() && text[digits] >= '0' && text[digits] <= '9')
    {
        uint64_t digit = uint64_t(text[digits] - '0');
        if(value > (1000000000000000000ull - digit) / 10)
            return false;
        value = value * 10 + digit;
        ++digits;
    }
    return digits > 0;
}

inline bool ParseDuration(const std::string &text, uint64_t &outNs)
{
    if(text.empty())
        return false;
    std::size_t digits = 0;
    uint64_t value = 0;
    if(!ParseUnsignedDigits(text, digits, value))
        return false;
    uint64_t scale = kNano;
    if(digits < text.size() && !DurationSuffixScale(text, digits, scale))
        return false;
    outNs = value * scale;
    return true;
}

inline bool ParseSecondsOrSuffixed(const std::string &text, uint64_t &outNs)
{
    if(text.empty())
        return false;
    std::size_t digits = 0;
    uint64_t value = 0;
    if(!ParseUnsignedDigits(text, digits, value))
        return false;
    uint64_t scale = kSecond;
    if(digits < text.size() && !DurationSuffixScale(text, digits, scale))
        return false;
    outNs = value * scale;
    return true;
}

inline std::string FormatFraction(uint64_t scaled, const char *unit)
{
    uint64_t whole = scaled / 1000;
    uint64_t frac = scaled % 1000;
    std::string out = std::to_string(whole);
    if(frac != 0)
    {
        char buf[4] = { '.', char('0' + (frac / 100) % 10),
                        char('0' + (frac / 10) % 10), char('0' + frac % 10) };
        std::size_t len = 4;
        while(len > 2 && buf[len - 1] == '0')
            --len;
        out.append(buf, len);
    }
    out += unit;
    return out;
}

inline std::string FormatDuration(uint64_t ns)
{
    if(ns < kMicro)
        return std::to_string(ns) + "ns";
    if(ns < kMilli)
        return FormatFraction(ns, "us");
    if(ns < kSecond)
        return FormatFraction(ns / 1000, "ms");
    return FormatFraction(ns / 1000000, "s");
}
