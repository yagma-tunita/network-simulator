#pragma once

#include <cstdint>
#include <random>
#include "../core/EthernetFrame.hpp"
#include "../core/TimeUnits.hpp"

struct Port;
struct Scheduler;

struct Link
{
    Port *A = nullptr;
    Port *B = nullptr;
    Scheduler *scheduler = nullptr;
    uint64_t delay = Seconds(1);
    bool enabled = true;

    double lossPct = 0.0;
    double dupPct = 0.0;
    uint64_t jitter = 0;
    uint16_t mtu = 1500;
    uint16_t ipIdCounter = 1;
    uint64_t rateBps = 10000000000ull;
    uint64_t busyUntil[2] = { 0, 0 };
    uint64_t busyTicks[2] = { 0, 0 };
    uint64_t frames[2] = { 0, 0 };
    uint64_t bytes[2] = { 0, 0 };
    uint64_t drops[2] = { 0, 0 };
    double ber = 0.0;
    std::mt19937 rng{ 0x5eed1234u };

    void SetScheduler(Scheduler *s);
    void SetDelay(uint64_t d);
    void SetUp(bool up);
    bool IsUp() const { return enabled; }
    void SetBer(double rate);

    void SetLoss(double pct);
    void SetDup(double pct);
    void SetJitter(uint64_t max);
    void SetMtu(uint16_t bytes) { mtu = bytes; }
    void SetRate(uint64_t bps);
    uint64_t SerializationTicks(const EthernetFrame &frame) const;
    uint64_t FreeAt(Port *from) const;
    void ClearImpair();

    void Transmit(Port *from, const FramePtr &frame);
    Port* Other(Port*from) const;
    bool IsConnected() const;
    void Connected(Port *x, Port *y);

    Link() = default;
    Link(Port *A, Port *B);
};
