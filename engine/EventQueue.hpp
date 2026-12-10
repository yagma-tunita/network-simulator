#pragma once

#include <memory>
#include <vector>
#include <cstddef>
#include "Event.hpp"

struct EventCompare
{
    bool operator()(const std::unique_ptr<Event> &a, const std::unique_ptr<Event> &b) const;
};

struct EventQueue
{
    std::vector<std::unique_ptr<Event>> heap;

    void Push(std::unique_ptr<Event> ev);
    std::unique_ptr<Event> Pop();
    const Event *Top() const;
    void Clear();
    bool Empty() const;
    std::size_t Size() const;
    void Reserve(std::size_t n);

private:
    EventCompare less;
    void SiftUp(std::size_t i);
    void SiftDown(std::size_t i);
};
