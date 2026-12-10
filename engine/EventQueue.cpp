#include "EventQueue.hpp"
#include <utility>

bool EventCompare::operator()(const std::unique_ptr<Event> &a, const std::unique_ptr<Event> &b) const
{
    if (a->time != b->time)
        return a->time > b->time;
    return a->seq > b->seq;
}

void EventQueue::SiftUp(std::size_t i)
{
    while(i > 0)
    {
        std::size_t parent = (i - 1) / 2;
        if(!less(heap[parent], heap[i]))
            break;
        std::swap(heap[parent], heap[i]);
        i = parent;
    }
}

void EventQueue::SiftDown(std::size_t i)
{
    while(true)
    {
        std::size_t left = i * 2 + 1;
        std::size_t right = left + 1;
        std::size_t best = i;
        if(left < heap.size() && less(heap[best], heap[left]))
            best = left;
        if(right < heap.size() && less(heap[best], heap[right]))
            best = right;
        if(best == i)
            break;
        std::swap(heap[i], heap[best]);
        i = best;
    }
}

void EventQueue::Push(std::unique_ptr<Event> ev)
{
    heap.push_back(std::move(ev));
    SiftUp(heap.size() - 1);
}

std::unique_ptr<Event> EventQueue::Pop()
{
    if(heap.empty())
        return nullptr;

    std::unique_ptr<Event> ev = std::move(heap.front());
    std::unique_ptr<Event> last = std::move(heap.back());
    heap.pop_back();
    if(!heap.empty())
    {
        heap.front() = std::move(last);
        SiftDown(0);
    }
    return ev;
}

const Event *EventQueue::Top() const
{
    if(heap.empty())
        return nullptr;
    return heap.front().get();
}

void EventQueue::Clear()
{
    heap.clear();
}

bool EventQueue::Empty() const { return heap.empty(); }
std::size_t EventQueue::Size() const { return heap.size(); }
void EventQueue::Reserve(std::size_t n) { heap.reserve(n); }
