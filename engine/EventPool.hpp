#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <new>
#include <vector>

// Slab allocator for fixed-size simulation objects (event objects today).
// Allocations bump through 256-slot slabs; released slots go on an intrusive
// free list and are handed out again, so a steady-state simulation performs no
// heap allocation per object. Requests larger than the slot size are refused
// (Allocate returns nullptr) so the caller can keep using a dedicated
// unique_ptr for the rare big objects.
class EventPool
{
public:
    explicit EventPool(std::size_t slotBytes = 128, std::size_t slabSlots = 256)
        : slotBytes(slotBytes < sizeof(void *) ? sizeof(void *) : slotBytes),
          slabSlots(slabSlots < 1 ? 1 : slabSlots)
    {
    }

    EventPool(const EventPool &) = delete;
    EventPool &operator=(const EventPool &) = delete;

    void *Allocate(std::size_t bytes)
    {
        if(bytes > slotBytes)
            return nullptr;
        ++live;
        if(!freeList.empty())
        {
            void *p = freeList.back();
            freeList.pop_back();
            return p;
        }
        if(slabs.empty() || bump >= slabSlots)
            AddSlab();
        std::byte *base = slabs.back().get();
        void *p = base + bump * slotBytes;
        ++bump;
        return p;
    }

    void Release(void *p)
    {
        if(!p)
            return;
        if(live > 0)
            --live;
        freeList.push_back(p);
    }

    std::size_t Live() const { return live; }
    std::size_t SlabCount() const { return slabs.size(); }
    std::size_t FreeCount() const { return freeList.size(); }
    std::size_t SlotBytes() const { return slotBytes; }

    void Reset()
    {
        slabs.clear();
        freeList.clear();
        bump = 0;
        live = 0;
    }

private:
    void AddSlab()
    {
        slabs.push_back(std::make_unique<std::byte[]>(slotBytes * slabSlots));
        bump = 0;
    }

    std::size_t slotBytes = 128;
    std::size_t slabSlots = 256;
    std::size_t bump = 0;
    std::size_t live = 0;
    std::vector<std::unique_ptr<std::byte[]>> slabs;
    std::vector<void *> freeList;
};
