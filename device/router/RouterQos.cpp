#include "../Router.hpp"
#include "../Port.hpp"
#include "../../engine/Clock.hpp"
#include "../../engine/Event.hpp"
#include "../../engine/Scheduler.hpp"
#include <memory>

namespace
{
    struct QosEvent : Event
    {
        Router *router;
        uint64_t gen;

        QosEvent(Router *r, uint64_t g) : router(r), gen(g) {}

        void Execute(Engine &) override { router->QosTick(gen); }
        const char *Name() const override { return "qos-shape"; }
    };
}

void Router::StartQos()
{
    if(qosEventPending || qosQueues.empty() || !scheduler)
        return;
    ++qosGen;
    qosEventPending = true;
    scheduler->ScheduleAfter(1,
        std::make_unique<QosEvent>(this, qosGen));
}

void Router::QosTick(uint64_t gen)
{
    if(gen != qosGen)
        return;
    qosEventPending = false;

    for(auto it = qosQueues.begin(); it != qosQueues.end();)
    {
        Port *port = it->first;
        std::deque<FramePtr> &queue = it->second;
        uint32_t sent = 0;
        while(!queue.empty() && sent < port->qosShapePps)
        {
            port->Send(queue.front());
            queue.pop_front();
            ++sent;
        }
        if(queue.empty())
            it = qosQueues.erase(it);
        else
            ++it;
    }

    if(!qosQueues.empty())
    {
        ++qosGen;
        qosEventPending = true;
        if(scheduler)
            scheduler->ScheduleAfter(1,
                std::make_unique<QosEvent>(this, qosGen));
    }
}

void Router::SendEgress(Port *egress, FramePtr frame)
{
    if(!egress)
        return;
    if(egress->qosShapePps == 0)
    {
        egress->Send(std::move(frame));
        return;
    }

    std::deque<FramePtr> &queue = qosQueues[egress];
    if(queue.size() >= 1024)
    {
        ++egress->qosShapeDrops;
        egress->CountDrop(DropReason::Qos);
        return;
    }
    queue.push_back(std::move(frame));
    StartQos();
}
