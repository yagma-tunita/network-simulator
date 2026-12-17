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
    scheduler->ScheduleAfter(Seconds(1),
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
        QosQueue &queue = it->second;
        uint32_t sent = 0;
        while(!queue.high.empty() && sent < port->qos.shapePps)
        {
            port->Send(queue.high.front());
            queue.high.pop_front();
            ++sent;
        }
        while(!queue.low.empty() && sent < port->qos.shapePps)
        {
            port->Send(queue.low.front());
            queue.low.pop_front();
            ++sent;
        }
        if(queue.high.empty() && queue.low.empty())
            it = qosQueues.erase(it);
        else
            ++it;
    }

    if(!qosQueues.empty())
    {
        ++qosGen;
        qosEventPending = true;
        if(scheduler)
            scheduler->ScheduleAfter(Seconds(1),
                std::make_unique<QosEvent>(this, qosGen));
    }
}

void Router::SendEgress(Port *egress, FramePtr frame, uint8_t dscp)
{
    if(!egress)
        return;
    if(egress->qos.shapePps == 0)
    {
        egress->Send(frame);
        return;
    }

    QosQueue &queue = qosQueues[egress];
    bool high = egress->qos.high.find(dscp) != egress->qos.high.end();
    std::deque<FramePtr> &target = high ? queue.high : queue.low;
    if(queue.high.size() + queue.low.size() >= 1024)
    {
        ++egress->qos.shapeDrops;
        egress->CountDrop(DropReason::Qos);
        return;
    }
    target.push_back(std::move(frame));
    StartQos();
}
