# yanas net 0.2.0 development

This directory is the entry point for the **0.2.0 development** line of yanas net DCN.

- Status: active development
- Source branch: [`0.2.0`](https://github.com/yagma-tunita/yanas-net-dcn/tree/0.2.0)
- Base release: [`v0.1.0-beta`](https://github.com/yagma-tunita/yanas-net-dcn/releases/tag/v0.1.0-beta)
- Current version: `0.2.0` (development)

## Focus of 0.2.0

0.2.0 is a **simulator-foundation** release, not yet the data-center topology
release. The current plan is:

1. Scale and performance: larger topologies, event throughput and bounded memory.
2. Model fidelity: configurable queues/buffers, link rates, drop policies,
   fault injection, and clearer switch/server abstractions.
3. Experiment tooling: typed experiment configuration, topology and traffic
   matrix generators, parameter sweeps, batch scenarios and reproducible reports.
4. Observability: per-flow, queue and link metrics; stable trace/pcap/report
   output.
5. Data-center-specific topologies and protocols (Clos/hypercube/BCube/DCell,
   ECMP, PFC/RoCE/DCQCN) are deferred until the foundation is complete.

## Current progress

- Central command catalog
- Typed experiment spec for devices, ports, links, switch STP options and routes
- Version metadata and Windows installer metadata bumped to 0.2.0
- Existing 0.1.0 protocol surface remains available on the `0.2.0` branch

## Source of truth

The source code for this line is on the
[`0.2.0`](https://github.com/yagma-tunita/yanas-net-dcn/tree/0.2.0) branch.
The frozen 0.1.0 release remains on
[`release/0.1.0`](https://github.com/yagma-tunita/yanas-net-dcn/tree/release/0.1.0)
and tag
[`v0.1.0-beta`](https://github.com/yagma-tunita/yanas-net-dcn/releases/tag/v0.1.0-beta).

See [CHANGELOG.md](https://github.com/yagma-tunita/yanas-net-dcn/blob/0.2.0/CHANGELOG.md)
and [DEVELOPMENT_LOG.md](https://github.com/yagma-tunita/yanas-net-dcn/blob/0.2.0/DEVELOPMENT_LOG.md).
