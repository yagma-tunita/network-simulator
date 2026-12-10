# Why yanas net

`ysn` is a deterministic, offline network simulator for terminal and CI use. It
focuses on repeatable protocol experiments rather than GUI topology drawing or
live device interoperation.

## Best fit

- Network training and self-study with reproducible labs
- Air-gapped or restricted environments with no external services
- CI regression tests for routing, switching, multicast, TCP, and security behavior
- Protocol demonstrations for OSPF/OSPFv3, BGP/MP-BGP, PIM-SM, VRRP, SNMPv3, IPsec
- Teaching materials that need text scenes under version control

## Differentiators

- Deterministic event engine: same scene and seed produce the same result,
  with `--digest`/`--expect-digest` for cross-platform golden tests and
  `--trace` for deterministic event-order traces
- Plain-text `.txt` scenarios and JSON `.yn` scenes are diffable and reviewable
- Terminal-only: no GUI, browser, container runtime, or packet capture daemon
- Broad protocol surface in one binary, including PIM-SM IPv4/IPv6 and TCP PLPMTUD
- Offline pcap corpus and analyzer for transport regression tests
- Lua scripting with a restricted sandbox and direct topology APIs
- Make and CMake builds; Linux, Windows, macOS CI; Docker image and GitHub Action

## What it is not

- Not a replacement for device-image emulators (GNS3/EVE-NG/CML)
- Not a live-wire protocol interoperability test tool
- Not a GUI topology editor
- Not a production router or firewall

## Typical comparison

| Need | yanas net | GUI emulators | Live lab hardware |
|---|---|---|---|
| Offline deterministic regression | Strong | Varies | Hard to reproduce |
| Text-diffable scenarios | Yes | Usually no | No |
| Real vendor CLI/images | No | Yes | Yes |
| GUI topology editing | No | Yes | No |
| CI-friendly single binary | Yes | Usually heavy | No |
| Wire-level interop | No | Partial | Yes |

## Commercial support fit

Organizations usually need help with: scenario packs for training, CI integration,
custom protocol labs, regression baselines, and priority fixes. See `SUPPORT.md`.
