# Examples

Runnable engineering scenarios and templates. From the
project root (after `make`, or with `ysn.exe` on Windows):

```sh
./ysn -q examples/01_two_hosts.txt
./ysn -q examples/04_stp.txt
./ysn examples/05_lua.lua
./ysn examples/06_scene.yn
```

| File | Shows |
|------|-------|
| `01_two_hosts.txt` | a direct link, automatic ARP, and an ICMP ping |
| `02_switch_vlan.txt` | two hosts in the same VLAN behind a MAC-learning switch |
| `03_router.txt` | cross-subnet ping through a router with default gateways |
| `04_stp.txt` | a redundant triangle converging with spanning tree |
| `05_lua.lua` | scripting a loop with Lua (`exec` / `run` / `log`) |
| `06_scene.yn` | a JSON scene file (devices, ports, links, layout) |
| `07_traceroute.txt` | traceroute across a router, plus `ports` / `routes` |
| `08_udp.txt` | a UDP echo service and a `udp-send` round trip |

See `docs/USER_GUIDE.md` for a walkthrough and the top-level README for the full
command reference.
