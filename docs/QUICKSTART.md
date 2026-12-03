# yanas net quick start

This walkthrough gets you from an empty prompt to a working routed lab.

## 1. Open the prompt

```sh
./netsim
```

Useful first commands:

```text
guide list
demo
help
```

## 2. Ping two hosts

```text
guide two-host
show devices
show arp PC1
save lab.yn
```

`guide two-host` resets the scene, creates `PC1` and `PC2`, connects them,
runs a ping, and prints the next-step hint.

## 3. Build an OSPFv3 lab

```text
guide ospf6
show routes6 R1
doctor
```

`guide ospf6` creates two hosts and two routers over IPv6, enables OSPFv3, and
verifies connectivity. `doctor` reports missing addresses, unconnected ports,
and protocol issues.

## 4. Use abbreviations

```text
ls
ll
show routes R1
show ipv6 route R1
show status
help ospf6
```

`?` and `h` open help; `q` quits. Unknown commands suggest the closest match.

## 5. Script the same lab

Lua can build scenes directly:

```lua
lab.ospf6()
run(300)

exec("ping6 PC1 2001:db8:2::2")
run(500)
log("done")
```

Or use the low-level API:

```lua
topo.add_device("PC1", "end")
topo.add_port("PC1", "aa:aa:aa:aa:aa:01", "10.0.0.1/24")
```

See `docs/USER_GUIDE.md` for the full command reference and `examples/` for
runnable scenarios.

## Troubleshooting

- `doctor` for a quick health check
- `help <command>` for usage and an example
- `help <prefix>` to discover commands
- `show status` for a summary
- `state` for a full JSON snapshot
