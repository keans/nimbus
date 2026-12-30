# 0010. Supported platforms: Linux and macOS

- Status: accepted, amended by [0021](0021-agent-lifecycle.md)
- Date: 2026-12-29

## Context

Interface and route configuration is OS-specific. Supporting every OS up front would slow v1 down.

## Decision

v1 supports **Linux** and **macOS**. OS-specific code lives in `internal/netcfg` behind build tags:

- **Linux:** interface `nimbus0`, configured with netlink (`github.com/vishvananda/netlink`). The address carries the overlay prefix length, so the kernel adds the connected route.
- **macOS:** interface `utunN` (the number is chosen by the kernel). Configured with `ifconfig` (a point-to-point /32) and `route add -inet <prefix> -interface utunN`.

The coordination server is portable Go and runs anywhere.

## Consequences

- Windows (Wintun), FreeBSD and mobile are not supported.
- Adding a platform means adding a `netcfg_<os>.go` file and checking that wireguard-go's TUN works there.
- On macOS the agent shells out to system tools, so it depends on their output and exit codes.
