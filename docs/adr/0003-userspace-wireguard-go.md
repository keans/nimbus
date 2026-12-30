# 0003. Userspace wireguard-go with a TUN device

- Status: accepted
- Date: 2026-12-29

## Context

There are two ways to run WireGuard:

- **The kernel implementation,** configured through `wgctrl`. It is fast, but it exists only on Linux, and it hides the UDP socket from us.
- **The userspace implementation** `golang.zx2c4.com/wireguard` (wireguard-go), embedded in our process on top of a TUN device. It runs on Linux and macOS alike, and it gives us full control of the socket, which future NAT traversal ([0009](0009-no-nat-traversal-v1.md)) needs.

## Decision

We will embed **wireguard-go**:

- The agent creates a TUN interface with `tun.CreateTUN` (`nimbus0` on Linux, `utunN` on macOS).
- It runs `device.NewDevice` on top of it with the default UDP bind.
- It configures the device with the UAPI text protocol (`IpcSet`/`IpcGet`).

The wrapper lives in `internal/wg`.

## Consequences

- One code path for both platforms, and no dependency on a kernel module.
- Throughput is lower than kernel WireGuard. That is acceptable for v1, and a kernel backend can be added later behind the same `Configurer` interface.
- The agent must run as root (or with `CAP_NET_ADMIN`) to create the TUN device.
- The tunnel lives exactly as long as the agent process.
