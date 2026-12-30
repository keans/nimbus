# 0053. A free listen port for nodes behind a shared NAT

- Status: accepted
- Date: 2026-12-30

## Context

Nodes behind one NAT share its public address. Most NATs, Linux
MASQUERADE among them, keep a socket's source port as the public port
while it is free. A second node behind the same NAT with the same listen
port cannot have it. The NAT then picks another port, and chooses it again
for every destination where the first node holds the port already: the
server's STUN port, and each peer the two have in common. To its peers the
second node looks like one behind a symmetric NAT. The port it learns with
STUN is not the one they would reach, so direct connections fail, and it
falls back to the relay ([ADR-0027](0027-relay.md)) or, without one, is not
reached at all.

[ADR-0026](0026-nat-traversal.md) left this to the user: nodes behind the
same NAT should use different `--listen-port`s. Few users know that two of
their machines share a NAT, or that it matters. The e2e test set a port by
hand for its second node behind the same router.

The agent cannot detect the collision alone: a NAT may rewrite ports for
other reasons, and a rewritten STUN port is fine as long as the NAT keeps
it for every destination. The server can: it sees every node's public
address and the local endpoint each one reports behind it
([ADR-0026](0026-nat-traversal.md)).

## Decision

We will have the server suggest a free port and the agent move to it.

- **Server.** On every registration, the server looks for an older node
  (joined earlier; the node id breaks a tie) with the same public endpoint
  address, a different local address and the same port in its local
  endpoint. If it finds one, the registration response carries
  `listen_port`: the next port above the node's own that no node behind
  that public address uses in its local endpoint, at most 1000 above. The
  older node keeps its port, so only one of the two moves, and nodes not
  behind a NAT (no local endpoint) are never asked.
- **Agent.** After a registration with `listen_port`, the agent rebinds
  WireGuard to it (wireguard-go's `listen_port` UAPI key), discovers its
  public endpoint from the new socket, registers again and remembers the
  port in its settings ([ADR-0021](0021-agent-lifecycle.md)). This happens
  at the first registration of a start, before the interface is up, and
  after the re-registrations that follow a change of the node's network
  ([ADR-0028](0028-roaming.md)), when it may have moved behind a shared NAT.
  `service install` takes the suggestion into the settings for the service.
- **A port the user chose is kept.** `--listen-port`, `NIMBUS_LISTEN_PORT` or
  the config file's `listen-port` given for this start fix the port: the
  agent logs once that another node behind the same NAT uses it and which
  port would be free. A port remembered from an earlier start, or the
  default, moves. The Network Extension moves unless the app set a port
  ([ADR-0047](0047-network-extension.md)).

## Consequences

- Several nodes behind one home router connect directly to their peers
  with no configuration; the second and third node behind it end up on
  51821 and 51822.
- The move costs one more STUN query and registration, once. Later starts
  use the remembered port and are not asked again.
- A node told to move may have a remembered port that a firewall rule or a
  port forward was made for. That rule then needs `--listen-port` given
  explicitly, which keeps the port.
- A node that has been offline for long keeps its port reserved: the
  server counts every registered node behind the address, so ports stay
  stable when it comes back.
- NATs that rewrite ports even without a collision are not helped, and
  need no help when they keep the rewritten port for every destination.
  Symmetric NATs still need the relay.
- The registration response has a new optional field; old agents ignore
  it, old servers do not send it.
