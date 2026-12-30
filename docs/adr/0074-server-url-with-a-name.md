# 0074. Suggest a DNS name for the server's URL

- Status: accepted
- Date: 2026-12-30
- Amends: [0040](0040-server-init.md)

## Context

`nimbus server init` suggests a URL from the listen address or from the address this host uses for outgoing traffic ([ADR-0040](0040-server-init.md)), for example `https://159.69.144.16:8443`. That URL goes into every join code. Nodes that joined with an IP address lose the server when it moves to another address, while a name can follow it. A name is also what `--acme-domain` needs.

## Decision

We will suggest a DNS name in place of the address when one is found that resolves back to the address:

1. the host's own name, if it is fully qualified (`coord.example.com`, not `coord`);
2. otherwise, for a public address, the address's reverse DNS name (PTR), unless the provider generated it from the address, as in `static.16.144.69.159.clients.your-server.de` or `ip-10-0-12-7.ec2.internal`. Such a name belongs to the provider and changes with the address, so it brings nothing over the address. A name counts as generated when its labels, split at dots and dashes, hold every byte of the IPv4 address, or the last group of the IPv6 address.

The lookups go to the host's own resolver and are bounded by 3 seconds. Without a name, the address is suggested as before. The prompt, `--url` and `--yes` work as before.

## Consequences

- On a host whose name is set up in DNS, pressing Enter gives join codes with the name.
- `server init` now asks the host's resolver about its own name and address. ADR-0040's guess asked no one.
- A name with a dashed or dotted address that someone chose on purpose is skipped as generated; `--url` or the prompt still takes it.
- The private-address note still refers to the address the name resolves to.
- A private address gets no PTR lookup: public resolvers often leave it unanswered, and the prompt would wait for the timeout.
