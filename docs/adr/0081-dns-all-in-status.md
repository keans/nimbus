# 0081. The status says in a field whether every name goes to the agent

- Status: accepted
- Date: 2026-12-31

## Context

The status's `dns` field describes how names resolve, in words for people:
"network extension, all names", "systemd-resolved, all names through the
exit node", or "hosts file". The macOS app showed "All lookups, through
Nimbus" when those words ended in "all names". Any change to the wording,
or a new platform's wording, would silently change what the app shows.

## Decision

- The status gains `dns_all` (`DNSAll` in Go, `dnsAll` in NimbusAPI). It
  is true while the system sends every name to the agent: `SetDNS` was
  called with all, and it succeeded. It is left out otherwise.
- `setDNSState` records it together with the description, under the
  same lock. It works it out from the agent's own DNS state with
  `takesAllNames`, the rule `exitDNSBypass` uses too, so the two cannot
  disagree. A fallback to the hosts file, or names stopping, makes it
  false.
- `dns` stays as it is, for people and for older apps.

## Consequences

- Apps read `dns_all`, not `dns`'s words. The end-to-end test checks it
  next to the `resolv.conf` takeover.
- An app built against an older core gets no `dns_all`, and reads it as
  false.
