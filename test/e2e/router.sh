#!/bin/sh
# A home-router-like NAT: masquerade the LAN behind this container's public
# address and drop unsolicited packets from outside, as a router's firewall
# does. Dropped packets leave no conntrack entry behind; without the drop, a
# peer's early packet would claim the router's port and force the LAN
# node's mapping onto a random one. Peers behind two such routers connect
# only by hole punching (ADR-0026). With SYMMETRIC=1 the router picks a new
# random port for every destination, as carrier-grade NATs do; peers then
# need the relay (ADR-0027).
set -e
iptables -t nat -A POSTROUTING -s "$LAN" ! -d "$LAN" -j MASQUERADE ${SYMMETRIC:+--random-fully}
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT ! -s "$LAN" -j DROP
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A FORWARD -s "$LAN" -j ACCEPT
iptables -A FORWARD -j DROP
echo "router for $LAN ready"
exec sleep infinity
