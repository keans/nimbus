#!/bin/sh
# Nodes on a private LAN route through their NAT router (NIMBUS_E2E_GATEWAY).
set -e
if [ -n "$NIMBUS_E2E_GATEWAY" ]; then
  ip route replace default via "$NIMBUS_E2E_GATEWAY"
fi
exec nimbus "$@"
