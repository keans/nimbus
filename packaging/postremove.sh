#!/bin/sh
# After the deb or rpm package is removed (ADR-0059). The state in
# /var/lib/nimbus and /etc/nimbus is kept.
set -e
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
	systemctl daemon-reload || true
fi
