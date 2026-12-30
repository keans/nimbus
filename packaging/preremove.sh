#!/bin/sh
# Before the deb or rpm package is removed (ADR-0059). On an upgrade
# (deb: "upgrade", rpm: 1) the services keep running; postinstall
# restarts them.
set -e
case "$1" in upgrade | 1) exit 0 ;; esac
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
	for u in nimbus nimbus-server; do
		systemctl disable --now "$u" >/dev/null 2>&1 || true
	done
fi
