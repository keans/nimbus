#!/bin/sh
# After the deb or rpm package is installed or upgraded (ADR-0059). The
# services are not enabled: the agent needs a join first, the server a
# config file.
set -e
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
	systemctl daemon-reload || true
	# An upgrade restarts what was running, with the new binary.
	for u in nimbus nimbus-server; do
		if systemctl is-active --quiet "$u"; then systemctl restart "$u" || true; fi
	done
fi
cat <<'EOF'
nimbus is installed. Join a mesh once with
  sudo nimbus up --join '<join code>'
(Ctrl-C when it is up; the settings are remembered), then keep it
running with 'sudo systemctl enable --now nimbus'.
For a coordination server: sudo nimbus server init
EOF
