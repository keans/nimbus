#!/usr/bin/env bash
# Linux end-to-end test (topology in compose.yaml): every node pings every
# other node over the mesh, over IPv4 and IPv6, through two NATs (ADR-0026) and through the
# relay for a node behind symmetric NAT (ADR-0027); then roaming to a new
# address (ADR-0028), name resolution (ADR-0031), an exit node (ADR-0030),
# subnet routes (ADR-0033), remote admin (ADR-0037), node and server key
# rotation (ADR-0035, ADR-0036), access rules (ADR-0038, ADR-0042), backup and restore (ADR-0039), server init (ADR-0040), doctor (ADR-0041), rejoin (ADR-0043),
# metrics (ADR-0049), the audit log (ADR-0051), expiry, revocation, 'nimbus down' and remembered settings are checked.
# Needs jq.
set -euo pipefail
cd "$(dirname "$0")"
dc() { docker compose -p nimbus-e2e "$@"; }
# logs_have SERVICE PATTERN: grep -q on a pipe would stop reading early, and
# with pipefail the killed writer fails the check.
logs_have() { dc logs --no-color "$1" 2>&1 | grep -c -- "$2" >/dev/null; }
trap 'dc logs --no-color > e2e.log 2>&1 || true; docker rm -f nimbus-e2e-node6 nimbus-e2e-node7 >/dev/null 2>&1; dc down -v >/dev/null 2>&1' EXIT

dc build
dc up -d server
echo "creating join code..."
for _ in $(seq 20); do
  NIMBUS_JOIN=$(dc exec -T server nimbus authkeys create --reusable --expires 10m --description e2e -q 2>/dev/null) && break
  sleep 0.5
done
[[ "${NIMBUS_JOIN:-}" == nj1-* ]] || { echo "FAIL: could not create join code (got '${NIMBUS_JOIN:-}')"; exit 1; }
export NIMBUS_JOIN
dc up -d router1 router2 router3 web node1 node2 node3 node4 node5
nodes=(node1 node2 node3 node4 node5)

status() { dc exec -T "$1" nimbus status --json; }
peer_count() { status "$1" | grep -c '"public_key"' | awk '{print $1-1}'; } # minus self

echo "waiting for full mesh..."
for _ in $(seq 30); do
  ok=1
  for n in "${nodes[@]}"; do
    [[ "$(peer_count "$n" 2>/dev/null || echo 0)" == 4 ]] || ok=0
  done
  [[ $ok == 1 ]] && break
  sleep 1
done
[[ $ok == 1 ]] || { echo "FAIL: mesh did not converge"; exit 1; }

# Peers start on the relay and move to direct where a probe gets through
# (ADR-0082): node5, behind symmetric NAT, stays relayed except to node3.
relayed() { status "$1" | jq -r '[.peers[] | select(.relayed) | .hostname] | sort | join(",")'; }
echo "waiting for node5 to fall back to the relay..."
ok=0
for _ in $(seq 60); do
  [[ "$(relayed node5 2>/dev/null)" == "node1,node2,node4" ]] && { ok=1; break; }
  sleep 1
done
[[ $ok == 1 ]] || { echo "FAIL: node5 relays to '$(relayed node5)', want node1,node2,node4"; exit 1; }
echo "ok: node5 (symmetric NAT) uses the relay for node1, node2, node4 and reaches node3 directly"

# Metrics (ADR-0049): node5's paths, and the relay traffic on the server.
metric() { dc exec -T "$1" curl -fsS "http://$2/metrics" | awk -v m="$3" '$1 == m {print $2}'; }
[[ "$(metric node5 127.0.0.1:9586 'nimbus_agent_peers{path="relay"}')" == 3 ]] || { echo "FAIL: node5 metrics: relayed peers"; exit 1; }
[[ "$(metric node5 127.0.0.1:9586 'nimbus_agent_peers{path="direct"}')" == 1 ]] || { echo "FAIL: node5 metrics: direct peers"; exit 1; }
[[ "$(metric server 127.0.0.1:9101 'nimbus_server_nodes{state="online"}')" == 5 ]] || { echo "FAIL: server metrics: online nodes"; exit 1; }
[[ "$(metric server 127.0.0.1:9101 nimbus_server_relay_nodes)" -ge 1 && "$(metric server 127.0.0.1:9101 nimbus_server_relay_packets_total)" -gt 0 ]] ||
  { echo "FAIL: server metrics: no relay traffic"; exit 1; }
echo "ok: metrics show node5's relayed peers and the server's relay traffic"

ip_of() { status "$1" | sed -n 's/.*"overlay_ip": "\([^"]*\)".*/\1/p'; }
ip6_of() { status "$1" | jq -r '.overlay_ip6 // empty'; }
ips=() ips6=()
for n in "${nodes[@]}"; do
  ips+=("$(ip_of "$n")") ips6+=("$(ip6_of "$n")")
  [[ -n ${ips6[-1]} ]] || { echo "FAIL: $n has no IPv6 overlay address"; exit 1; }
done
# All pairs at once; each may take up to 10s, because a handshake that races
# the peer's own map update is only retried after WireGuard's 5s rekey
# timeout.
pids=()
for src in "${nodes[@]}"; do
  for i in "${!nodes[@]}"; do
    dst=${nodes[$i]}
    [[ $src == "$dst" ]] && continue
    for ip in "${ips[$i]}" "${ips6[$i]}"; do # IPv4 and IPv6 overlay (ADR-0029)
      (dc exec -T "$src" ping -c 1 -w 10 "$ip" >/dev/null && echo "ok: $src -> $dst ($ip)" ||
        { echo "FAIL: $src -> $dst ($ip)"; exit 1; }) &
      pids+=($!)
    done
  done
done
failed=0
for p in "${pids[@]}"; do wait "$p" || failed=1; done
[[ $failed == 0 ]] || exit 1
dc exec -T node1 nimbus status

echo "checking NAT traversal endpoints..."
expect() { # node jq-filter want
  local got; got=$(status "$1" | jq -r "$2")
  [[ $got == "$3" ]] || { echo "FAIL: $1 $2 = $got, want $3"; exit 1; }
}
await() { # node jq-filter want: like expect, for changes the map brings
  for _ in $(seq 20); do
    [[ "$(status "$1" | jq -r "$2")" == "$3" ]] && return
    sleep 0.5
  done
  expect "$@"
}
# node1 and node4 share router1 and both start on port 51820: the one that
# registers second moves to 51821, which the server suggests (ADR-0053).
port_of() { status "$1" | jq -r '.local_endpoint | split(":")[1]'; }
p1=$(port_of node1) p4=$(port_of node4)
[[ "$(printf '%s\n' "$p1" "$p4" | sort | tr '\n' ' ')" == "51820 51821 " ]] ||
  { echo "FAIL: node1 and node4 behind one NAT use ports $p1 and $p4, want 51820 and 51821"; exit 1; }
expect node1 .endpoint "172.28.0.11:$p1"            # discovered with STUN: router1 kept the port
expect node4 .endpoint "172.28.0.11:$p4"
expect node1 .local_endpoint "10.1.0.10:$p1"
expect node3 '.local_endpoint // "none"' none          # no NAT
expect node1 '.peers[] | select(.hostname=="node4") | .endpoint' "10.1.0.11:$p4"  # same NAT: local
expect node1 '.peers[] | select(.hostname=="node2") | .endpoint' 172.28.0.12:51820 # other NAT: public
expect node2 '.peers[] | select(.hostname=="node1") | .endpoint' "172.28.0.11:$p1"
mover=node4; [[ $p1 == 51821 ]] && mover=node1
logs_have "$mover" "moved to the one the server suggested" || { echo "FAIL: $mover did not log its move"; exit 1; }
dc exec -T "$mover" grep -q '"listen_port": 51821' /var/lib/nimbus/settings.json || { echo "FAIL: $mover did not remember port 51821"; exit 1; }
echo "ok: two nodes behind one NAT got different ports without --listen-port"
for n in node1 node2 node3 node4; do
  want=node5; [[ $n == node3 ]] && want=""
  [[ "$(relayed $n)" == "$want" ]] || { echo "FAIL: $n relays to '$(relayed $n)', want '$want'"; exit 1; }
done
echo "ok: public endpoints discovered, same-NAT peers use local endpoints, only node5 is relayed"

echo "checking the relay over HTTPS..."
# router3 drops node5's UDP to the server: no STUN, no relay over UDP.
# node5 relays over the server's HTTPS port instead (ADR-0063), and still
# reaches the peers it reaches only through the relay.
block="FORWARD -s 10.3.0.10 -d 172.28.0.10 -p udp -j DROP"
dc exec -T router3 iptables -I $block
via() {
  for _ in $(seq 90); do
    [[ "$(status node5 | jq -r '.relay_via // ""')" == "$1" ]] && return
    sleep 1
  done
  echo "FAIL: node5 relays over '$(status node5 | jq -r '.relay_via // ""')', want $1"; exit 1
}
via https
grep -q "relay     over HTTPS" <<<"$(dc exec -T node5 nimbus status)" || { echo "FAIL: status does not show the relay over HTTPS"; exit 1; }
for i in 0 1 3; do
  dc exec -T node5 ping -c 3 -w 30 "${ips[$i]}" >/dev/null || { echo "FAIL: node5 -> ${nodes[$i]} over the HTTPS relay"; exit 1; }
done
dc exec -T router3 iptables -D $block
via udp
for i in 0 1 3; do
  dc exec -T node5 ping -c 3 -w 30 "${ips[$i]}" >/dev/null || { echo "FAIL: node5 -> ${nodes[$i]} back on the UDP relay"; exit 1; }
done
echo "ok: with UDP to the server blocked, node5 relays over HTTPS, and back over UDP once it is open"

echo "checking 'nimbus doctor'..."
out=$(dc exec -T node1 nimbus doctor) || { echo "FAIL: doctor on node1 found problems:"; echo "$out"; exit 1; }
for want in "ok    tun device" "ok    server tls" "ok    clock" "UDP reaches the server; behind NAT" "ok    peers" "ok    names"; do
  grep -qF "$want" <<<"$out" || { echo "FAIL: doctor on node1 lacks '$want':"; echo "$out"; exit 1; }
done
out=$(dc exec -T node5 nimbus doctor) || { echo "FAIL: doctor on node5 found problems:"; echo "$out"; exit 1; }
grep -q "through the server's relay" <<<"$out" || { echo "FAIL: doctor on node5 does not report the relay:"; echo "$out"; exit 1; }
if out=$(dc exec -T node1 nimbus doctor --server-fingerprint "$(printf 'ab%.0s' $(seq 32))"); then echo "FAIL: doctor accepted a wrong pin"; exit 1; fi
grep -q "the server presents" <<<"$out" || { echo "FAIL: doctor did not explain the wrong pin:"; echo "$out"; exit 1; }
echo "ok: 'nimbus doctor' passes on a NATed node, reports the relay, and explains a wrong pin"

echo "checking name resolution..."
expect node1 .dns "hosts file"
expect node1 .dns_domain nimbus.internal
for name in node2 node2.nimbus.internal; do
  got=$(dc exec -T node1 ping -c 1 -w 10 "$name" | sed -n '1s/^PING [^ ]* (\([0-9.]*\)).*/\1/p')
  [[ $got == "${ips[1]}" ]] || { echo "FAIL: node1 resolved $name to '$got', want ${ips[1]}"; exit 1; }
done
# Each agent's DNS server, asked locally and over the mesh: A and AAAA.
for server in "${ips[3]}" "${ips[1]}"; do
  out=$(dc exec -T node4 nslookup node5.nimbus.internal "$server")
  grep -q "${ips[4]}" <<<"$out" && grep -q "${ips6[4]}" <<<"$out" ||
    { echo "FAIL: DNS server $server for node5:"; echo "$out"; exit 1; }
done
if dc exec -T node4 nslookup example.com "${ips[3]}" >/dev/null 2>&1; then echo "FAIL: DNS server answered a foreign name"; exit 1; fi
out=$(dc exec -T node4 nslookup "${ips[4]}" "${ips[3]}")
grep -q "node5.nimbus.internal" <<<"$out" || { echo "FAIL: reverse lookup of node5:"; echo "$out"; exit 1; }
echo "ok: node names and overlay addresses resolve from /etc/hosts and the agents' DNS servers"

echo "checking the exit node..."
web=198.51.100.30
if dc exec -T node1 ping -c 1 -w 3 $web >/dev/null 2>&1; then echo "FAIL: node1 reaches $web without an exit node"; exit 1; fi
expect node3 .offers_exit "awaiting approval"
if dc exec -T node1 nimbus exit-node node3 >/dev/null 2>&1; then echo "FAIL: node1 chose node3 before its approval"; exit 1; fi
dc exec -T server nimbus nodes exit node3 on
ok=0
for _ in $(seq 20); do
  [[ "$(status node1 | jq -r '.exit_nodes // [] | join(",")')" == node3 ]] && { ok=1; break; }
  sleep 0.5
done
[[ $ok == 1 ]] || { echo "FAIL: node1 does not see node3 as exit node"; exit 1; }
expect node3 .offers_exit approved
dc exec -T node1 nimbus exit-node node3
expect node1 .exit_node_active true
expect node1 .exit_dns_required true
# A direct query to the LAN must hit the guard, even though LAN traffic is allowed.
dc exec -T node1 nslookup web 10.1.0.11 >/dev/null 2>&1 || true
guard_has_drops() {
  dc exec -T node1 nft list table inet nimbus_dns | grep -E 'counter packets [1-9]' >/dev/null
}
guard_has_drops || { echo "FAIL: no off-tunnel DNS blocked"; exit 1; }
grep -q "exit node node3: internet traffic goes through it" <<<"$(dc exec -T node1 nimbus status)" ||
  { echo "FAIL: status does not show the exit node"; exit 1; }
dc exec -T node1 ping -c 1 -w 10 $web >/dev/null || { echo "FAIL: node1 -> $web through node3"; exit 1; }
# Names outside the mesh go through node3's resolver (Docker's, which
# knows web only on node3's network): node1's agent forwards them (ADR-0034).
expect node1 '.dns_upstream' "${ips[2]}:53"
out=$(dc exec -T node1 nslookup web "${ips[0]}")
grep -q "$web" <<<"$out" || { echo "FAIL: node1's DNS server did not resolve web through node3:"; echo "$out"; exit 1; }
# Without systemd-resolved, node1 takes over /etc/resolv.conf (Docker's
# bind mount, written in place), so the system's own lookups go there too
# (ADR-0062).
await node1 .dns "/etc/resolv.conf, all names through the exit node"
expect node1 '.dns_all // false' true
dc exec -T node1 grep -q "^nameserver ${ips[0]}$" /etc/resolv.conf ||
  { echo "FAIL: node1's resolv.conf does not point at its agent:"; dc exec -T node1 cat /etc/resolv.conf; exit 1; }
# "web." with the dot: busybox's nslookup stops at the search domain's
# NXDOMAIN instead of trying the bare name.
out=$(dc exec -T node1 nslookup web.) || true
grep -q "$web" <<<"$out" || { echo "FAIL: node1's system resolver did not resolve web through node3:"; echo "$out"; exit 1; }
# A DHCP client rewrites resolv.conf, here with the servers it had: the
# agent takes it over again at its next network check (ADR-0064).
dc exec -T node1 sh -c 'cat /etc/resolv.conf.nimbus-orig > /etc/resolv.conf'
for i in $(seq 30); do
  dc exec -T node1 grep -q "^nameserver ${ips[0]}$" /etc/resolv.conf && break
  [[ $i == 30 ]] && { echo "FAIL: node1 did not take its rewritten resolv.conf over again:"; dc exec -T node1 cat /etc/resolv.conf; exit 1; }
  sleep 1
done
echo "ok: a rewritten resolv.conf is taken over again"
# The mesh, including the relayed node5, keeps working while everything
# else goes through node3.
for i in 1 3 4; do
  dc exec -T node1 ping -c 1 -w 10 "${ips[$i]}" >/dev/null || { echo "FAIL: node1 -> ${nodes[$i]} with exit node"; exit 1; }
done
echo "ok: node1's internet traffic goes through node3, the mesh is unaffected"
# The server is reachable too: withdrawing the approval reaches node1.
# node1 runs with --exit-node-required, so it blocks internet traffic
# instead of sending it out directly (ADR-0056).
dc exec -T server nimbus nodes exit node3 off
ok=0
for _ in $(seq 20); do
  [[ "$(status node1 | jq -r '.exit_node_active // false')" == false ]] && { ok=1; break; }
  sleep 0.5
done
[[ $ok == 1 ]] || { echo "FAIL: node1 still uses node3 after the approval was withdrawn"; exit 1; }
await node1 '.exit_node_blocked // false' true
# No exit node, no name through it: resolv.conf is Docker's again.
await node1 .dns "hosts file"
expect node1 '.dns_all // false' false
dc exec -T node1 sh -c '! grep -q nimbus /etc/resolv.conf && [ ! -e /etc/resolv.conf.nimbus-orig ]' ||
  { echo "FAIL: node1's resolv.conf was not given back:"; dc exec -T node1 cat /etc/resolv.conf; exit 1; }
tun=$(status node1 | jq -r .interface)
dc exec -T node1 ip route get 172.28.0.200 | grep -q "dev $tun" ||
  { echo "FAIL: node1 does not keep internet traffic in the tunnel while blocked"; exit 1; }
grep -q "internet traffic is blocked" <<<"$(dc exec -T node1 nimbus status)" ||
  { echo "FAIL: status does not show the block"; exit 1; }
if dc exec -T node1 ping -c 1 -w 3 $web >/dev/null 2>&1; then echo "FAIL: node1 reaches $web after the approval was withdrawn"; exit 1; fi
for i in 1 3; do
  dc exec -T node1 ping -c 1 -w 10 "${ips[$i]}" >/dev/null || { echo "FAIL: node1 -> ${nodes[$i]} while blocked"; exit 1; }
done
guard_has_drops || { echo "FAIL: lost DNS guard during exit outage"; exit 1; }
# The server still reaches node1: approving node3 again ends the block.
dc exec -T server nimbus nodes exit node3 on
await node1 .exit_node_active true
dc exec -T node1 ping -c 1 -w 10 $web >/dev/null || { echo "FAIL: node1 -> $web after the block"; exit 1; }
echo "ok: while node3 is away, node1 blocks internet traffic and keeps the mesh and the server"
dc exec -T server nimbus nodes exit node3 off
dc exec -T node1 nimbus exit-node off
if dc exec -T node1 nft list table inet nimbus_dns >/dev/null 2>&1; then echo "FAIL: stale DNS guard"; exit 1; fi
expect node1 '.exit_node // "none"' none
expect node1 '.exit_node_blocked // false' false
if dc exec -T node1 ip route get 172.28.0.200 | grep -q "dev $tun"; then echo "FAIL: node1 still routes into the tunnel without an exit node"; exit 1; fi
if dc exec -T node1 nslookup web "${ips[0]}" >/dev/null 2>&1; then echo "FAIL: node1 forwards names without an exit node"; exit 1; fi
echo "ok: withdrawn approval stops the exit node; without one, node1 goes out directly"

echo "checking subnet routes..."
# node2 routes lan2, node4 lan1; the routers answer pings from their LAN.
if dc exec -T node1 ping -c 1 -w 3 10.2.0.2 >/dev/null 2>&1; then echo "FAIL: node1 reaches lan2 without a route"; exit 1; fi
dc exec -T server nimbus nodes routes node2
dc exec -T server nimbus nodes routes node2 10.2.0.0/24
dc exec -T server nimbus nodes routes node4 all
ok=0
for _ in $(seq 20); do
  [[ "$(status node1 | jq -r '.peers[] | select(.hostname=="node2") | .routes // [] | join(",")')" == 10.2.0.0/24 &&
     "$(status node2 | jq -r '.peers[] | select(.hostname=="node4") | .routes // [] | join(",")')" == 10.1.0.0/24 ]] && { ok=1; break; }
  sleep 0.5
done
[[ $ok == 1 ]] || { echo "FAIL: approved routes did not reach node1 and node2"; exit 1; }
expect node2 '.routes | join(",")' 10.2.0.0/24
dc exec -T node1 ping -c 1 -w 10 10.2.0.2 >/dev/null || { echo "FAIL: node1 -> lan2 through node2"; exit 1; }
dc exec -T node2 ping -c 1 -w 10 10.1.0.2 >/dev/null || { echo "FAIL: node2 -> lan1 through node4"; exit 1; }
# node1 is on lan1 itself: it keeps it local, and still reaches node4.
expect node1 '.local_routes // [] | join(",")' 10.1.0.0/24
dc exec -T node1 ping -c 1 -w 10 "${ips[3]}" >/dev/null || { echo "FAIL: node1 -> node4 with node4's route"; exit 1; }
dc exec -T server nimbus nodes routes node2 none
ok=0
for _ in $(seq 20); do
  [[ -z "$(status node1 | jq -r '.peers[] | select(.hostname=="node2") | .routes // [] | join(",")')" ]] && { ok=1; break; }
  sleep 0.5
done
[[ $ok == 1 ]] || { echo "FAIL: node1 still routes lan2 after the approval was withdrawn"; exit 1; }
if dc exec -T node1 ping -c 1 -w 3 10.2.0.2 >/dev/null 2>&1; then echo "FAIL: node1 reaches lan2 after the approval was withdrawn"; exit 1; fi
echo "ok: approved subnets are routed, a local one stays local, withdrawn ones stop"

echo "checking remote admin..."
if dc exec -T node1 nimbus nodes list >/dev/null 2>&1; then echo "FAIL: node1 ran admin commands without admin rights"; exit 1; fi
dc exec -T server nimbus nodes admin node1 on
dc exec -T node1 nimbus nodes list | grep -q node4 || { echo "FAIL: admin node1 cannot list nodes"; exit 1; }
code=$(dc exec -T node1 nimbus authkeys create --expires 1m --description remote -q)
[[ $code == nj1-* ]] || { echo "FAIL: admin node1 could not create a join code (got '$code')"; exit 1; }
if dc exec -T node1 nimbus nodes admin node4 on >/dev/null 2>&1; then echo "FAIL: admin node1 granted admin rights"; exit 1; fi
logs_have server 'remote admin request.*hostname=node1' || { echo "FAIL: remote admin not logged"; exit 1; }
echo "ok: an admin node runs 'nimbus nodes' and 'nimbus authkeys' through its agent, but cannot grant admin rights"

# Audit log (ADR-0051): the grant from the socket, the key created by node1,
# and node1's refused grant, one JSON object per line next to the database.
audit_has() { dc exec -T server cat /var/lib/nimbus/audit.log | jq -e -s "$1" >/dev/null; }
audit_has 'any(.[]; .action=="nodes.admin" and .actor.type=="socket" and .target=="node1" and .result=="ok")' ||
  { echo "FAIL: admin grant not audited"; exit 1; }
audit_has 'any(.[]; .action=="authkeys.create" and .actor.type=="node" and .actor.hostname=="node1" and .details.description=="remote" and .result=="ok")' ||
  { echo "FAIL: remote auth key creation not audited"; exit 1; }
audit_has 'any(.[]; .action=="nodes.admin" and .actor.hostname=="node1" and .result=="denied")' ||
  { echo "FAIL: refused remote grant not audited"; exit 1; }
[[ "$(dc exec -T server stat -c %a /var/lib/nimbus/audit.log)" == 600 ]] || { echo "FAIL: audit log is not mode 0600"; exit 1; }
echo "ok: admin actions from the socket and from admin nodes, refused ones too, are in the audit log"

echo "checking key rotation..."
# X25519 at once (no grace): agents follow the key in the map, so node4's
# next registration, the key rotation below, must use the new one.
dc exec -T server nimbus server-keys rotate --x25519 --grace 0
skey=$(dc exec -T server nimbus server-keys list --json | jq -r .public_key)
ok=0
for _ in $(seq 20); do
  ok=1
  for n in node1 node4 node5; do
    dc logs --no-color $n 2>&1 | grep "server key rotated" | grep -cF "$skey" >/dev/null || ok=0
  done
  [[ $ok == 1 ]] && break
  sleep 0.5
done
[[ $ok == 1 ]] || { echo "FAIL: agents did not follow the new server key"; exit 1; }
old=$(status node4 | jq -r .public_key)
id=$(status node4 | jq -r .node_id)
dc exec -T node4 nimbus rotate-key
new=$(status node4 | jq -r .public_key)
[[ $new != "$old" ]] || { echo "FAIL: node4's key did not change"; exit 1; }
expect node4 .node_id "$id"
expect node4 .overlay_ip "${ips[3]}"
ok=0
for _ in $(seq 20); do
  [[ "$(status node1 | jq -r '.peers[] | select(.hostname=="node4") | .public_key')" == "$new" ]] && { ok=1; break; }
  sleep 0.5
done
[[ $ok == 1 ]] || { echo "FAIL: node1 did not learn node4's new key"; exit 1; }
for src in node1 node2 node5; do
  dc exec -T $src ping -c 1 -w 15 "${ips[3]}" >/dev/null || { echo "FAIL: $src -> node4 after its key rotation"; exit 1; }
done
dc exec -T node4 ping -c 1 -w 15 "${ips[4]}" >/dev/null || { echo "FAIL: node4 -> node5 through the relay after its key rotation"; exit 1; }
echo "ok: node4 rotated its key and kept id and address; the server rotated its X25519 key and the agents followed"

echo "checking access rules..."
dc exec -T server nimbus nodes tags node5 lab
for port in 5000 5001; do
  dc exec -d node3 sh -c "while true; do echo hello | nc -l -p $port; done"
done
# Set from node1, an admin node, through its agent (ADR-0037).
dc exec -T node1 sh -c 'cat > /tmp/acl.yaml' <<'YAML'
rules:
  - from: [node1]          # node1 may reach everything
    to: ["*"]
  - from: [node4]          # node4 may ping the lab
    to: [tag:lab]
    ports: [icmp]
  - from: ["*"]            # everyone may use node3's service on 5000
    to: [node3]
    ports: [tcp:5000]
  - from: [10.1.0.0/28]    # so may hosts on node4's LAN (ADR-0042)
    to: [node3]
    ports: [tcp:5000]
YAML
dc exec -T node1 nimbus acl set /tmp/acl.yaml
dc exec -T node1 nimbus acl test node2 node3 tcp:5000
if dc exec -T node1 nimbus acl test node2 node3 tcp:5001 >/dev/null; then echo "FAIL: acl test allows node2 -> node3:5001"; exit 1; fi
ok=0
for _ in $(seq 20); do
  [[ "$(status node2 | jq -r '[.peers[].hostname] | sort | join(",")')" == node1,node3 && "$(status node3 | jq .access_rules)" -gt 0 ]] && { ok=1; break; }
  sleep 0.5
done
[[ $ok == 1 ]] || { echo "FAIL: node2 sees $(status node2 | jq -c '[.peers[].hostname]'), want node1 and node3 only"; exit 1; }
dc exec -T node1 ping -c 1 -w 10 "${ips[3]}" >/dev/null || { echo "FAIL: node1 -> node4 is allowed"; exit 1; }
if dc exec -T node4 ping -c 1 -w 3 "${ips[0]}" >/dev/null 2>&1; then echo "FAIL: node4 pinged node1 without a rule"; exit 1; fi
dc exec -T node4 ping -c 1 -w 10 "${ips[4]}" >/dev/null || { echo "FAIL: node4 -> tag:lab (node5) ping is allowed"; exit 1; }
[[ "$(dc exec -T node2 sh -c "nc -w 5 ${ips[2]} 5000 </dev/null")" == hello ]] || { echo "FAIL: node2 -> node3:5000 is allowed"; exit 1; }
if [[ "$(dc exec -T node2 sh -c "nc -w 3 ${ips[2]} 5001 </dev/null" 2>/dev/null)" == hello ]]; then echo "FAIL: node2 reached node3:5001"; exit 1; fi
if dc exec -T node2 ping -c 1 -w 3 "${ips[2]}" >/dev/null 2>&1; then echo "FAIL: node2 pinged node3 without a rule"; exit 1; fi
[[ "$(status node3 | jq .dropped)" -gt 0 && "$(status node1 | jq .dropped)" -gt 0 ]] || { echo "FAIL: refused packets not counted"; exit 1; }
# router1 (10.1.0.2) stands for a host on node4's LAN: it reaches the
# overlay through node4, which routes 10.1.0.0/24.
dc exec -T router1 ip route replace 100.80.0.0/16 via 10.1.0.11
dc exec -T node1 nimbus acl test 10.1.0.2 node3 tcp:5000 >/dev/null || { echo "FAIL: acl test refuses 10.1.0.2 -> node3:5000"; exit 1; }
ok=0
for _ in $(seq 20); do
  [[ "$(dc exec -T router1 sh -c "nc -w 3 ${ips[2]} 5000 </dev/null" 2>/dev/null)" == hello ]] && { ok=1; break; }
  sleep 1
done
[[ $ok == 1 ]] || { echo "FAIL: a host on node4's LAN cannot reach node3:5000"; exit 1; }
if [[ "$(dc exec -T router1 sh -c "nc -w 3 ${ips[2]} 5001 </dev/null" 2>/dev/null)" == hello ]]; then echo "FAIL: a host on node4's LAN reached node3:5001"; exit 1; fi
if dc exec -T router1 ping -c 1 -w 3 "${ips[2]}" >/dev/null 2>&1; then echo "FAIL: a host on node4's LAN pinged node3 without a rule"; exit 1; fi
echo "ok: a host behind a subnet router reaches what a subnet rule allows, and nothing else"
dc exec -T node1 nimbus acl clear
ok=0
for _ in $(seq 20); do
  [[ "$(status node2 | jq .access_rules)" == -1 && "$(peer_count node2)" == 4 ]] && { ok=1; break; }
  sleep 0.5
done
[[ $ok == 1 ]] || { echo "FAIL: clearing the policy did not reopen the mesh"; exit 1; }
dc exec -T node4 ping -c 1 -w 10 "${ips[0]}" >/dev/null || { echo "FAIL: node4 -> node1 after clearing the policy"; exit 1; }
dc exec -T node2 ping -c 1 -w 30 "${ips[4]}" >/dev/null || { echo "FAIL: node2 -> node5 after clearing the policy"; exit 1; }
echo "ok: access rules limit who sees and reaches whom and on which ports; clearing them reopens the mesh"
dc exec -T router1 ip route del 100.80.0.0/16 via 10.1.0.11

echo "checking tags and roles from an auth key..."
code=$(dc exec -T server nimbus authkeys create --tag lab --tag e2e --approve-exit --description grants -q)
docker run -d --name nimbus-e2e-node6 --network nimbus-e2e_public --cap-add NET_ADMIN --device /dev/net/tun \
  --sysctl net.ipv4.ip_forward=1 nimbus-e2e up --join="$code" --hostname node6 --advertise-exit >/dev/null
ok=0
for _ in $(seq 30); do
  n6=$(dc exec -T server nimbus nodes list --json | jq -c '.[] | select(.hostname == "node6") | {tags, exit_approved}')
  [[ "$n6" == '{"tags":["e2e","lab"],"exit_approved":true}' ]] && { ok=1; break; }
  sleep 1
done
[[ $ok == 1 ]] || { echo "FAIL: node6 joined with '$n6', want tags e2e,lab and an approved exit offer"; docker logs --tail 5 nimbus-e2e-node6; exit 1; }
docker rm -f nimbus-e2e-node6 >/dev/null
dc exec -T server nimbus nodes remove node6 >/dev/null
echo "ok: a node joining with a granting auth key got its tags and an approved exit offer"

echo "checking the install command (ADR-0044)..."
line=$(dc exec -T server nimbus authkeys create --description install | grep 'install.sh' | sed 's/^ *//')
[[ "$line" == "curl -fsS -k --pinnedpubkey sha256//"*"/install.sh' | sudo sh -s -- --join=nj1-"* ]] || { echo "FAIL: authkeys create printed no install command: '$line'"; exit 1; }
# No sudo in the container, and no init system: the agent runs in the
# foreground from a binary installed in /opt/nimbus.
docker run -d --name nimbus-e2e-node7 --network nimbus-e2e_public --cap-add NET_ADMIN --device /dev/net/tun \
  --entrypoint sh nimbus-e2e -c "${line/sudo sh/sh} --bin-dir=/opt/nimbus --no-service --hostname=node7" >/dev/null
ok=0
for _ in $(seq 30); do
  dc exec -T server nimbus nodes list --json | jq -e '.[] | select(.hostname == "node7")' >/dev/null && { ok=1; break; }
  sleep 1
done
[[ $ok == 1 ]] || { echo "FAIL: node7 did not join through the install command"; docker logs --tail 10 nimbus-e2e-node7; exit 1; }
docker exec nimbus-e2e-node7 cmp /opt/nimbus/nimbus /usr/local/bin/nimbus || { echo "FAIL: node7 did not get the server's binary"; exit 1; }
docker rm -f nimbus-e2e-node7 >/dev/null
dc exec -T server nimbus nodes remove node7 >/dev/null
echo "ok: one pasted command installed nimbus on a new machine, checked against the pin and checksum, and joined it"

echo "checking a server outage (ADR-0045)..."
dc stop server >/dev/null 2>&1
dc exec -T node1 ping -c 1 -w 10 "${ips[3]}" >/dev/null || { echo "FAIL: node1 -> node4 while the server is down"; exit 1; }
# A node restarted during the outage comes up from its last map.
dc restart node4 >/dev/null 2>&1
ok=0
for _ in $(seq 45); do
  if logs_have node4 "starting from the last network map" && dc exec -T node1 ping -c 1 -w 2 "${ips[3]}" >/dev/null 2>&1; then ok=1; break; fi
  sleep 1
done
[[ $ok == 1 ]] || { echo "FAIL: node4, restarted while the server is down, is not back"; dc logs --no-color --tail 10 node4; exit 1; }
dc start server >/dev/null 2>&1
ok=0
for _ in $(seq 60); do
  logs_have node4 "server reachable again; registered" && { ok=1; break; }
  sleep 1
done
[[ $ok == 1 ]] || { echo "FAIL: node4 did not register when the server came back"; dc logs --no-color --tail 10 node4; exit 1; }
dc exec -T node1 ping -c 1 -w 30 "${ips[3]}" >/dev/null || { echo "FAIL: node1 -> node4 after the outage"; exit 1; }
echo "ok: direct tunnels survived a server outage, a node restarted in it came up from its last map and registered afterwards"

dc exec -T -u nobody node1 nimbus status --json | grep -q '"hostname": "node1"' ||
  { echo "FAIL: non-root 'nimbus status' through the group socket"; exit 1; }
if dc exec -T -u nobody node1 nimbus down >/dev/null 2>&1; then echo "FAIL: non-root user could run 'nimbus down'"; exit 1; fi
echo "ok: non-root status works, non-root down refused"

echo "moving the running node3 to another address (roaming)..."
c=$(dc ps -q node3)
docker network disconnect nimbus-e2e_public "$c"
docker network connect --ip 172.28.0.23 nimbus-e2e_public "$c"
ok=0
for _ in $(seq 40); do
  [[ "$(status node1 | jq -r '.peers[] | select(.hostname=="node3") | .endpoint')" == 172.28.0.23:51820 ]] && { ok=1; break; }
  sleep 1
done
[[ $ok == 1 ]] || { echo "FAIL: node1 did not learn node3's new address"; dc logs --no-color --tail 10 node3; exit 1; }
expect node3 .endpoint 172.28.0.23:51820
for src in node1 node2 node5; do
  dc exec -T $src ping -c 1 -w 10 "${ips[2]}" >/dev/null || { echo "FAIL: $src -> node3 after roaming"; exit 1; }
done
dc exec -T node3 ping -c 1 -w 10 "${ips[1]}" >/dev/null || { echo "FAIL: node3 -> node2 after roaming"; exit 1; }
echo "ok: node3 followed to its new address without a restart (ADR-0028)"

echo "stopping node3, waiting for expiry..."
dc stop node3 >/dev/null
ok=0
for _ in $(seq 40); do
  [[ "$(peer_count node1)" == 3 && "$(peer_count node2)" == 3 && "$(peer_count node4)" == 3 && "$(peer_count node5)" == 3 ]] && { ok=1; break; }
  sleep 1
done
[[ $ok == 1 ]] || { echo "FAIL: node3 still listed"; exit 1; }
echo "ok: node3 expired"

echo "revoking node2..."
dc exec -T server nimbus nodes list
dc exec -T server nimbus nodes remove --revoke node2
ok=0
for _ in $(seq 20); do
  if [[ "$(peer_count node1)" == 2 && -z "$(dc ps -q --status running node2)" ]]; then ok=1; break; fi
  sleep 1
done
[[ $ok == 1 ]] || { echo "FAIL: revoked node2 still running or still a peer of node1"; exit 1; }
logs_have node2 "revoked by the administrator" || { echo "FAIL: node2 did not report revocation"; exit 1; }
echo "ok: node2 revoked, its agent stopped and node1 dropped it"
dc exec -T server nimbus nodes revoked
dc exec -T server nimbus authkeys list

echo "rejoining node2's machine with a fresh WireGuard key and the old auth key..."
dc run --rm -T --no-deps -e NIMBUS_STATE_DIR=/tmp/fresh --name nimbus-e2e-rejoin node2 up > rejoin.log 2>&1 &
pid=$!
for _ in $(seq 30); do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
if kill -0 "$pid" 2>/dev/null; then
  docker rm -f nimbus-e2e-rejoin >/dev/null 2>&1; echo "FAIL: rejoin with revoked auth key is still running"; exit 1
fi
grep -q "revoked auth key" rejoin.log || { echo "FAIL: unexpected rejoin output:"; cat rejoin.log; exit 1; }
rm -f rejoin.log
echo "ok: rejoin refused, the auth key was revoked together with node2"

echo "rejoining node2 with a new join code (ADR-0043)..."
revoked=$(dc exec -T server nimbus nodes revoked --json | jq -r '.[0].public_key')
code=$(dc exec -T server nimbus authkeys create -q --description rejoin)
NIMBUS_JOIN="$code" dc up -d node2 >/dev/null 2>&1
ok=0
for _ in $(seq 30); do
  if [[ "$(status node2 2>/dev/null | jq -r .hostname)" == node2 && "$(peer_count node1)" == 3 ]]; then ok=1; break; fi
  sleep 1
done
[[ $ok == 1 ]] || { echo "FAIL: node2 did not rejoin with a new join code"; dc logs --no-color --tail 5 node2; exit 1; }
[[ "$(status node2 | jq -r .public_key)" != "$revoked" ]] || { echo "FAIL: node2 rejoined with its revoked key"; exit 1; }
dc exec -T node2 test -f /var/lib/nimbus/private.key.revoked || { echo "FAIL: node2 did not keep its revoked key"; exit 1; }
dc exec -T node1 ping -c 1 -w 30 "$(status node2 | jq -r .overlay_ip)" >/dev/null || { echo "FAIL: node1 -> rejoined node2"; exit 1; }
echo "ok: revoked node2 rejoined with one command: a new key, its name kept"

echo "rotating the server's TLS key..."
# The rejoin above used the old pin from the join code, so this comes
# after it. Agents learn the next pin at once and remember it; the
# certificate changes after the grace period, and node1 restarts below
# with only the remembered pin.
dc exec -T server nimbus server-keys rotate --tls --grace 20s
next=$(dc exec -T server nimbus server-keys list --json | jq -r .next_tls_fingerprint)
ok=0
for _ in $(seq 20); do
  [[ "$(status node1 | jq -r '.server_pins | join(",")')" == *"$next"* ]] && { ok=1; break; }
  sleep 0.5
done
[[ $ok == 1 ]] || { echo "FAIL: node1 did not learn the next TLS pin"; exit 1; }
dc exec -T node1 grep -q "$next" /var/lib/nimbus/settings.json || { echo "FAIL: node1 did not remember the next pin"; exit 1; }
ok=0
for _ in $(seq 40); do
  [[ "$(dc exec -T server nimbus server-keys list --json | jq -r .tls_fingerprint)" == "$next" ]] && { ok=1; break; }
  sleep 1
done
[[ $ok == 1 ]] || { echo "FAIL: the server did not switch to the next TLS key"; exit 1; }
ok=0
for _ in $(seq 20); do
  [[ "$(status node1 | jq -r '.server_pins | join(",")')" == "$next" ]] && { ok=1; break; }
  sleep 0.5
done
[[ $ok == 1 ]] || { echo "FAIL: node1 still accepts the old TLS pin after the switch"; exit 1; }
echo "ok: the TLS key rotated; agents learned and remembered the new pin before the switch"

echo "checking backup and restore..."
dc exec -T server nimbus backup /var/lib/nimbus/backup.db
dc exec -T server nimbus nodes tags node4 after-backup >/dev/null
before=$(status node1 | jq .map_version)
dc stop server >/dev/null 2>&1
out=$(docker run --rm -v nimbus-e2e_server:/var/lib/nimbus --entrypoint nimbus nimbus-e2e \
  restore /var/lib/nimbus/backup.db --db=/var/lib/nimbus/server.db)
echo "$out" | grep -q "previous database is kept" || { echo "FAIL: restore output: $out"; exit 1; }
dc start server >/dev/null 2>&1
ok=0
for _ in $(seq 30); do
  [[ "$(status node1 | jq .map_version)" -gt "$before" ]] && { ok=1; break; }
  sleep 1
done
[[ $ok == 1 ]] || { echo "FAIL: node1 did not take a map from the restored server ($(status node1 | jq .map_version) <= $before)"; exit 1; }
[[ "$(dc exec -T server nimbus nodes tags node4)" == "node4: -" ]] || { echo "FAIL: the change after the backup survived the restore"; exit 1; }
dc exec -T node1 ping -c 1 -w 30 "${ips[3]}" >/dev/null || { echo "FAIL: node1 -> node4 after restore"; exit 1; }
dc exec -T node4 ping -c 1 -w 30 "${ips[4]}" >/dev/null || { echo "FAIL: node4 -> node5 (relay) after restore"; exit 1; }
echo "ok: a backup of the running server restored; agents follow at once, the mesh and the relay keep working"

echo "checking 'nimbus server init --no-service'..."
out=$(docker run --rm --entrypoint sh nimbus-e2e -c '
  nimbus server init --no-service --yes --config-file /etc/nimbus/server.yaml --cidr6 fd7a:1::/64 &&
  cat /etc/nimbus/server.yaml &&
  { nimbus server run --config /etc/nimbus/server.yaml 2>/tmp/server.log & } &&
  for i in $(seq 20); do [ -S /var/lib/nimbus/admin.sock ] && break; sleep 0.5; done &&
  nimbus authkeys create -q --config /etc/nimbus/server.yaml')
echo "$out" | grep -q "cidr6: fd7a:1::/64" || { echo "FAIL: server init config: $out"; exit 1; }
echo "$out" | grep -q "^nj1-" || { echo "FAIL: no join code from a server started from the init config: $out"; exit 1; }
echo "ok: 'server init' wrote a config that 'server run' starts from, and the server makes join codes"

echo "checking the server without root..."
# 'server init' installs it as its own user (ADR-0058); it needs no root
# rights of its own. nobody here, with its state in a directory it owns.
out=$(docker run --rm --user 65534:65534 --entrypoint sh nimbus-e2e -c '
  mkdir -p /tmp/srv &&
  { nimbus server run --db /tmp/srv/server.db --admin-socket /tmp/srv/admin.sock --url https://127.0.0.1:8443 2>/tmp/srv/log & } &&
  for i in $(seq 20); do [ -S /tmp/srv/admin.sock ] && break; sleep 0.5; done &&
  nimbus authkeys create -q --admin-socket /tmp/srv/admin.sock || cat /tmp/srv/log')
echo "$out" | grep -q "^nj1-" || { echo "FAIL: server as nobody: $out"; exit 1; }
echo "ok: the server runs and makes join codes without root"

echo "stopping node1 with 'nimbus down'..."
# The agent is the container's PID 1, so the container stops when it exits
# and Docker kills the exec'd 'nimbus down' (status 137). Judge by the
# agent's exit code instead.
dc exec -T node1 nimbus down || true
ok=0
for _ in $(seq 20); do
  [[ -z "$(dc ps -q --status running node1)" ]] && { ok=1; break; }
  sleep 0.5
done
[[ $ok == 1 ]] || { echo "FAIL: node1 still running after 'nimbus down'"; exit 1; }
code=$(docker inspect -f '{{.State.ExitCode}}' "$(dc ps -aq node1)")
[[ $code == 0 ]] || { echo "FAIL: node1 exited with $code after 'nimbus down'"; exit 1; }
echo "ok: node1 stopped cleanly"

echo "recreating node1 without a join code (remembered settings, pinned certificate, no auth key)..."
NIMBUS_JOIN= dc up -d node1 >/dev/null 2>&1
ok=0
for _ in $(seq 20); do
  if status node1 2>/dev/null | grep -q '"server": "https://172.28.0.10:8443"'; then ok=1; break; fi
  sleep 1
done
[[ $ok == 1 ]] || { echo "FAIL: node1 did not come back from its remembered settings"; dc logs --no-color --tail 5 node1; exit 1; }
echo "ok: node1 rejoined from its remembered settings"
dc exec -T node1 ping -c 1 -w 10 "${ips[3]}" >/dev/null || { echo "FAIL: node1 -> node4 after recreate"; exit 1; }
# The restarted node1 starts on the relay to node5 (ADR-0082).
dc exec -T node1 ping -c 1 -w 30 "${ips[4]}" >/dev/null || { echo "FAIL: node1 -> node5 after recreate"; exit 1; }
echo "ok: node1 reaches node4 again, and node5 through the relay"
echo PASS
