#!/bin/bash
# Tests tun2icmp on one Linux machine, in network namespaces:
#
#   client --- nat --- server --- world
#
# The NAT forwards nothing but ping. The world is reachable only through the
# server, so whatever gets there went through the tunnel. Nothing leaves the
# machine, and its own network settings are not touched.
#
#   lab.sh func  NAME loose|strict [RTT_MS [LOSS_PERCENT]]   functional tests
#   lab.sh control NAME strict                               checks the strict NAT
#   lab.sh roam  NAME loose|strict                           address change, restart
#   lab.sh idle  NAME loose|strict                           idle traffic, latency
#   lab.sh speed NAME loose|strict [RTT_MS [LOSS_PERCENT]]   throughput
#
# With OUTER=6 the client contacts the server over IPv6. The NAT is then only a
# firewall. Runs with different NAMEs do not disturb each other. Needs root, nft, python3,
# and iperf3 for speed. TUN2ICMP is the binary to test, MODE the client's mode,
# MAX_WINDOW its largest window. CLIENT_BIN and SERVER_BIN override the binary
# for one side.
set -u
what=$1 P=$2 nat=$3 rtt=${4:-0} loss=${5:-0}
BIN=${TUN2ICMP:-$(dirname "$0")/tun2icmp}
SERVER_BIN=${SERVER_BIN:-$BIN} CLIENT_BIN=${CLIENT_BIN:-$BIN}
OUTER=${OUTER:-4}
if [ $OUTER = 6 ]; then
  SERVER=2001:db8:2::2 GATEWAY=2001:db8:1::1 ICMP=icmpv6 PROTO=ipv6-icmp FAMILY=ip6 PROBE_REPLY=60
else
  SERVER=203.0.113.2 GATEWAY=10.1.0.1 ICMP=icmp PROTO=icmp FAMILY=ip PROBE_REPLY=40
fi
C=$P-client N=$P-nat S=$P-server W=$P-world
OUT=$(mktemp -d "/tmp/t2i-$P.XXXXXX")
fails=0

in_ns() { ip netns exec "$@"; }
ok()    { echo "  ok    $*"; }
bad()   { echo "  FAIL  $*"; fails=$((fails + 1)); }
check() { local name=$1; shift; if "$@" >"$OUT/check" 2>&1; then ok "$name"; else bad "$name"; sed 's/^/        /' "$OUT/check" | tail -5; fi; }
refute() { local name=$1; shift; if "$@" >"$OUT/check" 2>&1; then bad "$name"; else ok "$name"; fi; }

cleanup() {
  for ns in $C $N $S $W; do
    ip netns pids "$ns" 2>/dev/null | xargs -r kill 2>/dev/null
  done
  sleep 0.5
  for ns in $C $N $S $W; do
    ip netns pids "$ns" 2>/dev/null | xargs -r kill -9 2>/dev/null
    ip netns del "$ns" 2>/dev/null
  done
}

link() { # ns1 if1 addr1 ns2 if2 addr2 IPv6-prefix host1 host2
  ip -n "$1" link add "$2" type veth peer name "$5" netns "$4" || exit 1
  ip -n "$1" addr add "$3" dev "$2"; ip -n "$1" link set "$2" up
  ip -n "$4" addr add "$6" dev "$5"; ip -n "$4" link set "$5" up
  ip -n "$1" addr add "$7$8/64" dev "$2" nodad; ip -n "$4" addr add "$7$9/64" dev "$5" nodad
}

setup() {
  for ns in $C $N $S $W; do ip netns add "$ns" || exit 1; ip -n "$ns" link set lo up; done
  link $C eth0 10.1.0.2/24 $N lan 10.1.0.1/24 2001:db8:1:: 2 1
  link $N wan 203.0.113.1/24 $S eth0 203.0.113.2/24 2001:db8:2:: 1 2
  link $S eth1 198.51.100.1/24 $W eth0 198.51.100.2/24 2001:db8:3:: 1 2
  ip -n $C route add default via 10.1.0.1
  ip -n $C route add default via 2001:db8:1::1
  ip -n $S route add 2001:db8:1::/64 via 2001:db8:2::1
  in_ns $N sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
  in_ns $S sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
  in_ns $S nft -f - <<NFT
table ip nat { chain post { type nat hook postrouting priority srcnat; ip saddr 10.9.0.0/24 oifname eth1 masquerade; }; }
table ip6 nat { chain post { type nat hook postrouting priority srcnat; ip6 saddr fd09::/64 oifname eth1 masquerade; }; }
NFT
  in_ns $N nft -f - <<NFT
table ip nat { chain post { type nat hook postrouting priority srcnat; oifname wan masquerade; }; }
table inet filter {
  chain ping { type filter hook forward priority 10; meta l4proto != $PROTO counter drop; }
}
NFT
  # Deleted elements count towards the size until the kernel collects them, once a
  # second. With room for 65535 the NAT would drop replies above 500 Mbit/s or so.
  if [ "$nat" = strict ]; then in_ns $N nft -f - <<NFT
table $FAMILY strict {
  set pending { typeof $ICMP id . $ICMP sequence; flags dynamic,timeout; timeout 10s; size 1000000; }
  chain one_reply {
    type filter hook forward priority 0;
    $ICMP type echo-request update @pending { $ICMP id . $ICMP sequence } accept
    $ICMP type echo-reply $ICMP id . $ICMP sequence @pending delete @pending { $ICMP id . $ICMP sequence } accept
    $ICMP type echo-reply meta length > $PROBE_REPLY counter drop
    $ICMP type echo-reply drop
  }
}
NFT
  fi || exit 1
  if [ "$rtt" != 0 ] || [ "$loss" != 0 ]; then
    for dev in lan wan; do
      tc -n $N qdisc add dev $dev root netem delay $((rtt / 2))ms loss "$loss%" limit 20000 || exit 1
    done
  fi

  local cs ss
  cs=$("$BIN" genkey) ss=$("$BIN" genkey)
  cat >"$OUT/server.conf" <<CONF
[Interface]
PrivateKey = $ss
Address = 10.9.0.1/24, fd09::1/64
[Peer]
PublicKey = $("$BIN" pubkey <<<"$cs")
AllowedIPs = 10.9.0.2/32, fd09::2/128
CONF
  cat >"$OUT/client.conf" <<CONF
[Interface]
PrivateKey = $cs
Address = 10.9.0.2/24, fd09::2/64
Mode = ${MODE:-auto}
MaxWindow = ${MAX_WINDOW:-1024}
[Peer]
PublicKey = $("$BIN" pubkey <<<"$ss")
Endpoint = $SERVER
AllowedIPs = 0.0.0.0/0, ::/0
CONF
}

start() {
  # Not in_ns: a function would run in a subshell and $! would be its PID.
  ip netns exec $S "$SERVER_BIN" run -c "$OUT/server.conf" -stats 1s >"$OUT/server.log" 2>&1 & server_pid=$!
  sleep 0.5
  ip netns exec $C "$CLIENT_BIN" run -c "$OUT/client.conf" -stats 1s >"$OUT/client.log" 2>&1 & client_pid=$!
  for _ in $(seq 20); do in_ns $C ping -c1 -W1 10.9.0.1 >/dev/null 2>&1 && return 0; sleep 0.3; done
  return 1
}

wait_mode() {
  for _ in $(seq 40); do grep -q "$nat mode" "$OUT/client.log" && return 0; sleep 0.25; done
  cat "$OUT/client.log"; return 1
}

no_duplicates() { # an ordinary ping to the server's public address
  in_ns $C ping -c 5 -i 0.2 -s 200 $SERVER | tee "$OUT/ping"
  ! grep -qi dup "$OUT/ping" && { [ "$loss" != 0 ] || grep -q " 5 received" "$OUT/ping"; }
}

cat >"$OUT/tcp.py" <<'PY'
import hashlib, os, socket, sys
# The server sends N random bytes and their hash, then expects the same back.
role, size = sys.argv[1], int(sys.argv[2])
def recv(s, n):
    h, left = hashlib.sha256(), n
    while left:
        b = s.recv(min(left, 1 << 16))
        if not b: sys.exit("connection closed early")
        h.update(b); left -= len(b)
    return h.digest()
def exact(s, n):
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c: sys.exit("connection closed early")
        b += c
    return b
def send(s, n):
    data = os.urandom(n); s.sendall(data); s.sendall(hashlib.sha256(data).digest())
if role == "server":
    l = socket.create_server(("::", 5000), family=socket.AF_INET6, dualstack_ipv6=True); s, _ = l.accept()
    send(s, size); h = recv(s, size); assert exact(s, 32) == h, "upload corrupted"
    s.sendall(b"ok")
else:
    s = socket.create_connection((sys.argv[3], 5000), 10); s.settimeout(45)
    h = recv(s, size); assert exact(s, 32) == h, "download corrupted"
    send(s, size); assert exact(s, 2) == b"ok"
PY

tcp_both_ways() { # namespace of the server, its address, bytes
  in_ns $1 python3 "$OUT/tcp.py" server "$3" & sleep 0.5
  in_ns $C python3 "$OUT/tcp.py" client "$3" "$2"
}

# Surplus replies the strict NAT dropped. The smallest ones are not counted: they
# answer a mode probe, which asks for more replies than may get through.
strict_drops() { in_ns $N nft list chain $FAMILY strict one_reply | sed -n 's/.*length > [0-9]* counter packets \([0-9]*\).*/\1/p'; }

func() {
  refute "world is unreachable without the tunnel" sh -c "ip netns exec $C ping -c1 -W1 198.51.100.2 || ip netns exec $C ping -c1 -W1 2001:db8:3::2"
  check "tunnel comes up" start
  check "client detects $nat mode" wait_mode
  check "ping through the tunnel" in_ns $C ping -c 5 -i 0.2 -W 2 198.51.100.2
  check "full size packets fit" in_ns $C ping -c 5 -i 0.2 -W 2 -M do -s 1372 198.51.100.2
  check "ordinary ping gets one reply each" no_duplicates
  local bytes=$([ "$loss" = 0 ] && echo 30000000 || echo 2000000)
  check "TCP both ways, data intact" tcp_both_ways $W 198.51.100.2 $bytes
  check "full size ping over IPv6" in_ns $C ping -c 5 -i 0.2 -W 2 -M do -s 1352 2001:db8:3::2
  check "TCP both ways over IPv6, data intact" tcp_both_ways $W 2001:db8:3::2 $bytes
  if [ "$nat" = strict ]; then
    local dropped=$(strict_drops)
    check "server never replies twice to a request ($dropped surplus)" [ "$dropped" = 0 ]
  fi
  sleep 7
  check "server reaches an idle client" in_ns $S ping -c 5 -i 0.2 -W 2 10.9.0.2
  check "route to the server is pinned" sh -c "ip -n $C -$OUTER route show $SERVER | grep -q 'via $GATEWAY'"
  refute "no panic or error in the logs" grep -iE "panic|fatal|error|failed" "$OUT/client.log" "$OUT/server.log"
  kill -TERM $client_pid $server_pid
  check "client exits cleanly" wait $client_pid
  check "server exits cleanly" wait $server_pid
  refute "pinned route is gone" sh -c "ip -n $C -$OUTER route show $SERVER | grep -q via"
  check "kernel answers pings again" sh -c "ip netns exec $S sysctl -n net.ipv4.icmp_echo_ignore_all net.ipv6.icmp.echo_ignore_all | xargs | grep -qx '0 0'"
}

# A client that wrongly uses loose mode has to lose replies, or the check for
# surplus replies in func proves nothing.
control() {
  start
  in_ns $S ping -c 50 -i 0.01 -W 1 10.9.0.2 >/dev/null
  local dropped=$(strict_drops)
  check "strict NAT drops surplus replies of a loose client ($dropped dropped)" [ "$dropped" -gt 0 ]
}

roam() {
  check "tunnel comes up" start
  check "client detects $nat mode" wait_mode
  local new=203.0.113.9
  if [ $FAMILY = ip6 ]; then
    # No NAT hides it when the client itself gets a new address.
    new=2001:db8:1::9
    ip -n $C addr add $new/64 dev eth0 nodad
    ip -n $C addr del 2001:db8:1::2/64 dev eth0
  else
    # Removing the address makes the NAT forget the flow and give it a new one.
    ip -n $N addr add $new/24 dev wan
    ip -n $N addr del 203.0.113.1/24 dev wan
    # Removing the first address of a subnet usually removes the others as well.
    ip -n $N addr show dev wan | grep -q $new || ip -n $N addr add $new/24 dev wan
  fi
  check "tunnel survives a new public address" in_ns $C ping -c 10 -i 0.3 -W 2 198.51.100.2
  check "server sees the new address" sh -c "sleep 1.5; tail -2 '$OUT/server.log' | grep -q '$new#'"
  kill -TERM $server_pid; wait $server_pid
  ip netns exec $S "$SERVER_BIN" run -c "$OUT/server.conf" -stats 1s >"$OUT/server2.log" 2>&1 & server_pid=$!
  local t0=$SECONDS
  while [ $((SECONDS - t0)) -lt 40 ]; do in_ns $C ping -c1 -W1 10.9.0.1 >/dev/null 2>&1 && break; done
  check "tunnel recovers from a server restart ($((SECONDS - t0)) s)" in_ns $C ping -c 3 -i 0.2 -W 2 198.51.100.2
  # A failure has to end the process with an error, but not without cleaning up.
  ip -n $C link del t2i0
  check "client stops when its interface disappears" timeout 5 tail --pid=$client_pid -s 0.2 -f /dev/null
  wait $client_pid; local code=$?
  check "client reports the failure (exit code $code)" [ $code = 1 ]
  refute "pinned route is gone" sh -c "ip -n $C -$OUTER route show $SERVER | grep -q via"
}

idle() {
  start && wait_mode >/dev/null || bad "tunnel does not come up"
  local d=/sys/class/net/wan/statistics
  sleep 6 # let the quick probes finish
  local before after
  before=$(in_ns $N sh -c "cat $d/tx_packets $d/tx_bytes" | xargs)
  sleep 20
  after=$(in_ns $N sh -c "cat $d/tx_packets $d/tx_bytes" | xargs)
  set -- $before $after
  echo "  idle client sends $((($3 - $1) * 60 / 20)) packets, $((($4 - $2) * 60 / 20)) bytes per minute"
  echo "  direct $(in_ns $C ping -q -c 50 -i 0.02 $SERVER | tail -1)"
  echo "  tunnel $(in_ns $C ping -q -c 50 -i 0.02 10.9.0.1 | tail -1)"
}

speed() {
  start || { bad "tunnel does not come up"; return; }
  wait_mode >/dev/null || bad "wrong mode"
  in_ns $W iperf3 -s -D --logfile "$OUT/iperf-server.log"; sleep 0.3
  for dir in download upload; do
    in_ns $C iperf3 -c 198.51.100.2 -t 4 -O 1 -J $([ $dir = download ] && echo -R) >"$OUT/$dir.json"
    python3 - "$OUT/$dir.json" $dir <<'PY'
import json, sys
e = json.load(open(sys.argv[1]))["end"]
print(f"  {sys.argv[2]:9} {e['sum_received']['bits_per_second']/1e6:7.1f} Mbit/s, {e['sum_sent'].get('retransmits', 0)} TCP retransmits")
PY
  done
  grep -oE "window=[0-9]+" "$OUT/client.log" | sort -t= -k2 -n | tail -1 | sed 's/^/  largest /'
  grep -oE "dropped=[0-9]+" "$OUT/server.log" | tail -1 | sed 's/^/  server queue /'
  [ "$nat" = strict ] && echo "  strict NAT dropped $(strict_drops) replies"
}

trap cleanup EXIT
setup
echo "$P: $nat NAT, RTT $rtt ms, loss $loss% each way"
"$what"
echo "  logs in $OUT"
[ $fails = 0 ] && echo "$P: PASS" || { echo "$P: $fails FAILED"; exit 1; }
