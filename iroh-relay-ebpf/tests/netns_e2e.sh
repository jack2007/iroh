#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
  SUDO=""
else
  if ! command -v sudo >/dev/null 2>&1 || ! sudo -n true 2>/dev/null; then
    echo "ERROR: root or passwordless sudo (-n) is required to manage network namespaces." >&2
    exit 1
  fi
  SUDO="sudo -n"
fi

EBPF_OBJ="${EBPF_OBJ:-$REPO_ROOT/iroh-relay-ebpf/target/iroh-relay-ebpf.o}"
if [[ ! -f "$EBPF_OBJ" ]]; then
  echo "Building eBPF ELF object at $EBPF_OBJ..."
  "$REPO_ROOT/iroh-relay-ebpf/build.sh"
fi

if [[ -z "${RELAY_BIN:-}" || -z "${TESTER_BIN:-}" ]]; then
  if [[ -x "$REPO_ROOT/target/debug/iroh-relay" && -x "$REPO_ROOT/target/debug/examples/udp_relay_echo" ]]; then
    RELAY_BIN="${RELAY_BIN:-$REPO_ROOT/target/debug/iroh-relay}"
    TESTER_BIN="${TESTER_BIN:-$REPO_ROOT/target/debug/examples/udp_relay_echo}"
  elif [[ -x "$REPO_ROOT/target/release/iroh-relay" && -x "$REPO_ROOT/target/release/examples/udp_relay_echo" ]]; then
    RELAY_BIN="${RELAY_BIN:-$REPO_ROOT/target/release/iroh-relay}"
    TESTER_BIN="${TESTER_BIN:-$REPO_ROOT/target/release/examples/udp_relay_echo}"
  else
    echo "Building iroh-relay and udp_relay_echo example..."
    cargo build --manifest-path "$REPO_ROOT/Cargo.toml" \
      -p iroh-relay \
      --features server,metrics,ebpf-fastpath \
      --bin iroh-relay \
      --example udp_relay_echo
    RELAY_BIN="${RELAY_BIN:-$REPO_ROOT/target/debug/iroh-relay}"
    TESTER_BIN="${TESTER_BIN:-$REPO_ROOT/target/debug/examples/udp_relay_echo}"
  fi
fi

KVER="$(uname -r | cut -d- -f1)"
KMAJ="$(echo "$KVER" | cut -d. -f1)"
KMIN="$(echo "$KVER" | cut -d. -f2)"
if (( KMAJ < 5 || (KMAJ == 5 && KMIN < 10) )); then
  echo "ERROR: kernel $(uname -r) < 5.10 is unsupported by eBPF TC fastpath" >&2
  exit 1
fi
if (( KMAJ < 6 || (KMAJ == 6 && KMIN < 6) )); then
  ALLOW_LEGACY_TC=true
else
  ALLOW_LEGACY_TC=false
fi

NS_PREFIX="iroh_ebpf_$$"
NS_R="${NS_PREFIX}_r"
NS_C1="${NS_PREFIX}_c1"
NS_C2="${NS_PREFIX}_c2"
WORKDIR="$(mktemp -d /tmp/iroh-ebpf-netns-e2e.XXXXXX)"

cleanup() {
  set +e
  if [[ -n "${RELAY_PID:-}" ]]; then
    $SUDO kill "$RELAY_PID" 2>/dev/null || true
    wait "$RELAY_PID" 2>/dev/null || true
  fi
  for ns in "$NS_R" "$NS_C1" "$NS_C2"; do
    $SUDO ip netns pids "$ns" 2>/dev/null | xargs -r $SUDO kill -9 2>/dev/null || true
    $SUDO ip netns del "$ns" 2>/dev/null || true
  done
  rm -rf "$WORKDIR"
}
trap cleanup EXIT

for ns in "$NS_R" "$NS_C1" "$NS_C2"; do
  $SUDO ip netns add "$ns"
  $SUDO ip netns exec "$ns" ip link set lo up
done

# Create dual veth links: ns_c1 <-> ns_r <-> ns_c2
$SUDO ip link add veth_c1 type veth peer name veth_r1
$SUDO ip link add veth_c2 type veth peer name veth_r2
$SUDO ip link set veth_c1 netns "$NS_C1"
$SUDO ip link set veth_r1 netns "$NS_R"
$SUDO ip link set veth_c2 netns "$NS_C2"
$SUDO ip link set veth_r2 netns "$NS_R"

$SUDO ip netns exec "$NS_R" ip addr add 10.201.1.1/24 dev veth_r1
$SUDO ip netns exec "$NS_R" ip addr add fd00:201:1::1/64 dev veth_r1 nodad
$SUDO ip netns exec "$NS_R" ip link set veth_r1 up

$SUDO ip netns exec "$NS_R" ip addr add 10.201.2.1/24 dev veth_r2
$SUDO ip netns exec "$NS_R" ip addr add fd00:201:2::1/64 dev veth_r2 nodad
$SUDO ip netns exec "$NS_R" ip link set veth_r2 up

$SUDO ip netns exec "$NS_C1" ip addr add 10.201.1.2/24 dev veth_c1
$SUDO ip netns exec "$NS_C1" ip addr add fd00:201:1::2/64 dev veth_c1 nodad
$SUDO ip netns exec "$NS_C1" ip link set veth_c1 up

$SUDO ip netns exec "$NS_C2" ip addr add 10.201.2.2/24 dev veth_c2
$SUDO ip netns exec "$NS_C2" ip addr add fd00:201:2::2/64 dev veth_c2 nodad
$SUDO ip netns exec "$NS_C2" ip link set veth_c2 up

# 802.1Q VLAN 100 on veth_r1 <-> veth_c1
$SUDO ip netns exec "$NS_R" ip link add link veth_r1 name veth_r1.100 type vlan id 100
$SUDO ip netns exec "$NS_R" ip addr add 10.201.100.1/24 dev veth_r1.100
$SUDO ip netns exec "$NS_R" ip link set veth_r1.100 up

$SUDO ip netns exec "$NS_C1" ip link add link veth_c1 name veth_c1.100 type vlan id 100
$SUDO ip netns exec "$NS_C1" ip addr add 10.201.100.2/24 dev veth_c1.100
$SUDO ip netns exec "$NS_C1" ip addr add 10.201.100.3/24 dev veth_c1.100
$SUDO ip netns exec "$NS_C1" ip link set veth_c1.100 up

for ns_if in "$NS_R:veth_r1" "$NS_R:veth_r2" "$NS_R:veth_r1.100" "$NS_C1:veth_c1" "$NS_C2:veth_c2"; do
  ns="${ns_if%%:*}"
  iface="${ns_if#*:}"
  $SUDO ip netns exec "$ns" ethtool -K "$iface" rx-udp-gro-forwarding off 2>/dev/null || true
done

# Settle L2/NDP/ARP before starting relay
$SUDO ip netns exec "$NS_C1" ping -c 1 -W 2 10.201.1.1 >/dev/null
$SUDO ip netns exec "$NS_C1" ping -6 -c 1 -W 2 fd00:201:1::1 >/dev/null
$SUDO ip netns exec "$NS_C2" ping -c 1 -W 2 10.201.2.1 >/dev/null
$SUDO ip netns exec "$NS_C2" ping -6 -c 1 -W 2 fd00:201:2::1 >/dev/null
$SUDO ip netns exec "$NS_C1" ping -c 1 -W 2 10.201.100.1 >/dev/null

cat > "$WORKDIR/relay.toml" <<EOF
enable_relay = true
http_bind_addr = "[::]:18080"
enable_quic_addr_discovery = false
enable_metrics = true
metrics_bind_addr = "127.0.0.1:19090"
relay_urls = [
  "http://10.201.1.1:18080/",
  "http://10.201.2.1:18080/",
  "http://[fd00:201:1::1]:18080/",
  "http://[fd00:201:2::1]:18080/",
  "http://10.201.100.1:18080/",
]

[udp_relay]
bind_addrs = ["0.0.0.0:13341", "[::]:13341"]
advertised_same_host_port = 13341
max_udp_payload = 1400

[udp_relay.ebpf]
elf_path = "$EBPF_OBJ"
interfaces = ["veth_r1", "veth_r2"]
strict = true
allow_legacy_tc = $ALLOW_LEGACY_TC
drop_capabilities = true
EOF

$SUDO ip netns exec "$NS_R" env RUST_LOG=info "$RELAY_BIN" --dev --config-path "$WORKDIR/relay.toml" > "$WORKDIR/relay.log" 2>&1 &
RELAY_PID=$!

metric_val() {
  local name="$1"
  $SUDO ip netns exec "$NS_R" curl -fsS http://127.0.0.1:19090/metrics |
    awk -v k="$name" '$1 == k { print int($2); found=1; exit } END { if (!found) print 0 }'
}

# Wait up to 10s for relay + metrics
enabled=0
for _ in $(seq 1 50); do
  if ! kill -0 "$RELAY_PID" 2>/dev/null; then
    cat "$WORKDIR/relay.log" >&2
    echo "ERROR: iroh-relay exited prematurely" >&2
    exit 1
  fi
  enabled="$($SUDO ip netns exec "$NS_R" curl -fsS http://127.0.0.1:19090/metrics 2>/dev/null | awk '$1 == "relayserver_ebpf_fastpath_enabled" { print int($2) }' || echo 0)"
  if [[ "$enabled" -eq 1 ]]; then
    break
  fi
  sleep 0.2
done

if [[ "$enabled" -ne 1 ]]; then
  cat "$WORKDIR/relay.log" >&2
  echo "ERROR: relayserver_ebpf_fastpath_enabled != 1 (got '$enabled')" >&2
  exit 1
fi
echo "[PASS] 1. Relay started with eBPF fastpath enabled (allow_legacy_tc=$ALLOW_LEGACY_TC)"

wait_echo_id() {
  local logfile="$1"
  for _ in $(seq 1 50); do
    if grep -q "READY role=echo endpoint_id=" "$logfile" 2>/dev/null; then
      grep -oE 'endpoint_id=[^ ]+' "$logfile" | head -n1 | cut -d= -f2
      return 0
    fi
    sleep 0.2
  done
  cat "$logfile" >&2 || true
  echo "ERROR: timed out waiting for echo READY in $logfile" >&2
  return 1
}

assert_blast_rx() {
  local summary="$1"
  local expected_rx="$2"
  local actual_rx
  actual_rx="$(echo "$summary" | grep -oE 'rx=[0-9]+' | cut -d= -f2)"
  if [[ "${actual_rx:-0}" -ne "$expected_rx" ]]; then
    echo "ERROR: expected rx=$expected_rx, got '$summary'" >&2
    return 1
  fi
}

# Test 2: IPv6 <-> IPv6 cross-veth fastpath & checksum integrity
BEFORE_TX="$(metric_val relayserver_ebpf_fastpath_tx_packets_total)"
BEFORE_CSUM_ERR="$($SUDO ip netns exec "$NS_C2" nstat -az Udp6InCsumErrors | awk '/Udp6InCsumErrors/{print int($2)} END{if(NR==0) print 0}')"
$SUDO ip netns exec "$NS_C2" "$TESTER_BIN" echo --relay-url "http://[fd00:201:2::1]:18080/" --seed 1 --prefer-ipv6 --duration-secs 12 > "$WORKDIR/c2_v6.log" 2>&1 &
ECHO_PID=$!
C2_ID="$(wait_echo_id "$WORKDIR/c2_v6.log")"
BLAST_OUT="$($SUDO ip netns exec "$NS_C1" "$TESTER_BIN" blast --relay-url "http://[fd00:201:1::1]:18080/" --seed 2 --peer "$C2_ID" --count 300 --rate-pps 300 --payload-size 128 --prefer-ipv6)"
echo "  C1-1: $BLAST_OUT"
assert_blast_rx "$BLAST_OUT" 300
kill "$ECHO_PID" 2>/dev/null || true
wait "$ECHO_PID" 2>/dev/null || true
AFTER_TX="$(metric_val relayserver_ebpf_fastpath_tx_packets_total)"
AFTER_CSUM_ERR="$($SUDO ip netns exec "$NS_C2" nstat -az Udp6InCsumErrors | awk '/Udp6InCsumErrors/{print int($2)} END{if(NR==0) print 0}')"
DELTA_TX=$((AFTER_TX - BEFORE_TX))
DELTA_CSUM=$((AFTER_CSUM_ERR - BEFORE_CSUM_ERR))
if (( DELTA_TX < 590 )); then
  echo "ERROR: expected IPv6 cross-veth fastpath delta >= 590, got $DELTA_TX" >&2
  exit 1
fi
if (( DELTA_CSUM != 0 )); then
  echo "ERROR: Udp6InCsumErrors increased by $DELTA_CSUM" >&2
  exit 1
fi
echo "[PASS] 2. IPv6<->IPv6 cross-veth fastpath (delta_fastpath_tx=$DELTA_TX, Udp6InCsumErrors_delta=0)"

# Test 3: IPv4 <-> IPv6 cross-AF fallback
BEFORE_XAF="$(metric_val relayserver_ebpf_pass_cross_af_total)"
$SUDO ip netns exec "$NS_C2" "$TESTER_BIN" echo --relay-url "http://[fd00:201:2::1]:18080/" --seed 1 --prefer-ipv6 --duration-secs 12 > "$WORKDIR/c2_xaf.log" 2>&1 &
ECHO_PID=$!
C2_ID="$(wait_echo_id "$WORKDIR/c2_xaf.log")"
BLAST_OUT="$($SUDO ip netns exec "$NS_C1" "$TESTER_BIN" blast --relay-url "http://10.201.1.1:18080/" --seed 3 --peer "$C2_ID" --count 100 --rate-pps 200 --payload-size 128)"
echo "  C1-2: $BLAST_OUT"
assert_blast_rx "$BLAST_OUT" 100
kill "$ECHO_PID" 2>/dev/null || true
wait "$ECHO_PID" 2>/dev/null || true
AFTER_XAF="$(metric_val relayserver_ebpf_pass_cross_af_total)"
DELTA_XAF=$((AFTER_XAF - BEFORE_XAF))
if (( DELTA_XAF < 200 )); then
  echo "ERROR: expected pass_cross_af delta >= 200, got $DELTA_XAF" >&2
  exit 1
fi
echo "[PASS] 3. IPv4<->IPv6 cross-AF fallback (100/100 echoed, delta_pass_cross_af=$DELTA_XAF)"

# Test 4: IPv4 cross-veth bpf_redirect_neigh
BEFORE_TX="$(metric_val relayserver_ebpf_fastpath_tx_packets_total)"
$SUDO ip netns exec "$NS_C2" "$TESTER_BIN" echo --relay-url "http://10.201.2.1:18080/" --seed 4 --duration-secs 12 > "$WORKDIR/c2_v4.log" 2>&1 &
ECHO_PID=$!
C2_ID="$(wait_echo_id "$WORKDIR/c2_v4.log")"
BLAST_OUT="$($SUDO ip netns exec "$NS_C1" "$TESTER_BIN" blast --relay-url "http://10.201.1.1:18080/" --seed 5 --peer "$C2_ID" --count 300 --rate-pps 300 --payload-size 128)"
echo "  C1-3: $BLAST_OUT"
assert_blast_rx "$BLAST_OUT" 300
kill "$ECHO_PID" 2>/dev/null || true
wait "$ECHO_PID" 2>/dev/null || true
AFTER_TX="$(metric_val relayserver_ebpf_fastpath_tx_packets_total)"
DELTA_TX=$((AFTER_TX - BEFORE_TX))
if (( DELTA_TX < 590 )); then
  echo "ERROR: expected IPv4 cross-veth fastpath delta >= 590, got $DELTA_TX" >&2
  exit 1
fi
echo "[PASS] 4. IPv4 cross-veth bpf_redirect_neigh fastpath (delta_fastpath_tx=$DELTA_TX)"

# Test 5: 802.1Q VLAN 100 same-parent and cross-if fallback
$SUDO ip netns exec "$NS_C1" "$TESTER_BIN" echo --relay-url "http://10.201.100.1:18080/" --seed 6 --duration-secs 12 > "$WORKDIR/c1_vlan.log" 2>&1 &
ECHO_PID=$!
VLAN_ID="$(wait_echo_id "$WORKDIR/c1_vlan.log")"
BLAST_OUT="$($SUDO ip netns exec "$NS_C1" "$TESTER_BIN" blast --relay-url "http://10.201.100.1:18080/" --seed 7 --peer "$VLAN_ID" --count 200 --rate-pps 200 --payload-size 128)"
echo "  C1-4: $BLAST_OUT"
assert_blast_rx "$BLAST_OUT" 200
kill "$ECHO_PID" 2>/dev/null || true
wait "$ECHO_PID" 2>/dev/null || true

$SUDO ip netns exec "$NS_C2" "$TESTER_BIN" echo --relay-url "http://10.201.2.1:18080/" --seed 8 --duration-secs 12 > "$WORKDIR/c2_xvlan.log" 2>&1 &
ECHO_PID=$!
C2_ID="$(wait_echo_id "$WORKDIR/c2_xvlan.log")"
BLAST_OUT="$($SUDO ip netns exec "$NS_C1" "$TESTER_BIN" blast --relay-url "http://10.201.100.1:18080/" --seed 9 --peer "$C2_ID" --count 100 --rate-pps 200 --payload-size 128)"
echo "  C1-5: $BLAST_OUT"
assert_blast_rx "$BLAST_OUT" 100
kill "$ECHO_PID" 2>/dev/null || true
wait "$ECHO_PID" 2>/dev/null || true
echo "[PASS] 5. 802.1Q VLAN 100 same-parent (200/200) & cross-if fallback (100/100)"

# Test 6: Non-relay TCP/HTTP traffic never pollutes pass_gso
for _ in $(seq 1 20); do
  $SUDO ip netns exec "$NS_C1" curl -s -o /dev/null http://10.201.1.1:18080/ || true
done
PASS_GSO="$(metric_val relayserver_ebpf_pass_gso_total)"
if (( PASS_GSO != 0 )); then
  echo "ERROR: expected relayserver_ebpf_pass_gso_total == 0, got $PASS_GSO" >&2
  exit 1
fi
echo "[PASS] 6. Non-relay TCP/HTTP GSO purity check (relayserver_ebpf_pass_gso_total=0)"

echo ""
echo "ALL 6 NETNS E2E EBPF TESTS PASSED!"
