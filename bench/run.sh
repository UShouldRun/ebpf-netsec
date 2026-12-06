#!/usr/bin/env bash
# M4 benchmark harness: fw (XDP) vs nftables vs no filter, one machine, as root.
#
#   flood:   pktgen in netns "fwb" sends 60-byte UDP from the blocked source over a veth pair.
#   receive: GRO on (and TSO off on the sender, or veth skips NAPI for non-local packets), so
#            veth takes every packet through NAPI in all modes, and threaded NAPI, so that poll
#            (where XDP, nftables and the stack all run) is one kernel thread pinned to its own
#            CPU. Its exact run time is the receive cost. Latency is measured with threaded NAPI
#            off (the poll runs in softirq, as with a real NIC): a thread wake-up would dominate.
#   modes:   none (no filter: packets reach UDP and find no socket), nft (netdev ingress hook,
#            interval set), xdp (fw, layer 1 only).
#   metrics: drop rate per receive core, CPU ns per packet, receive CPU at fixed rates,
#            legitimate loss during a flood, ping RTT, rule load and update time, CIDR map
#            memory, drop-log loss, fw's own CPU with the self-audit off and on; per
#            rule-set size.
#
#   netns "fwb" (10.202.0.2 good, 10.202.0.3 bad) --veth--> fwb0 (10.202.0.1, filter)
#
# usage: sudo bench/run.sh [-g] [-a] [-r runs] [-d secs] [-c cpu] [-C cpu] [-n "sizes"] [-p "rates"] [-o dir]
#   -g  generic XDP          -a  only fw's own CPU, self-audit off and on (no flood, no nftables)
#   -r  repetitions (5)      -d  seconds per measurement (5)
#   -c  pktgen CPU (2)       -C  receive CPU (4)       -n  rule-set sizes ("1000 10000 100000")
#   -p  fixed rates for CPU, pps ("250000 1000000")   -o  output dir (build/bench-<time>)
#
# Results: <dir>/results.csv (one row per measurement), <dir>/summary.md, <dir>/env.txt.

set -euo pipefail
IFS=$'\n\t'
cd "$(dirname "$0")/.."

root=$PWD
fw=$root/build/fw
probe=( python3 "$root/bench/probe.py" )
ns=fwb
host_if=fwb0
peer_if=fwb1
host=10.202.0.1
good=10.202.0.2
bad=10.202.0.3
update_ip=203.0.113.1 # TEST-NET-3: outside every generated rule set

gflag=()
audit_only=false
runs=5
dur=5
cpu=2
rx_cpu=4
sizes="1000 10000 100000"
rates="250000 1000000"
out=$root/build/bench-$(date +%Y%m%d-%H%M%S)

usage() {
  sed -n '2,/^$/s/^# \{0,1\}//p' "$0" >&2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -g) gflag=( -g ); shift ;;
    -a) audit_only=true; shift ;;
    -r) runs="$2"; shift 2 ;;
    -d) dur="$2"; shift 2 ;;
    -c) cpu="$2"; shift 2 ;;
    -C) rx_cpu="$2"; shift 2 ;;
    -n) sizes="$2"; shift 2 ;;
    -p) rates="$2"; shift 2 ;;
    -o) out="$2"; shift 2 ;;
    -h) usage; exit 0 ;;
    *) usage; exit 1 ;;
  esac
done

fw_pid=""
pg_pid=""
log=""

# ================# HELPERS #================

now_ns() {
  date +%s%N
}

record() { # mode rules metric run value unit
  printf '%s,%s,%s,%s,%s,%s\n' "$@" >> "$out/results.csv"
}

count() { # file pattern → matching lines (0 if none)
  grep -c "$2" "$1" 2>/dev/null || true
}

wait_for() { # file pattern n secs: until pattern appears n times, or fw exits
  local i
  for (( i = 0; i < $4 * 10; i++ )); do
    if [[ "$(count "$1" "$2")" -ge "$3" ]]; then
      return 0
    fi

    kill -0 "$fw_pid" 2>/dev/null || return 1
    sleep 0.1
  done

  return 1
}

# ================# PKTGEN #================

pg() { # file command: write one pktgen command inside the namespace
  ip netns exec "$ns" sh -c 'echo "$1" > "/proc/net/pktgen/$0"' "$1" "$2"
}

pg_setup() { # rate in pps, 0 = as fast as possible
  local c
  pg "kpktgend_$cpu" rem_device_all
  pg "kpktgend_$cpu" "add_device $peer_if"

  for c in "count 0" "clone_skb 0" "pkt_size 60" "dst $host" "dst_mac $host_mac" \
           "src_min $bad" "src_max $bad" "udp_src_min 9" "udp_src_max 9" \
           "udp_dst_min 9" "udp_dst_max 9"; do
    pg "$peer_if" "$c"
  done

  if [[ "$1" -gt 0 ]]; then
    pg "$peer_if" "ratep $1"
  else
    pg "$peer_if" "delay 0"
  fi
}

pg_start() {
  ip netns exec "$ns" sh -c 'echo start > /proc/net/pktgen/pgctrl' &
  pg_pid=$!
  sleep 1 # warm-up: measure the steady state only
}

pg_stop() {
  ip netns exec "$ns" sh -c 'echo stop > /proc/net/pktgen/pgctrl' || true
  wait "$pg_pid" 2>/dev/null || true
  pg_pid=""
}

pg_sent() { # packets pktgen has sent so far in this run
  ip netns exec "$ns" cat "/proc/net/pktgen/$peer_if" | sed -n 's/.*pkts-sofar: \([0-9]*\).*/\1/p'
}

# ================# RECEIVE THREAD #================

rx_pids() { # the threaded-NAPI poll threads of the filtered interface
  ps -eo pid=,comm= | awk -v want="napi/$host_if-" 'index($2, want) == 1 { print $1 }'
}

rx_pin() { # (re)pin them: attaching XDP may recreate the NAPI instance
  local pid
  for pid in $(rx_pids); do
    taskset -pc "$rx_cpu" "$pid" > /dev/null
  done
}

rx_runtime() { # ns the receive threads have run
  local pids
  mapfile -t pids < <(rx_pids)
  if [[ ${#pids[@]} -eq 0 ]]; then
    echo "no napi/$host_if thread: threaded NAPI is off" >&2
    exit 1
  fi

  "${probe[@]}" runtime "${pids[@]}"
}

fw_runtime() { # ns fw's threads have run
  local pids
  mapfile -t pids < <(ls "/proc/$fw_pid/task")
  "${probe[@]}" runtime "${pids[@]}"
}

# ================# FILTERS #================

dropped() { # mode → packets the filter has dropped (none: packets that reached UDP)
  case "$1" in
    none) "${probe[@]}" snmp Udp NoPorts ;;
    nft)  nft -j list counter netdev fwbench dropped | "${probe[@]}" sum packets ;;
    xdp)  bpftool map lookup name fw_counters key 0 0 0 0 -j | "${probe[@]}" sum packets ;;
  esac
}

start_xdp() { # rules-file size [audit secs] → starts fw, records its start-up
  local audit="${3:-0}" t0 t1
  log="$out/fw-$2-t$audit.err"
  t0=$(now_ns)
  "$fw" -i "$host_if" -r "$1" -n $(( $2 + 64 )) -t "$audit" "${gflag[@]}" > "${log%.err}.out" 2> "$log" &
  fw_pid=$!

  if ! wait_for "$log" 'rules loaded' 1 120; then
    echo "fw did not start:" >&2
    cat "$log" >&2
    exit 1
  fi

  t1=$(now_ns)
  if [[ "$audit" -ne 0 ]]; then
    return 0 # start-up is measured with the audit off, as in every other measurement
  fi

  record xdp "$2" start_ms "$run" "$(( (t1 - t0) / 1000000 ))" ms
  record xdp "$2" load_ms "$run" "$(sed -n 's/.*rules loaded in \([0-9.]*\) ms.*/\1/p' "$log")" ms
  record xdp "$2" map_bytes "$run" \
    "$(bpftool map show name fw_cidr -j | "${probe[@]}" sum bytes_memlock)" bytes
}

stop_xdp() {
  if [[ -n "$fw_pid" ]]; then
    kill "$fw_pid" 2>/dev/null || true
    wait "$fw_pid" 2>/dev/null || true
  fi

  fw_pid=""
}

start_nft() { # nft-script size
  local t0 t1
  t0=$(now_ns)
  nft -f "$1"
  t1=$(now_ns)
  record nft "$2" load_ms "$run" "$(( (t1 - t0) / 1000000 ))" ms
}

stop_nft() {
  nft delete table netdev fwbench 2>/dev/null || true
}

# ================# MEASUREMENTS #================

window() { # mode: sample counters for one measurement window → sets d_drop d_sent d_rx d_ns
  local c0 c1 s0 s1 r0 r1 t0 t1

  c0=$(dropped "$1"); s0=$(pg_sent); r0=$(rx_runtime); t0=$(now_ns)
  sleep "$dur"
  c1=$(dropped "$1"); s1=$(pg_sent); r1=$(rx_runtime); t1=$(now_ns)

  d_drop=$(( c1 - c0 ))
  d_sent=$(( s1 - s0 ))
  d_rx=$(( r1 - r0 ))
  d_ns=$(( t1 - t0 ))

  # Packets handled without the receive thread running: they bypassed NAPI, so the CPU figure
  # would read 0 and mean nothing.
  if [[ "$d_drop" -gt 0 && "$d_rx" -eq 0 ]]; then
    echo "$1: packets were handled outside the napi/$host_if thread; receive CPU not measurable" >&2
    exit 1
  fi
}

per_s() { # count → per second over the last window
  echo $(( $1 * 1000000000 / d_ns ))
}

pct() { # ns of CPU → percent of the last window
  awk -v r="$1" -v t="$d_ns" 'BEGIN { printf "%.2f", 100 * r / t }'
}

measure_flood() { # mode rules: drop rate at full speed, its CPU cost, legitimate loss meanwhile
  local loss ping_pid

  rx_pin
  pg_setup 0
  pg_start
  ip netns exec "$ns" ping -q -n -I "$good" -c 100 -i 0.01 -W 1 "$host" > "$out/ping-flood" 2>&1 &
  ping_pid=$!
  window "$1"
  wait "$ping_pid" || true
  pg_stop

  record "$1" "$2" drop_pps "$run" "$(per_s "$d_drop")" pps
  record "$1" "$2" tx_pps "$run" "$(per_s "$d_sent")" pps
  record "$1" "$2" rx_cpu_pct_max "$run" "$(pct "$d_rx")" %
  record "$1" "$2" ns_per_pkt "$run" \
    "$(awk -v r="$d_rx" -v n="$d_drop" 'BEGIN { printf "%.1f", n ? r / n : 0 }')" ns

  loss=$(sed -n 's/.* \([0-9.]*\)% packet loss.*/\1/p' "$out/ping-flood")
  record "$1" "$2" legit_loss_pct "$run" "${loss:-100}" %
}

measure_cpu() { # mode rules: receive CPU at each fixed rate
  local rate

  rx_pin
  for rate in ${rates// /$'\n'}; do
    pg_setup "$rate"
    pg_start
    window "$1"
    pg_stop

    record "$1" "$2" "rx_cpu_pct_at_$rate" "$run" "$(pct "$d_rx")" %
    record "$1" "$2" "drop_pps_at_$rate" "$run" "$(per_s "$d_drop")" pps
  done
}

measure_latency() { # mode rules: RTT of allowed traffic, no flood, NAPI in softirq
  local rtt avg mdev

  echo 0 > "/sys/class/net/$host_if/threaded"
  rtt=$(ip netns exec "$ns" ping -q -n -I "$good" -c 500 -i 0.002 "$host" | sed -n 's/^rtt [^=]*= //p')
  echo 1 > "/sys/class/net/$host_if/threaded"

  IFS='/' read -r _ avg _ mdev <<< "${rtt% ms}"
  record "$1" "$2" rtt_avg_ms "$run" "$avg" ms
  record "$1" "$2" rtt_mdev_ms "$run" "$mdev" ms
}

measure_update() { # mode rules rules-file: time to add one rule to a running filter
  local t0 t1 n

  if [[ "$1" == nft ]]; then
    t0=$(now_ns)
    nft add element netdev fwbench block "{ $update_ip }"
    t1=$(now_ns)
    record nft "$2" update_ms "$run" "$(awk -v d=$(( t1 - t0 )) 'BEGIN { printf "%.3f", d / 1e6 }')" ms

    return
  fi

  # fw applies a rule file whole: adding one rule means a reload of all of them.
  echo "cidr $update_ip/32" >> "$3"
  n=$(count "$log" 'reload:')
  kill -HUP "$fw_pid"
  wait_for "$log" 'reload:' $(( n + 1 )) 120 || true
  record xdp "$2" update_ms "$run" "$(sed -n 's/.*reload: ok .* in \([0-9.]*\) ms.*/\1/p' "$log" | tail -1)" ms
}

measure_fw_cpu() { # rules metric: fw's own CPU over one window with no traffic (% of one core)
  local r0 r1 t0 t1

  r0=$(fw_runtime); t0=$(now_ns)
  sleep "$dur"
  r1=$(fw_runtime); t1=$(now_ns)

  record xdp "$1" "$2" "$run" \
    "$(awk -v r=$(( r1 - r0 )) -v t=$(( t1 - t0 )) 'BEGIN { printf "%.3f", 100 * r / t }')" %
}

measure_log_loss() { # rules: events the ring buffer could not take, over this fw's life
  local n
  n=$(count "${log%.err}.out" 'drop log:')
  kill -USR1 "$fw_pid"
  wait_for "${log%.err}.out" 'drop log:' $(( n + 1 )) 10 || true
  record xdp "$1" log_lost "$run" \
    "$(sed -n 's/^drop log: \([0-9]*\) events lost.*/\1/p' "${log%.err}.out" | tail -1)" events
}

# ================# SETUP #================

cleanup() {
  if [[ -n "$pg_pid" ]]; then
    pg_stop
  fi

  stop_xdp
  stop_nft
  ip netns del "$ns" 2>/dev/null || true
  ip link del "$host_if" 2>/dev/null || true
}

if [[ "$(id -u)" != 0 ]]; then
  echo "run as root" >&2
  exit 1
fi

if [[ ! -x "$fw" ]]; then
  echo "build first: make" >&2
  exit 1
fi

for tool in nft bpftool python3 ping ethtool; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "missing $tool" >&2
    exit 1
  fi
done

# pktgen creates its per-CPU threads for namespaces that exist after it loads.
modprobe pktgen
trap cleanup EXIT

mkdir -p "$out"
echo "mode,rules,metric,run,value,unit" > "$out/results.csv"

ip netns add "$ns"
ip link add "$host_if" type veth peer name "$peer_if"
ip link set "$peer_if" netns "$ns"
ip addr add "$host/24" dev "$host_if"
ip link set "$host_if" up
ip netns exec "$ns" ip addr add "$good/24" dev "$peer_if"
ip netns exec "$ns" ip addr add "$bad/24" dev "$peer_if"
ip netns exec "$ns" ip link set "$peer_if" up
ip netns exec "$ns" ip link set lo up
ethtool -K "$host_if" gro on > /dev/null
ip netns exec "$ns" ethtool -K "$peer_if" tso off > /dev/null
echo 1 > "/sys/class/net/$host_if/threaded"
rx_pin
host_mac=$(cat "/sys/class/net/$host_if/address")

for n in ${sizes// /$'\n'}; do
  python3 "$root/bench/rules.py" "$n" "$bad" "$host_if" "$out/rules-$n.conf" "$out/rules-$n.nft"
done

{
  echo "date:      $(date -Is)"
  echo "kernel:    $(uname -r)"
  echo "cpu:       $(lscpu | sed -n 's/^Model name: *//p'), $(nproc) threads"
  echo "governor:  $(cat "/sys/devices/system/cpu/cpu$cpu/cpufreq/scaling_governor" 2>/dev/null || echo unknown)"
  echo "clang:     $(clang --version 2>/dev/null | head -1 || echo unknown)"
  echo "bpftool:   $(bpftool version | head -1)"
  echo "libbpf:    $(dpkg-query -W -f='${Version}' libbpf-dev 2>/dev/null || echo unknown)"
  echo "nftables:  $(nft --version)"
  echo "setup:     veth pair, pktgen on cpu $cpu, receive (threaded NAPI, GRO on, sender TSO off) on cpu $rx_cpu"
  echo "latency:   ping RTT with threaded NAPI off (poll in softirq)"
  echo "load:      60-byte UDP, ${dur}s per measurement, $runs runs"
  echo "accounting: receive cost from /proc/<pid>/schedstat (ns); IRQ_TIME_ACCOUNTING $(grep -q '^CONFIG_IRQ_TIME_ACCOUNTING=y' "/boot/config-$(uname -r)" 2>/dev/null && echo on || echo off)"
  echo "backlog:   net.core.netdev_max_backlog = $(sysctl -n net.core.netdev_max_backlog)"
  echo "xdp flags: ${gflag[*]:-native}"
} > "$out/env.txt"

# ================# RUNS #================

for (( run = 1; run <= runs; run++ )); do
  if [[ "$audit_only" == false ]]; then
    echo "run $run/$runs: no filter"
    measure_latency none 0
    measure_flood none 0
    measure_cpu none 0
  fi

  for n in ${sizes// /$'\n'}; do
    cp "$out/rules-$n.conf" "$out/live.conf"

    if [[ "$audit_only" == false ]]; then
      echo "run $run/$runs: nftables, $n rules"
      start_nft "$out/rules-$n.nft" "$n"
      measure_latency nft "$n"
      measure_flood nft "$n"
      measure_cpu nft "$n"
      measure_update nft "$n" ""
      stop_nft

      echo "run $run/$runs: xdp, $n rules"
      start_xdp "$out/live.conf" "$n"
      measure_latency xdp "$n"
      measure_flood xdp "$n"
      measure_cpu xdp "$n"
      measure_update xdp "$n" "$out/live.conf"
      measure_log_loss "$n"
      stop_xdp
      cp "$out/rules-$n.conf" "$out/live.conf" # the update test appended a rule
    fi

    # The 1 s self-audit walks every policy map: its cost grows with the rule count. No
    # traffic, so the difference between the two windows is the audit alone.
    echo "run $run/$runs: xdp, $n rules, fw's own CPU with the audit off and on"
    start_xdp "$out/live.conf" "$n" 0
    measure_fw_cpu "$n" fw_cpu_pct_audit_off
    stop_xdp
    start_xdp "$out/live.conf" "$n" 1
    sleep 1 # skip the start-up: the first pass runs one period after the load
    measure_fw_cpu "$n" fw_cpu_pct_audit_on
    stop_xdp
  done
done

if [[ -f "$out/fw-${sizes%% *}-t0.err" ]]; then
  echo "xdp mode:  $(sed -n 's/.*(\(.*\) mode).*/\1/p' "$out/fw-${sizes%% *}-t0.err" | head -1)" >> "$out/env.txt"
fi

python3 "$root/bench/summary.py" "$out/results.csv" | tee "$out/summary.md"
echo "results in $out"
