#!/usr/bin/env bash
# M4 on a real NIC (complements bench/run.sh, which uses veth): XDP vs nftables vs no
# filter under one external flood, then map memory
# and rule load/reload time against the number of CIDR rules.
#
#   traffic VM:  sudo hping3 --flood --udp -p 9001 -a <flood-src> <this-vm-ip>   (keep it running)
#   this VM:     sudo bench/nic.sh <iface> <flood-src> <peer-ip> [-g]
#
# <flood-src> is the spoofed source the flood uses (the rule blocks it), <peer-ip> the
# traffic VM's real address, pinged for latency while the flood runs.
# DUR (secs per run, default 10) and REPS (default 3) tune the runs.

. "$(dirname "$0")/../tests/lib.sh"

HOST_IF=${1:?usage: bench.sh <iface> <flood-src> <peer-ip> [-g]}
SRC=${2:?usage: bench.sh <iface> <flood-src> <peer-ip> [-g]}
PEER=${3:?usage: bench.sh <iface> <flood-src> <peer-ip> [-g]}
[ "${4:-}" = "-g" ] && GFLAG=-g
DUR=${DUR:-10}
WAIT_TICKS=600 # 100k rules take a while to load
REPS=${REPS:-3}

[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
[ -x "$FW" ] || { echo "no binary at $FW: make"; exit 1; }

cleanup() {
  stop_fw
  nft delete table inet fwbench 2>/dev/null
  echo "logs kept in $WORK"
}
trap cleanup EXIT

rx() { cat /sys/class/net/$HOST_IF/statistics/rx_packets; }
cpu() { awk '/^cpu /{ print $2+$3+$4+$5+$6+$7+$8+$9, $5+$6, $8 }' /proc/stat; } # total idle softirq

fw_up() { # rules-file [args] → firewall on $HOST_IF, no cgroups, no audit
  cp "$1" "$WORK/rules.conf"; shift
  : > "$WORK/out"; : > "$WORK/err"
  local t0; t0=$(date +%s%N)
  $FW -i $HOST_IF -r "$WORK/rules.conf" -t 0 $GFLAG "$@" > "$WORK/out" 2> "$WORK/err" &
  FW_PID=$!
  wait_for "$WORK/err" 'rules loaded' || { echo "fw did not start:"; cat "$WORK/err"; exit 1; }
  LOAD_MS=$(( ($(date +%s%N) - t0) / 1000000 ))
}

dropped() { # packets dropped so far by the active filter
  case $1 in
    none) echo 0 ;;
    nft)  nft list counter inet fwbench flood | awk '/packets/ { print $2 }' ;;
    xdp)  dump; counter 0 ;;
  esac
}

# ================# THROUGHPUT, CPU, LATENCY #================

echo "mode  rep  offered_kpps  dropped_kpps  cpu_busy_%  softirq_%  rtt_avg_ms  ping_loss_%  log_lost"
echo "     (rtt and loss: pings to $PEER during the flood; log_lost: drop-log events lost, xdp only)"
printf 'cidr %s/32\n' "$SRC" > "$WORK/rules.bench"

for rep in $(seq "$REPS"); do
  for mode in none nft xdp; do
    case $mode in
      nft) nft -f - <<EOF
table inet fwbench {
  counter flood { }
  chain pre {
    type filter hook prerouting priority -300; policy accept;
    ip saddr $SRC counter name flood drop
  }
}
EOF
           ;;
      xdp) fw_up "$WORK/rules.bench" ;;
    esac
    sleep 1

    d0=$(dropped $mode); r0=$(rx); read -r t0 i0 s0 < <(cpu)
    ping -q -n -c $((DUR * 20)) -i 0.05 "$PEER" > "$WORK/ping" # runs DUR s
    rtt=$(awk -F/ '/rtt|round-trip/ { print $5 }' "$WORK/ping")
    loss=$(sed -n 's/.* \([0-9.]*\)% packet loss.*/\1/p' "$WORK/ping")
    d1=$(dropped $mode); r1=$(rx); read -r t1 i1 s1 < <(cpu)
    lost=-; [ $mode = xdp ] && lost=$(grep 'drop log:' "$WORK/out" | tail -1 | awk '{ print $3 }')

    dt=$((t1 - t0))
    awk -v m=$mode -v rep=$rep -v r=$((r1 - r0)) -v d=$((d1 - d0)) -v s=$DUR \
        -v busy=$((dt - (i1 - i0))) -v soft=$((s1 - s0)) -v dt=$dt -v rtt="${rtt:-nan}" -v loss="${loss:-?}" -v lost="$lost" \
        'BEGIN { printf "%-5s %-4s %12.1f  %12.1f  %10.1f  %9.1f  %10s  %11s  %8s\n",
                 m, rep, r / s / 1000, d / s / 1000, 100 * busy / dt, 100 * soft / dt, rtt, loss, lost }'

    case $mode in
      nft) nft delete table inet fwbench ;;
      xdp) stop_fw ;;
    esac
  done
done

# ================# MEMORY AND LOAD TIME #================

echo
echo "rules   load_ms  reload_ms  fw_cidr_bytes  fw_counters_bytes"
memlock() { bpftool -j map show name "$1" 2>/dev/null | python3 -c 'import json,sys; m=json.load(sys.stdin); m=m[0] if isinstance(m, list) else m; print(m.get("bytes_memlock", "?"))'; }

for n in 1000 10000 100000; do
  # RFC 2544 benchmark range 198.18.0.0/15: never a real peer of this VM
  python3 -c "
for i in range($n):
    print(f'cidr 198.{18 + (i >> 16)}.{(i >> 8) & 255}.{i & 255}/32')" > "$WORK/rules.mem"
  fw_up "$WORK/rules.mem" -n "$n"
  load=$LOAD_MS
  t0=$(date +%s%N); reload "$WORK/rules.mem"; reload_ms=$(( ($(date +%s%N) - t0) / 1000000 ))
  printf '%-7s %7s  %9s  %13s  %17s\n' "$n" "$load" "$reload_ms" "$(memlock fw_cidr)" "$(memlock fw_counters)"
  stop_fw
done
